package segmentring

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TrueOpen/wire/dispatch"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// DefaultRingMaxRAMBytes is the 40 GiB Pool-A host RAM budget for SubStreamSegments.
	DefaultRingMaxRAMBytes uint64 = 40 << 30
	// DefaultRingMaxNVMeSpoolBytes is the default local EncryptedNVMeSpool capacity (160 GiB).
	DefaultRingMaxNVMeSpoolBytes uint64 = 160 << 30

	// DefaultHighWatermarkBps (75.00%) triggers async ChaCha20-Poly1305 ciphertext spill to NVMe.
	DefaultHighWatermarkBps uint64 = 7500
	// DefaultBrakeWatermarkBps (90.00%) triggers AdmissionBrake to pause new PreDispatchTickets & handraises.
	DefaultBrakeWatermarkBps uint64 = 9000

	spoolNonceSize = chacha20poly1305.NonceSize
)

var (
	ErrRingClosed            = errors.New("segmentring: ring buffer is closed")
	ErrAdmissionBrakeActive  = errors.New("segmentring: admission brake active (>=90% unresolved watermark)")
	ErrRingCapacityExhausted = errors.New("segmentring: unresolved capacity 100% full; refusing to overwrite unverified evidence")
	ErrSegmentNotFound       = errors.New("segmentring: segment digest not found")
	ErrDuplicateSegment      = errors.New("segmentring: segment already committed")
	ErrChainHaltNotProven    = errors.New("segmentring: EXPIRED_CHAIN_HALT rejected because block timestamp gap <= 20s")
)

// SlotLifecycleState tracks the height-anchored state of one committed segment.
type SlotLifecycleState uint8

const (
	SlotStateUnanchored SlotLifecycleState = iota + 1
	SlotStateAnchoredPendingVRF
	SlotStateSampledPendingDA
)

// RingConfig configures the SegmentRingBuffer and its EncryptedNVMeSpool.
type RingConfig struct {
	MaxRAMBytes       uint64
	MaxNVMeSpoolBytes uint64
	SpoolDir          string
	HighWatermarkBps  uint64
	BrakeWatermarkBps uint64
	// BrakeStateCallback is invoked asynchronously/atomically whenever AdmissionBrake flips.
	OnAdmissionBrakeChange func(active bool)
}

// RingStats reports live height-anchored memory, NVMe spool, and watermark telemetry.
type RingStats struct {
	UsedRAMBytes         uint64
	MaxRAMBytes          uint64
	UsedNVMeBytes        uint64
	MaxNVMeBytes         uint64
	UnresolvedSegments   int
	InRAMSegments        int
	SpilledNVMeSegments  int
	SampledPendingDA     int
	TotalSpilledCount    uint64
	TotalZeroizedCount   uint64
	AdmissionBrakeActive bool
}

type segmentSlot struct {
	digest       [32]byte
	header       dispatch.SubStreamSegmentHeader
	commitHeight uint64
	anchorHeight uint64
	mbSeq        uint64
	state        SlotLifecycleState

	// One-time CSPRNG transient ChaCha20-Poly1305 key & nonce.
	// Never written to disk; zeroized deterministically on release.
	transientKey [chacha20poly1305.KeySize]byte
	nonce        [chacha20poly1305.NonceSize]byte

	// ciphertext holds the AEAD-encrypted SegmentOpening while resident in RAM;
	// nil after zeroization and spill to EncryptedNVMeSpool.
	ciphertext   []byte
	payloadBytes uint64

	spilling      bool
	spilledToNVMe bool
	spoolPath     string
}

// SegmentRingBuffer manages at-rest ChaCha20-Poly1305 encrypted SubStreamSegments
// with strict height-anchored 3-watermark lifecycle enforcement:
//   - Never overwrites unresolved slots by wall-clock age;
//   - H+2 non-sampled VRF resolution -> immediate key + ciphertext deterministic zeroization;
//   - >=75% RAM high watermark -> async ChaCha20-Poly1305 spill to EncryptedNVMeSpool;
//   - >=90% combined RAM+NVMe limit watermark -> engages AdmissionBrake;
//   - Chain-proven EXPIRED_CHAIN_HALT (>20s consensus halt) -> safe zeroization of unanchored slots.
type SegmentRingBuffer struct {
	cfg RingConfig

	mu          sync.Mutex
	spillCond   *sync.Cond
	slots       map[[32]byte]*segmentSlot
	fifo        [][32]byte
	usedRAM      uint64
	usedNVMe     uint64
	spillingNVMe uint64
	spillerBusy  bool
	closed      bool

	totalSpilled  uint64
	totalZeroized uint64

	brakeActive atomic.Bool
	spillWakeCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

// NewSegmentRingBuffer creates and starts a height-anchored SegmentRingBuffer.
func NewSegmentRingBuffer(cfg RingConfig) (*SegmentRingBuffer, error) {
	if cfg.MaxRAMBytes == 0 {
		cfg.MaxRAMBytes = DefaultRingMaxRAMBytes
	}
	if cfg.HighWatermarkBps == 0 {
		cfg.HighWatermarkBps = DefaultHighWatermarkBps
	}
	if cfg.BrakeWatermarkBps == 0 {
		cfg.BrakeWatermarkBps = DefaultBrakeWatermarkBps
	}
	if cfg.HighWatermarkBps >= cfg.BrakeWatermarkBps || cfg.BrakeWatermarkBps > 10_000 {
		return nil, fmt.Errorf("segmentring: invalid watermarks high=%d bps brake=%d bps", cfg.HighWatermarkBps, cfg.BrakeWatermarkBps)
	}
	if cfg.SpoolDir != "" {
		if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
			return nil, fmt.Errorf("segmentring: create encrypted nvme spool dir: %w", err)
		}
		ScrubSpoolDir(cfg.SpoolDir)
		if cfg.MaxNVMeSpoolBytes == 0 {
			cfg.MaxNVMeSpoolBytes = DefaultRingMaxNVMeSpoolBytes
		}
	} else {
		cfg.MaxNVMeSpoolBytes = 0
	}

	r := &SegmentRingBuffer{
		cfg:         cfg,
		slots:       make(map[[32]byte]*segmentSlot),
		spillWakeCh: make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}
	r.spillCond = sync.NewCond(&r.mu)
	if cfg.SpoolDir != "" && cfg.MaxNVMeSpoolBytes > 0 {
		r.wg.Add(1)
		go r.asyncSpillLoop()
	}
	return r, nil
}

// AdmissionBrakeActive reports whether the 90% limit watermark brake is currently engaged.
// When true, Worker must pause accepting new PreDispatchTickets and pause new handraises.
func (r *SegmentRingBuffer) AdmissionBrakeActive() bool {
	if r == nil {
		return false
	}
	return r.brakeActive.Load()
}

// CheckNewTicketAdmission returns ErrAdmissionBrakeActive when the 90% watermark brake is engaged.
func (r *SegmentRingBuffer) CheckNewTicketAdmission() error {
	if r == nil {
		return nil
	}
	if r.AdmissionBrakeActive() {
		return ErrAdmissionBrakeActive
	}
	return nil
}

// Stats snapshots live ring buffer and NVMe spool usage.
func (r *SegmentRingBuffer) Stats() RingStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	var inRAM, spilled, sampled int
	for _, sl := range r.slots {
		if sl.spilledToNVMe {
			spilled++
		} else {
			inRAM++
		}
		if sl.state == SlotStateSampledPendingDA {
			sampled++
		}
	}
	return RingStats{
		UsedRAMBytes:         r.usedRAM,
		MaxRAMBytes:          r.cfg.MaxRAMBytes,
		UsedNVMeBytes:        r.usedNVMe,
		MaxNVMeBytes:         r.cfg.MaxNVMeSpoolBytes,
		UnresolvedSegments:   len(r.slots),
		InRAMSegments:        inRAM,
		SpilledNVMeSegments:  spilled,
		SampledPendingDA:     sampled,
		TotalSpilledCount:    r.totalSpilled,
		TotalZeroizedCount:   r.totalZeroized,
		AdmissionBrakeActive: r.brakeActive.Load(),
	}
}

// Close stops background spillers and securely zeroizes all remaining keys, RAM slots, and NVMe spool files.
func (r *SegmentRingBuffer) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.stopCh)
	r.spillCond.Broadcast()
	r.mu.Unlock()

	r.wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	for r.hasSpillingSlotLocked() {
		r.spillCond.Wait()
	}
	for d, sl := range r.slots {
		r.zeroizeAndDeleteSlotLocked(d, sl)
	}
	r.fifo = nil
	if r.cfg.SpoolDir != "" {
		ScrubSpoolDir(r.cfg.SpoolDir)
	}
	return nil
}

// ScrubSpoolDir securely zero-overwrites and removes any residual `.segenc` or `.segenc.tmp`
// files in spoolDir on daemon startup and graceful shutdown.
func ScrubSpoolDir(spoolDir string) int {
	if spoolDir == "" {
		return 0
	}
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		return 0
	}
	var scrubbed int
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".segenc") || strings.HasSuffix(name, ".segenc.tmp") {
			secureOverwriteAndRemoveFile(filepath.Join(spoolDir, name))
			scrubbed++
		}
	}
	return scrubbed
}

// CommitSegment encrypts opening at rest using a fresh one-time CSPRNG ChaCha20-Poly1305 key,
// deterministically zeroizes the serialized plaintext buffer immediately, inserts the encrypted
// slot without EVER overwriting unresolved segments, triggers async NVMe spilling if RAM >= 75%,
// and engages AdmissionBrake if combined unresolved usage >= 90%.
func (r *SegmentRingBuffer) CommitSegment(opening SegmentOpening, commitHeight uint64) ([32]byte, error) {
	if err := opening.VerifyStandalone(); err != nil {
		return [32]byte{}, err
	}
	digest := opening.Header.Digest()

	plaintext, err := opening.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	defer Zeroize(plaintext)

	var key [chacha20poly1305.KeySize]byte
	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return [32]byte{}, fmt.Errorf("segmentring: csprng transient key: %w", err)
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		Zeroize(key[:])
		return [32]byte{}, fmt.Errorf("segmentring: csprng nonce: %w", err)
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		Zeroize(key[:])
		return [32]byte{}, err
	}
	ciphertext := aead.Seal(nil, nonce[:], plaintext, digest[:])
	// Deterministically wipe plaintext right after AEAD seal.
	Zeroize(plaintext)

	ctSize := uint64(len(ciphertext))
	if ctSize > r.cfg.MaxRAMBytes {
		Zeroize(key[:])
		Zeroize(ciphertext)
		return [32]byte{}, fmt.Errorf("%w: segment ciphertext (%d B) exceeds MaxRAMBytes (%d B)", ErrRingCapacityExhausted, ctSize, r.cfg.MaxRAMBytes)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		Zeroize(key[:])
		Zeroize(ciphertext)
		return [32]byte{}, ErrRingClosed
	}
	if _, exists := r.slots[digest]; exists {
		Zeroize(key[:])
		Zeroize(ciphertext)
		return [32]byte{}, ErrDuplicateSegment
	}

	// If RAM currently cannot fit ctSize, synchronously spill oldest unresolved RAM segments to NVMe
	// (if NVMe spool has space), or wait for an already in-flight spill to finish freeing RAM.
	// NEVER overwrite any unresolved slot!
	for r.usedRAM+ctSize > r.cfg.MaxRAMBytes {
		if r.closed {
			Zeroize(key[:])
			Zeroize(ciphertext)
			return [32]byte{}, ErrRingClosed
		}
		if !r.canSpillOneLocked() {
			if r.hasSpillingSlotLocked() {
				r.spillCond.Wait()
				continue
			}
			Zeroize(key[:])
			Zeroize(ciphertext)
			r.updateWatermarksLocked()
			return [32]byte{}, ErrRingCapacityExhausted
		}
		if err := r.spillOldestOneLocked(); err != nil {
			Zeroize(key[:])
			Zeroize(ciphertext)
			return [32]byte{}, err
		}
	}
	if r.closed {
		Zeroize(key[:])
		Zeroize(ciphertext)
		return [32]byte{}, ErrRingClosed
	}
	if _, exists := r.slots[digest]; exists {
		Zeroize(key[:])
		Zeroize(ciphertext)
		return [32]byte{}, ErrDuplicateSegment
	}

	// Check combined total capacity (MaxRAMBytes + MaxNVMeSpoolBytes) never overflows 100%.
	maxTotal := r.cfg.MaxRAMBytes + r.cfg.MaxNVMeSpoolBytes
	if r.usedRAM+r.usedNVMe+ctSize > maxTotal {
		Zeroize(key[:])
		Zeroize(ciphertext)
		r.updateWatermarksLocked()
		return [32]byte{}, ErrRingCapacityExhausted
	}

	slot := &segmentSlot{
		digest:       digest,
		header:       opening.Header,
		commitHeight: commitHeight,
		state:        SlotStateUnanchored,
		transientKey: key,
		nonce:        nonce,
		ciphertext:   ciphertext,
		payloadBytes: ctSize,
	}
	r.slots[digest] = slot
	r.fifo = append(r.fifo, digest)
	r.usedRAM += ctSize

	r.updateWatermarksLocked()
	if r.shouldAsyncSpillLocked() {
		r.wakeSpiller()
	}
	return digest, nil
}

// MarkAnchored transitions committed segments to SlotStateAnchoredPendingVRF once their
// 2s ShardMicrobatchHeader is included on L5 (via M=5 Aggregator or 3s Direct Escape Hatch).
func (r *SegmentRingBuffer) MarkAnchored(digests [][32]byte, anchorHeight uint64, mbSeq uint64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := 0
	for _, d := range digests {
		sl, ok := r.slots[d]
		if !ok {
			continue
		}
		if sl.state == SlotStateUnanchored {
			sl.state = SlotStateAnchoredPendingVRF
			sl.anchorHeight = anchorHeight
			sl.mbSeq = mbSeq
			updated++
		}
	}
	return updated
}

// ResolveNotSampled handles the H+2 VRF non-sampled outcome (~4s after segment emission):
// immediately zeroizes the one-time symmetric key, zeroizes the RAM ciphertext (or overwrites
// and removes the NVMe spool ciphertext), reclaims memory, and updates AdmissionBrake.
func (r *SegmentRingBuffer) ResolveNotSampled(segDigest [32]byte, vrfHeight uint64) error {
	_ = vrfHeight
	r.mu.Lock()
	defer r.mu.Unlock()
	sl, ok := r.slots[segDigest]
	if !ok {
		return ErrSegmentNotFound
	}
	for sl.spilling {
		r.spillCond.Wait()
	}
	r.zeroizeAndDeleteSlotLocked(segDigest, sl)
	r.compactFIFOLocked()
	r.updateWatermarksLocked()
	return nil
}

// ExtractSampledOpening decrypts and returns the self-contained SegmentOpening when
// segDigest is drawn by the H+2 VRF beacon, transitioning the slot to SlotStateSampledPendingDA
// until >=2/3 staked Panel Verifiers sign OpeningDAReceipt.
func (r *SegmentRingBuffer) ExtractSampledOpening(segDigest [32]byte, vrfHeight uint64) (SegmentOpening, error) {
	_ = vrfHeight
	r.mu.Lock()
	sl, ok := r.slots[segDigest]
	if !ok {
		r.mu.Unlock()
		return SegmentOpening{}, ErrSegmentNotFound
	}
	for sl.spilling {
		r.spillCond.Wait()
	}
	key := sl.transientKey
	nonce := sl.nonce
	spilled := sl.spilledToNVMe
	spoolPath := sl.spoolPath
	var ramCT []byte
	if !spilled {
		ramCT = make([]byte, len(sl.ciphertext))
		copy(ramCT, sl.ciphertext)
	}
	sl.state = SlotStateSampledPendingDA
	r.mu.Unlock()

	defer Zeroize(key[:])
	var ct []byte
	if spilled {
		rawFile, err := os.ReadFile(spoolPath)
		if err != nil {
			return SegmentOpening{}, fmt.Errorf("segmentring: read nvme spool %s: %w", spoolPath, err)
		}
		defer Zeroize(rawFile)
		if len(rawFile) < spoolNonceSize {
			return SegmentOpening{}, fmt.Errorf("segmentring: corrupt nvme spool file")
		}
		copy(nonce[:], rawFile[:spoolNonceSize])
		ct = rawFile[spoolNonceSize:]
	} else {
		ct = ramCT
		defer Zeroize(ramCT)
	}

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return SegmentOpening{}, err
	}
	pt, err := aead.Open(nil, nonce[:], ct, segDigest[:])
	if err != nil {
		return SegmentOpening{}, fmt.Errorf("segmentring: transient AEAD open failed: %w", err)
	}
	defer Zeroize(pt)

	opening, err := UnmarshalSegmentOpening(pt)
	if err != nil {
		return SegmentOpening{}, err
	}
	if err := opening.VerifyStandalone(); err != nil {
		return SegmentOpening{}, err
	}
	return opening, nil
}

// ConfirmOpeningDAReceipt verifies a >=2/3 staked Panel OpeningDAReceipt and immediately
// zeroizes and reclaims the sampled segment's key, RAM/NVMe ciphertext, and ring capacity.
func (r *SegmentRingBuffer) ConfirmOpeningDAReceipt(segDigest [32]byte, receipt dispatch.OpeningDAReceipt, panelPubKeys [3][]byte) error {
	if receipt.SegmentDigest != segDigest {
		return fmt.Errorf("segmentring: receipt segment_digest mismatch")
	}
	if err := receipt.VerifyQuorum(panelPubKeys); err != nil {
		return fmt.Errorf("segmentring: verify opening DA receipt quorum: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sl, ok := r.slots[segDigest]
	if !ok {
		return ErrSegmentNotFound
	}
	for sl.spilling {
		r.spillCond.Wait()
	}
	r.zeroizeAndDeleteSlotLocked(segDigest, sl)
	r.compactFIFOLocked()
	r.updateWatermarksLocked()
	return nil
}

// ExpireUnanchoredOnChainHalt enforces ADR-0047 §3.2.2:
// ONLY when CometBFT consensus block timestamps prove a true chain halt > 20,000 ms
// (dispatch.CanExpireOnChainHalt) may unanchored segments be zeroized and released
// under bidirectional zero-fault EXPIRED_CHAIN_HALT. Normal wall-clock delays NEVER expire slots!
func (r *SegmentRingBuffer) ExpireUnanchoredOnChainHalt(prevBlockUnixMs, currentBlockUnixMs int64) (int, error) {
	if !dispatch.CanExpireOnChainHalt(prevBlockUnixMs, currentBlockUnixMs) {
		return 0, ErrChainHaltNotProven
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	var targets [][32]byte
	for d, sl := range r.slots {
		if sl.state == SlotStateUnanchored {
			targets = append(targets, d)
		}
	}
	for _, d := range targets {
		sl := r.slots[d]
		if sl == nil {
			continue
		}
		for sl.spilling {
			r.spillCond.Wait()
		}
		r.zeroizeAndDeleteSlotLocked(d, sl)
	}
	if len(targets) > 0 {
		r.compactFIFOLocked()
		r.updateWatermarksLocked()
	}
	return len(targets), nil
}

// HasSegment reports whether segDigest is currently resident in RAM or NVMe spool.
func (r *SegmentRingBuffer) HasSegment(segDigest [32]byte) (exists bool, spilledToNVMe bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sl, ok := r.slots[segDigest]
	if !ok {
		return false, false
	}
	return true, sl.spilledToNVMe
}

// WaitSpillIdle waits until the background async NVMe spiller drains RAM below the 75%
// high watermark (or cannot spill further). Useful for deterministic watermark tests.
func (r *SegmentRingBuffer) WaitSpillIdle(ctx context.Context) error {
	for {
		r.mu.Lock()
		busy := r.spillerBusy || r.shouldAsyncSpillLocked()
		if busy && !r.spillerBusy {
			r.wakeSpiller()
		}
		r.mu.Unlock()
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		r.mu.Lock()
		if r.spillerBusy || r.shouldAsyncSpillLocked() {
			// Yield mutex briefly via goroutine schedule or cond wait on next broadcast.
			done := make(chan struct{})
			go func() {
				r.mu.Lock()
				r.mu.Unlock()
				close(done)
			}()
			r.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
			}
		} else {
			r.mu.Unlock()
			return nil
		}
	}
}

func (r *SegmentRingBuffer) hasSpillingSlotLocked() bool {
	for _, sl := range r.slots {
		if sl.spilling {
			return true
		}
	}
	return false
}

func (r *SegmentRingBuffer) shouldAsyncSpillLocked() bool {
	if r.cfg.SpoolDir == "" || r.cfg.MaxNVMeSpoolBytes == 0 || r.closed {
		return false
	}
	if r.usedRAM*10_000 < r.cfg.MaxRAMBytes*r.cfg.HighWatermarkBps {
		return false
	}
	return r.canSpillOneLocked()
}

func (r *SegmentRingBuffer) canSpillOneLocked() bool {
	if r.cfg.SpoolDir == "" || r.cfg.MaxNVMeSpoolBytes == 0 {
		return false
	}
	for _, d := range r.fifo {
		sl, ok := r.slots[d]
		if !ok || sl.spilledToNVMe || sl.spilling {
			continue
		}
		if r.usedNVMe+r.spillingNVMe+sl.payloadBytes <= r.cfg.MaxNVMeSpoolBytes {
			return true
		}
	}
	return false
}

func (r *SegmentRingBuffer) wakeSpiller() {
	select {
	case r.spillWakeCh <- struct{}{}:
	default:
	}
}

func (r *SegmentRingBuffer) asyncSpillLoop() {
	defer r.wg.Done()
	for {
		select {
		case <-r.stopCh:
			return
		case <-r.spillWakeCh:
			r.drainHighWatermark()
		}
	}
}

func (r *SegmentRingBuffer) drainHighWatermark() {
	r.mu.Lock()
	r.spillerBusy = true
	for !r.closed && r.shouldAsyncSpillLocked() {
		if err := r.spillOldestOneLocked(); err != nil {
			break
		}
	}
	r.spillerBusy = false
	r.spillCond.Broadcast()
	r.mu.Unlock()
}

// spillOldestOneLocked picks the oldest unresolved in-RAM slot, writes nonce||ciphertext
// to EncryptedNVMeSpool outside r.mu, then zeroizes the RAM ciphertext and frees r.usedRAM.
// Caller MUST hold r.mu.
func (r *SegmentRingBuffer) spillOldestOneLocked() error {
	var target *segmentSlot
	for _, d := range r.fifo {
		sl, ok := r.slots[d]
		if !ok || sl.spilledToNVMe || sl.spilling {
			continue
		}
		if r.usedNVMe+r.spillingNVMe+sl.payloadBytes <= r.cfg.MaxNVMeSpoolBytes {
			target = sl
			break
		}
	}
	if target == nil {
		return ErrRingCapacityExhausted
	}

	target.spilling = true
	reservedBytes := target.payloadBytes
	r.spillingNVMe += reservedBytes
	nonce := target.nonce
	ctCopy := make([]byte, len(target.ciphertext))
	copy(ctCopy, target.ciphertext)
	hexName := hex.EncodeToString(target.digest[:])
	finalPath := filepath.Join(r.cfg.SpoolDir, hexName+".segenc")
	tmpPath := finalPath + ".tmp"
	r.mu.Unlock()

	defer Zeroize(ctCopy)
	writeErr := writeEncryptedSpoolFile(tmpPath, finalPath, nonce[:], ctCopy)

	r.mu.Lock()
	defer r.spillCond.Broadcast()
	target.spilling = false
	if r.spillingNVMe >= reservedBytes {
		r.spillingNVMe -= reservedBytes
	} else {
		r.spillingNVMe = 0
	}

	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("segmentring: spill to nvme %s: %w", finalPath, writeErr)
	}
	if _, stillPresent := r.slots[target.digest]; !stillPresent {
		_ = os.Remove(finalPath)
		return nil
	}
	// Deterministically wipe in-RAM ciphertext now that encrypted NVMe spool holds it.
	Zeroize(target.ciphertext)
	target.ciphertext = nil
	target.spilledToNVMe = true
	target.spoolPath = finalPath
	if r.usedRAM >= target.payloadBytes {
		r.usedRAM -= target.payloadBytes
	} else {
		r.usedRAM = 0
	}
	r.usedNVMe += target.payloadBytes
	r.totalSpilled++
	r.updateWatermarksLocked()
	return nil
}

func writeEncryptedSpoolFile(tmpPath, finalPath string, nonce, ciphertext []byte) error {
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(nonce); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(ciphertext); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, finalPath)
}

func secureOverwriteAndRemoveFile(path string) {
	if path == "" {
		return
	}
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0o600); err == nil {
			zeros := make([]byte, 64*1024)
			rem := info.Size()
			for rem > 0 {
				chunk := int64(len(zeros))
				if rem < chunk {
					chunk = rem
				}
				n, wErr := f.Write(zeros[:chunk])
				if wErr != nil || n == 0 {
					break
				}
				rem -= int64(n)
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

func (r *SegmentRingBuffer) zeroizeAndDeleteSlotLocked(digest [32]byte, sl *segmentSlot) {
	Zeroize(sl.transientKey[:])
	Zeroize(sl.nonce[:])
	if sl.spilledToNVMe {
		secureOverwriteAndRemoveFile(sl.spoolPath)
		if r.usedNVMe >= sl.payloadBytes {
			r.usedNVMe -= sl.payloadBytes
		} else {
			r.usedNVMe = 0
		}
	} else {
		Zeroize(sl.ciphertext)
		sl.ciphertext = nil
		if r.usedRAM >= sl.payloadBytes {
			r.usedRAM -= sl.payloadBytes
		} else {
			r.usedRAM = 0
		}
	}
	delete(r.slots, digest)
	r.totalZeroized++
}

func (r *SegmentRingBuffer) compactFIFOLocked() {
	if len(r.fifo) == 0 {
		return
	}
	// Compact when dead head/entries accumulate.
	if len(r.fifo) <= len(r.slots)*2 && len(r.fifo)-len(r.slots) < 32 {
		return
	}
	alive := make([][32]byte, 0, len(r.slots))
	for _, d := range r.fifo {
		if _, ok := r.slots[d]; ok {
			alive = append(alive, d)
		}
	}
	r.fifo = alive
}

func (r *SegmentRingBuffer) updateWatermarksLocked() {
	maxTotal := r.cfg.MaxRAMBytes + r.cfg.MaxNVMeSpoolBytes
	usedTotal := r.usedRAM + r.usedNVMe
	shouldBrake := usedTotal*10_000 >= maxTotal*r.cfg.BrakeWatermarkBps
	prev := r.brakeActive.Swap(shouldBrake)
	if prev != shouldBrake && r.cfg.OnAdmissionBrakeChange != nil {
		cb := r.cfg.OnAdmissionBrakeChange
		cb(shouldBrake)
	}
}
