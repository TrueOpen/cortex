package kvmirror

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

const (
	// DefaultInFlightKVPayloadBytes is the 32.0 GiB Pool-A host memory budget for InFlightKVRing,
	// sizing 32 concurrent streams * 16,384 thinking tokens = 524,288 tokens at 64 KiB/token.
	DefaultInFlightKVPayloadBytes uint64 = 32 << 30
	// DefaultFullAttentionLayers is the 16 full-attention layer count in Qwen3.8-27B.
	DefaultFullAttentionLayers = 16
	// DefaultBF16KVBytesPerToken is 16 layers * 4 KiB bf16 K||V = 64 KiB/token (65,536 bytes).
	DefaultBF16KVBytesPerToken uint64 = 64 * 1024
	// BLS12381RowCommitmentBytes is the 48-byte compressed G1 commitment C_t per token.
	BLS12381RowCommitmentBytes uint64 = 48

	DomainKVMirrorMMRV1  = "TRUEOPEN_KV_MIRROR_MMR_V1"
	DomainKVMirrorLeafV1 = "TRUEOPEN_KV_MIRROR_LEAF_V1"
)

var (
	ErrInFlightKVAdmissionBrake = errors.New("kvmirror: InFlightKVRing admission brake active (insufficient non-evictable token headroom)")
	ErrStreamAlreadyExists      = errors.New("kvmirror: stream already admitted to InFlightKVRing")
	ErrStreamNotFound           = errors.New("kvmirror: stream not found in InFlightKVRing")
	ErrStreamAlreadyDone        = errors.New("kvmirror: stream already marked [DONE]")
	ErrInvalidKVTokenBytes      = errors.New("kvmirror: bf16 K||V byte length does not match configured KVBytesPerToken")
	ErrNonSequentialTokenPos    = errors.New("kvmirror: non-sequential token position on in-flight stream")
	ErrStreamWindowExceeded     = errors.New("kvmirror: stream exceeded admitted worst-case token window")
	ErrTokenAlreadyReleased     = errors.New("kvmirror: token KV already released after VRF resolution")
	ErrSegmentNotRegistered     = errors.New("kvmirror: segment not registered on stream")
)

type vrfSegStatus uint8

const (
	vrfSegPending vrfSegStatus = iota + 1
	vrfSegNotSampled
	vrfSegSampledPinnedDA
	vrfSegDAReleased
)

type streamSegmentRef struct {
	digest   [32]byte
	startPos uint32
	endPos   uint32
	status   vrfSegStatus
}

type pinnedTokenSlot struct {
	kvBF16   []byte
	commitCt [48]byte
	released bool
}

type mmrPeak struct {
	height uint8
	hash   []byte
}

// streamingMMR maintains the exact O(log N) peak stack identical to dispatch.MMRRootV1.
type streamingMMR struct {
	domainFramed []byte
	count        uint64
	peaks        []mmrPeak
}

func newStreamingMMR(domain string) streamingMMR {
	framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(domain))), []byte(domain)...)
	return streamingMMR{
		domainFramed: framed,
		peaks:        make([]mmrPeak, 0, 32),
	}
}

func mmrHashParts(parts ...[]byte) []byte {
	// Matches dispatch.MMRRootV1 sha256 treeHash exactly.
	return sha256Concat(parts...)
}

func (m *streamingMMR) Append(leaf []byte) [32]byte {
	var indexBytes, lengthBytes [8]byte
	binary.BigEndian.PutUint64(indexBytes[:], m.count)
	binary.BigEndian.PutUint64(lengthBytes[:], uint64(len(leaf)))
	m.count++

	cur := mmrPeak{
		height: 0,
		hash:   mmrHashParts([]byte("TRUEOPEN_MMR_LEAF_V1"), m.domainFramed, indexBytes[:], lengthBytes[:], leaf),
	}
	for len(m.peaks) != 0 && m.peaks[len(m.peaks)-1].height == cur.height {
		left := m.peaks[len(m.peaks)-1]
		m.peaks = m.peaks[:len(m.peaks)-1]
		cur.hash = mmrHashParts([]byte("TRUEOPEN_MMR_NODE_V1"), m.domainFramed, left.hash, cur.hash)
		cur.height++
	}
	m.peaks = append(m.peaks, cur)
	return m.Root()
}

func (m *streamingMMR) Root() [32]byte {
	var out [32]byte
	if len(m.peaks) == 0 {
		copy(out[:], mmrHashParts([]byte("TRUEOPEN_MMR_EMPTY_V1"), m.domainFramed))
		return out
	}
	root := m.peaks[len(m.peaks)-1].hash
	for idx := len(m.peaks) - 2; idx >= 0; idx-- {
		root = mmrHashParts([]byte("TRUEOPEN_MMR_NODE_V1"), m.domainFramed, m.peaks[idx].hash, root)
	}
	copy(out[:], root)
	return out
}

type inFlightStream struct {
	streamID       [32]byte
	reservedTokens uint64 // active token budget reservation (shrinks to heldTokens once done == true)
	heldTokens     uint64 // number of currently resident unreleased token slots
	nextPos        uint32
	done           bool
	tokens         []pinnedTokenSlot
	segments       map[[32]byte]*streamSegmentRef
	mmr            streamingMMR
}

// InFlightKVRingConfig configures the non-evictable InFlightKVRing pool.
type InFlightKVRingConfig struct {
	// MaxKVPayloadBytes sets the total bf16 K||V byte capacity (default 32 GiB).
	// Total token capacity = MaxKVPayloadBytes / KVBytesPerToken (default 524,288 tokens = 32 * 16,384).
	MaxKVPayloadBytes uint64
	// KVBytesPerToken is the per-token 16-layer bf16 K||V size (default 64 KiB = 65,536 bytes).
	KVBytesPerToken uint64
	// MaxTokens overrides MaxKVPayloadBytes / KVBytesPerToken when explicitly > 0.
	MaxTokens uint64
	// OnAdmissionBrakeChange notifies HandraiseGate / Nexus dispatcher whenever backpressure flips.
	OnAdmissionBrakeChange func(active bool)
}

// InFlightKVStats reports live non-evictable KV pool telemetry.
type InFlightKVStats struct {
	MaxCapacityTokens      uint64
	ReservedOrPinnedTokens uint64
	ResidentLiveTokens     uint64
	ResidentKVBytes        uint64
	ResidentCommitBytes    uint64
	ActiveStreams          int
	TotalZeroizedTokens    uint64
	EvictedTokens          uint64 // Invariant: ALWAYS 0! InFlightKVRing forbids LRU eviction.
	AdmissionBrakeActive   bool
}

// InFlightKVRing is the physically isolated host KV mirror dedicated exclusively to active
// in-flight streams (ADR-0047 §3.1.3).
//
// Invariants:
//  1. ZERO LRU eviction: active streams NEVER evict their own early full-attention K||V or sibling streams;
//  2. Backpressure: when remaining token capacity < worstCaseWindowTokens of a new stream,
//     engages AdmissionBrake rather than evicting any resident token;
//  3. Lifecycle & prefix ref-counting: locks all tokens until [DONE] AND tail H+2 VRF resolves;
//     if seg_k = [a, b) is sampled, pins ONLY prefix [0, b) via segment ref-counts until
//     OpeningDAReceipt is confirmed, while immediately zeroizing and freeing suffix [b, N)!
type InFlightKVRing struct {
	cfg             InFlightKVRingConfig
	maxTokens       uint64
	kvBytesPerToken uint64

	mu                  sync.Mutex
	streams             map[[32]byte]*inFlightStream
	allocatedTokenSlots uint64 // sum of stream.reservedTokens across all streams
	residentLiveTokens  uint64 // sum of stream.heldTokens across all streams
	totalZeroizedTokens uint64
	brakeActive         atomic.Bool
}

// NewInFlightKVRing creates a physically isolated, non-evictable InFlightKVRing.
func NewInFlightKVRing(cfg InFlightKVRingConfig) (*InFlightKVRing, error) {
	kvPerTok := cfg.KVBytesPerToken
	if kvPerTok == 0 {
		kvPerTok = DefaultBF16KVBytesPerToken
	}
	maxTok := cfg.MaxTokens
	if maxTok == 0 {
		maxBytes := cfg.MaxKVPayloadBytes
		if maxBytes == 0 {
			maxBytes = DefaultInFlightKVPayloadBytes
		}
		maxTok = maxBytes / kvPerTok
	}
	if maxTok == 0 {
		return nil, fmt.Errorf("kvmirror: InFlightKVRing maxTokens must be > 0")
	}
	return &InFlightKVRing{
		cfg:             cfg,
		maxTokens:       maxTok,
		kvBytesPerToken: kvPerTok,
		streams:         make(map[[32]byte]*inFlightStream),
	}, nil
}

// AdmissionBrakeActive reports whether InFlightKVRing backpressure is engaged.
func (r *InFlightKVRing) AdmissionBrakeActive() bool {
	if r == nil {
		return false
	}
	return r.brakeActive.Load()
}

// MaxCapacityTokens returns the maximum simultaneously lockable token count.
func (r *InFlightKVRing) MaxCapacityTokens() uint64 {
	return r.maxTokens
}

// KVBytesPerToken returns the configured per-token bf16 K||V byte width.
func (r *InFlightKVRing) KVBytesPerToken() uint64 {
	if r == nil {
		return 0
	}
	return r.kvBytesPerToken
}

// FreeTokens returns currently unreserved token capacity.
func (r *InFlightKVRing) FreeTokens() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.allocatedTokenSlots >= r.maxTokens {
		return 0
	}
	return r.maxTokens - r.allocatedTokenSlots
}

// Stats returns a snapshot of InFlightKVRing usage. EvictedTokens is structurally always 0.
func (r *InFlightKVRing) Stats() InFlightKVStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return InFlightKVStats{
		MaxCapacityTokens:      r.maxTokens,
		ReservedOrPinnedTokens: r.allocatedTokenSlots,
		ResidentLiveTokens:     r.residentLiveTokens,
		ResidentKVBytes:        r.residentLiveTokens * r.kvBytesPerToken,
		ResidentCommitBytes:    r.residentLiveTokens * BLS12381RowCommitmentBytes,
		ActiveStreams:          len(r.streams),
		TotalZeroizedTokens:    r.totalZeroizedTokens,
		EvictedTokens:          0,
		AdmissionBrakeActive:   r.brakeActive.Load(),
	}
}

// AdmitStream atomically reserves worstCaseWindowTokens for streamID before sending
// X-TrueOpen-Stream-Accepted: 1. If free capacity is insufficient, engages AdmissionBrake
// and refuses admission without ever evicting any in-flight stream's tokens.
func (r *InFlightKVRing) AdmitStream(streamID [32]byte, worstCaseWindowTokens uint64) error {
	if worstCaseWindowTokens == 0 {
		return fmt.Errorf("kvmirror: worstCaseWindowTokens must be > 0")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.streams[streamID]; exists {
		return ErrStreamAlreadyExists
	}
	nextAlloc, err := dispatch.CheckedAddUint64(r.allocatedTokenSlots, worstCaseWindowTokens)
	if err != nil || nextAlloc > r.maxTokens {
		// Only keep AdmissionBrake engaged when existing admitted streams occupy 100% of capacity;
		// a rejected oversized admission check must never leave a sticky permanent brake on an idle ring (C-S1).
		r.setBrakeLocked(r.allocatedTokenSlots >= r.maxTokens)
		return ErrInFlightKVAdmissionBrake
	}
	r.allocatedTokenSlots = nextAlloc
	r.streams[streamID] = &inFlightStream{
		streamID:       streamID,
		reservedTokens: worstCaseWindowTokens,
		segments:       make(map[[32]byte]*streamSegmentRef),
		mmr:            newStreamingMMR(DomainKVMirrorMMRV1),
	}
	if r.allocatedTokenSlots == r.maxTokens {
		r.setBrakeLocked(true)
	}
	return nil
}

// KVLeafPayload builds the canonical per-token MMR leaf committing (tokenPos, C_t, sha256(kvBF16)).
func KVLeafPayload(tokenPos uint32, kvBF16 []byte, rowCommitment [48]byte) []byte {
	kvDigest := sha256Concat(kvBF16)
	out := make([]byte, 0, len(DomainKVMirrorLeafV1)+4+48+32)
	out = append(out, []byte(DomainKVMirrorLeafV1)...)
	out = binary.BigEndian.AppendUint32(out, tokenPos)
	out = append(out, rowCommitment[:]...)
	out = append(out, kvDigest...)
	return out
}

// AppendToken locks one token's 16-layer bf16 K||V and 48-byte BLS12-381 row commitment C_t
// into streamID's non-evictable slot and returns the updated cumulative KV MMR root.
func (r *InFlightKVRing) AppendToken(streamID [32]byte, tokenPos uint32, kvBF16 []byte, rowCommitment [48]byte) ([32]byte, error) {
	if uint64(len(kvBF16)) != r.kvBytesPerToken {
		return [32]byte{}, fmt.Errorf("%w: got %d want %d", ErrInvalidKVTokenBytes, len(kvBF16), r.kvBytesPerToken)
	}
	kvCopy := make([]byte, len(kvBF16))
	copy(kvCopy, kvBF16)
	leaf := KVLeafPayload(tokenPos, kvCopy, rowCommitment)

	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		segmentring.Zeroize(kvCopy)
		return [32]byte{}, ErrStreamNotFound
	}
	if st.done {
		segmentring.Zeroize(kvCopy)
		return [32]byte{}, ErrStreamAlreadyDone
	}
	if tokenPos != st.nextPos {
		segmentring.Zeroize(kvCopy)
		return [32]byte{}, fmt.Errorf("%w: got %d want %d", ErrNonSequentialTokenPos, tokenPos, st.nextPos)
	}
	if uint64(tokenPos) >= st.reservedTokens {
		segmentring.Zeroize(kvCopy)
		return [32]byte{}, fmt.Errorf("%w: pos=%d reserved=%d", ErrStreamWindowExceeded, tokenPos, st.reservedTokens)
	}

	st.tokens = append(st.tokens, pinnedTokenSlot{
		kvBF16:   kvCopy,
		commitCt: rowCommitment,
	})
	st.nextPos++
	st.heldTokens++
	r.residentLiveTokens++
	root := st.mmr.Append(leaf)
	return root, nil
}

// RegisterSegment binds a committed SubStreamSegment [startPos, endPos) to streamID so its
// prefix K||V + C_t cannot be released before its H+2 VRF resolution completes.
func (r *InFlightKVRing) RegisterSegment(streamID [32]byte, segDigest [32]byte, startPos, endPos uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	if endPos <= startPos || endPos > st.nextPos {
		return fmt.Errorf("kvmirror: invalid segment token range [%d,%d) for stream nextPos=%d", startPos, endPos, st.nextPos)
	}
	st.segments[segDigest] = &streamSegmentRef{
		digest:   segDigest,
		startPos: startPos,
		endPos:   endPos,
		status:   vrfSegPending,
	}
	return nil
}

// MarkStreamDone marks stream [DONE], immediately returning unused worst-case window slack
// to InFlightKVRing and reclaiming tokens if all segment H+2 VRF results have already landed.
func (r *InFlightKVRing) MarkStreamDone(streamID [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	if st.done {
		return nil
	}
	st.done = true
	// Release unused worst-case token slack immediately upon [DONE].
	actual := uint64(len(st.tokens))
	if st.reservedTokens > actual {
		slack := st.reservedTokens - actual
		if r.allocatedTokenSlots >= slack {
			r.allocatedTokenSlots -= slack
		} else {
			r.allocatedTokenSlots = 0
		}
		st.reservedTokens = actual
	}
	r.reclaimStreamTokensLocked(st)
	r.refreshBrakeLocked()
	return nil
}

// OnSegmentVRFNotSampled marks segDigest as not sampled at H+2 VRF and immediately frees
// any unpinned tokens once the stream has reached [DONE] and tail VRF is settled.
func (r *InFlightKVRing) OnSegmentVRFNotSampled(streamID [32]byte, segDigest [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	seg, ok := st.segments[segDigest]
	if !ok {
		return ErrSegmentNotRegistered
	}
	seg.status = vrfSegNotSampled
	r.reclaimStreamTokensLocked(st)
	r.refreshBrakeLocked()
	return nil
}

// OnSegmentVRFSampled pins the causal prefix [0, seg.endPos) required by sampled segDigest
// via reference counting until OpeningDAReceipt is confirmed, while allowing suffix tokens
// [maxPinnedEndPos, N) to be zeroized and freed immediately once [DONE] + VRF completes!
func (r *InFlightKVRing) OnSegmentVRFSampled(streamID [32]byte, segDigest [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	seg, ok := st.segments[segDigest]
	if !ok {
		return ErrSegmentNotRegistered
	}
	seg.status = vrfSegSampledPinnedDA
	r.reclaimStreamTokensLocked(st)
	r.refreshBrakeLocked()
	return nil
}

// OnSegmentOpeningDAReceiptConfirmed decrements the prefix pin held by sampled segDigest
// once >=2/3 staked Panel Verifiers sign OpeningDAReceipt, zeroizing and freeing all tokens
// whose reference count drops to zero.
func (r *InFlightKVRing) OnSegmentOpeningDAReceiptConfirmed(streamID [32]byte, segDigest [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	seg, ok := st.segments[segDigest]
	if !ok {
		return ErrSegmentNotRegistered
	}
	seg.status = vrfSegDAReleased
	r.reclaimStreamTokensLocked(st)
	r.refreshBrakeLocked()
	return nil
}

// AbortEmptyOrHaltedStream releases a pre-admitted stream lease that either produced 0 segments
// (e.g., cancelled before inference) or was authorized for cleanup under EXPIRED_CHAIN_HALT.
func (r *InFlightKVRing) AbortEmptyOrHaltedStream(streamID [32]byte, allowChainHaltCleanup bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return ErrStreamNotFound
	}
	if !allowChainHaltCleanup && len(st.segments) > 0 {
		return fmt.Errorf("kvmirror: cannot abort stream with committed segments without VRF resolution or proven chain halt")
	}
	for i := range st.tokens {
		if !st.tokens[i].released {
			segmentring.Zeroize(st.tokens[i].kvBF16)
			st.tokens[i].kvBF16 = nil
			segmentring.Zeroize(st.tokens[i].commitCt[:])
			st.tokens[i].released = true
			if r.residentLiveTokens > 0 {
				r.residentLiveTokens--
			}
			r.totalZeroizedTokens++
		}
	}
	if r.allocatedTokenSlots >= st.reservedTokens {
		r.allocatedTokenSlots -= st.reservedTokens
	} else {
		r.allocatedTokenSlots = 0
	}
	delete(r.streams, streamID)
	r.refreshBrakeLocked()
	return nil
}

// ReadTokenKV reads a resident pinned token's bf16 K||V and 48-byte BLS12-381 row commitment C_t.
func (r *InFlightKVRing) ReadTokenKV(streamID [32]byte, tokenPos uint32) ([]byte, [48]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok {
		return nil, [48]byte{}, ErrStreamNotFound
	}
	if int(tokenPos) >= len(st.tokens) {
		return nil, [48]byte{}, fmt.Errorf("kvmirror: tokenPos %d out of range (len=%d)", tokenPos, len(st.tokens))
	}
	tok := st.tokens[tokenPos]
	if tok.released {
		return nil, [48]byte{}, ErrTokenAlreadyReleased
	}
	cp := make([]byte, len(tok.kvBF16))
	copy(cp, tok.kvBF16)
	return cp, tok.commitCt, nil
}

// TokenPinRefCount returns the number of active sampled segments currently pinning tokenPos
// (plus 1 if the stream is still generating or awaiting H+2 VRF draw).
func (r *InFlightKVRing) TokenPinRefCount(streamID [32]byte, tokenPos uint32) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.streams[streamID]
	if !ok || int(tokenPos) >= len(st.tokens) || st.tokens[tokenPos].released {
		return 0
	}
	refs := 0
	if !st.done || hasPendingVRFSegment(st) {
		refs++
	}
	for _, seg := range st.segments {
		if seg.status == vrfSegSampledPinnedDA && tokenPos < seg.endPos {
			refs++
		}
	}
	return refs
}

func hasPendingVRFSegment(st *inFlightStream) bool {
	for _, seg := range st.segments {
		if seg.status == vrfSegPending {
			return true
		}
	}
	return false
}

func (r *InFlightKVRing) reclaimStreamTokensLocked(st *inFlightStream) {
	if !st.done {
		return
	}
	// Must keep entire stream locked until tail & all segment H+2 VRF draws settle!
	if hasPendingVRFSegment(st) {
		return
	}

	// Find highest prefix boundary pinned by any sampled segment awaiting OpeningDAReceipt.
	var maxPinnedEnd uint32
	for _, seg := range st.segments {
		if seg.status == vrfSegSampledPinnedDA && seg.endPos > maxPinnedEnd {
			maxPinnedEnd = seg.endPos
		}
	}

	var newlyFreed uint64
	for pos := int(maxPinnedEnd); pos < len(st.tokens); pos++ {
		if !st.tokens[pos].released {
			segmentring.Zeroize(st.tokens[pos].kvBF16)
			st.tokens[pos].kvBF16 = nil
			segmentring.Zeroize(st.tokens[pos].commitCt[:])
			st.tokens[pos].released = true
			newlyFreed++
		}
	}

	if newlyFreed > 0 {
		if st.heldTokens >= newlyFreed {
			st.heldTokens -= newlyFreed
		} else {
			st.heldTokens = 0
		}
		if st.reservedTokens >= newlyFreed {
			st.reservedTokens -= newlyFreed
		} else {
			st.reservedTokens = 0
		}
		if r.residentLiveTokens >= newlyFreed {
			r.residentLiveTokens -= newlyFreed
		} else {
			r.residentLiveTokens = 0
		}
		if r.allocatedTokenSlots >= newlyFreed {
			r.allocatedTokenSlots -= newlyFreed
		} else {
			r.allocatedTokenSlots = 0
		}
		r.totalZeroizedTokens += newlyFreed
	}

	if maxPinnedEnd == 0 {
		// Release any residual reservation and remove completed stream entry.
		if st.reservedTokens > 0 {
			if r.allocatedTokenSlots >= st.reservedTokens {
				r.allocatedTokenSlots -= st.reservedTokens
			} else {
				r.allocatedTokenSlots = 0
			}
			st.reservedTokens = 0
		}
		st.tokens = nil
		delete(r.streams, st.streamID)
	}
}

func (r *InFlightKVRing) setBrakeLocked(active bool) {
	prev := r.brakeActive.Swap(active)
	if prev != active && r.cfg.OnAdmissionBrakeChange != nil {
		r.cfg.OnAdmissionBrakeChange(active)
	}
}

func (r *InFlightKVRing) refreshBrakeLocked() {
	// Automatically clear AdmissionBrake once free slots become available below capacity.
	if r.allocatedTokenSlots < r.maxTokens {
		r.setBrakeLocked(false)
	}
}

// Close deterministically zeroizes all resident bf16 KV slices and BLS12-381 row commitments
// across every active or pending stream on graceful daemon shutdown.
func (r *InFlightKVRing) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, st := range r.streams {
		for i := range st.tokens {
			if !st.tokens[i].released {
				segmentring.Zeroize(st.tokens[i].kvBF16)
				st.tokens[i].kvBF16 = nil
				segmentring.Zeroize(st.tokens[i].commitCt[:])
				st.tokens[i].released = true
				r.totalZeroizedTokens++
			}
		}
		st.tokens = nil
		delete(r.streams, id)
	}
	r.allocatedTokenSlots = 0
	r.residentLiveTokens = 0
	r.setBrakeLocked(false)
	return nil
}
