package segmentring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func makeSyntheticCapsule(seed uint32) BoundaryCapsule {
	var gdn [GDNLayers][]byte
	var conv [ConvPrefixCols][]byte
	for i := 0; i < GDNLayers; i++ {
		buf := make([]byte, 32)
		binary.BigEndian.PutUint32(buf[0:4], seed)
		binary.BigEndian.PutUint32(buf[4:8], uint32(i))
		copy(buf[8:32], []byte("FP32_GDN_STATE_SNAPSHOT_"))
		gdn[i] = buf
	}
	for i := 0; i < ConvPrefixCols; i++ {
		buf := make([]byte, 24)
		binary.BigEndian.PutUint32(buf[0:4], seed)
		binary.BigEndian.PutUint32(buf[4:8], uint32(100+i))
		copy(buf[8:24], []byte("CONV1D_TAIL_COL_"))
		conv[i] = buf
	}
	return NewBoundaryCapsule(gdn, conv)
}

func makeStepInput(pos uint32, fee uint64) StepInput {
	var ct [48]byte
	h := sha256.Sum256(dispatch.Uint32(pos))
	copy(ct[:32], h[:])
	copy(ct[32:], []byte("BLS12381_ROW_CT_"))

	anchor := make([]byte, 64)
	binary.BigEndian.PutUint32(anchor[0:4], pos)
	copy(anchor[4:], []byte("SECRET_PLAINTEXT_ANCHOR_LOGITS_VECTOR_MARKER"))

	kvRoot := sha256.Sum256(append([]byte("KV_MMR_"), dispatch.Uint32(pos)...))
	return StepInput{
		TokenID:      1000 + pos,
		AnchorData:   anchor,
		KVCommitment: ct,
		FeeMicro:     fee,
		CumKVMMRRoot: kvRoot,
		NextCapsule:  makeSyntheticCapsule(pos + 1),
	}
}

func TestSelfContainedBoundaryCapsuleAndUnifiedSegmentChain(t *testing.T) {
	spoolDir := t.TempDir()
	ring, err := NewSegmentRingBuffer(RingConfig{
		MaxRAMBytes:       16 << 20,
		MaxNVMeSpoolBytes: 32 << 20,
		SpoolDir:          spoolDir,
	})
	if err != nil {
		t.Fatalf("NewSegmentRingBuffer: %v", err)
	}
	defer ring.Close()

	taskID := sha256.Sum256([]byte("task-boundary-capsule-001"))
	segBuilder := NewStreamSegmenter(taskID, 2*time.Second, ring)
	baseTime := time.Unix(1_796_000_000, 0)

	// 1. Feed 600 uncached Prompt Prefill tokens -> expects [0,256), [256,512), and 88 buffered.
	var prefillCount int
	for pos := uint32(0); pos < 600; pos++ {
		step := makeStepInput(pos, 2)
		emitted, err := segBuilder.PushPrefillStep(step, baseTime.Add(time.Duration(pos)*time.Millisecond), 100)
		if err != nil {
			t.Fatalf("PushPrefillStep(%d): %v", pos, err)
		}
		if emitted != nil {
			prefillCount++
		}
	}
	if prefillCount != 2 {
		t.Fatalf("expected 2 full 256-tok prefill segments so far, got %d", prefillCount)
	}

	// 2. Transition to streaming Decode: first decode token flushes partial prefill [512,600) first!
	for pos := uint32(600); pos < 900; pos++ {
		step := makeStepInput(pos, 10)
		if _, err := segBuilder.PushDecodeStep(step, baseTime.Add(time.Second), 101); err != nil {
			t.Fatalf("PushDecodeStep(%d): %v", pos, err)
		}
	}

	// 3. Test 2s window flush on remaining buffered decode tokens (pos 600..855 flushed at 256, 856..899 = 44 tokens buffered).
	winSeg, err := segBuilder.FlushWindow(baseTime.Add(4*time.Second), 102)
	if err != nil {
		t.Fatalf("FlushWindow: %v", err)
	}
	if winSeg == nil || winSeg.Header.StartTokenPos != 856 || winSeg.Header.EndTokenPos != 900 {
		t.Fatalf("expected 2s window flush for [856,900), got %+v", winSeg)
	}

	// 4. Finalize stream with [DONE] EOS token at pos 900.
	eosStep := makeStepInput(900, 10)
	finalSegs, err := segBuilder.FinalizeEOS(&eosStep, baseTime.Add(5*time.Second), 103)
	if err != nil {
		t.Fatalf("FinalizeEOS: %v", err)
	}
	if len(finalSegs) != 1 || !finalSegs[0].Header.HasEOS {
		t.Fatalf("expected terminal HasEOS segment, got %+v", finalSegs)
	}

	headers := segBuilder.EmittedHeaders()
	if len(headers) != 6 {
		t.Fatalf("expected 6 segments total, got %d", len(headers))
	}
	if err := dispatch.ValidateSegmentChain(headers, true); err != nil {
		t.Fatalf("ValidateSegmentChain failed: %v", err)
	}
	if headers[0].StartGDNCkptHash != dispatch.ZeroGDNStateHash || headers[0].StartConvTailHash != dispatch.ZeroConvTailHash {
		t.Fatalf("segment 0 did not enforce ZERO_STATE hashes")
	}

	// 5. Simulate H+2 VRF ~4s later: seg_0, seg_1, seg_2, seg_4, seg_5 are NOT sampled -> zeroize & release!
	// Capture internal ciphertext backing slice of seg_0 BEFORE zeroization to verify literal 0x00 memory wipe.
	seg0Digest := headers[0].Digest()
	seg1Digest := headers[1].Digest()
	seg3Digest := headers[3].Digest() // [600, 856) decode segment IS sampled!

	ring.mu.Lock()
	seg0CipherRef := ring.slots[seg0Digest].ciphertext
	seg2Digest := headers[2].Digest() // seg_2 is seg_3's immediate predecessor [512, 600)!
	seg2CipherRef := ring.slots[seg2Digest].ciphertext
	ring.mu.Unlock()

	for idx, hdr := range headers {
		if idx == 3 {
			continue
		}
		if err := ring.ResolveNotSampled(hdr.Digest(), 105); err != nil {
			t.Fatalf("ResolveNotSampled(%d): %v", idx, err)
		}
	}

	// Verify deterministic zeroization of prior segment ciphertext backing arrays!
	if !allZeroSlice(seg0CipherRef) || !allZeroSlice(seg2CipherRef) {
		t.Fatalf("expected seg_0 and predecessor seg_2 ciphertext backing memory to be 100%% zeroized")
	}

	// 6. Now seg_2 (immediate predecessor of seg_3) is completely erased.
	// Extract seg_3 and prove it opens and verifies 100% standalone using its encapsulated BoundaryCapsule!
	sampledOpening, err := ring.ExtractSampledOpening(seg3Digest, 105)
	if err != nil {
		t.Fatalf("ExtractSampledOpening(seg_3): %v", err)
	}
	if err := sampledOpening.VerifyStandalone(); err != nil {
		t.Fatalf("seg_3 VerifyStandalone failed after seg_2 erasure: %v", err)
	}
	expectedCapsuleAt600 := makeSyntheticCapsule(600)
	for l := 0; l < GDNLayers; l++ {
		if !bytes.Equal(sampledOpening.Capsule.GDNLayerStates[l], expectedCapsuleAt600.GDNLayerStates[l]) {
			t.Fatalf("GDN layer %d state corrupted in seg_3 capsule", l)
		}
	}
	for c := 0; c < ConvPrefixCols; c++ {
		if !bytes.Equal(sampledOpening.Capsule.ConvTailCols[c], expectedCapsuleAt600.ConvTailCols[c]) {
			t.Fatalf("conv1d prefix col %d corrupted in seg_3 capsule", c)
		}
	}
	_, _ = ring.HasSegment(seg1Digest)
}

func TestThreeWatermarksNVMeSpoolAdmissionBrakeAndChainHalt(t *testing.T) {
	spoolDir := t.TempDir()

	makeIndependentSeg := func(idx int) SegmentOpening {
		tid := sha256.Sum256([]byte(fmt.Sprintf("stream-%d", idx)))
		sb := NewStreamSegmenter(tid, 2*time.Second, nil)
		st := makeStepInput(0, 10)
		_, _ = sb.PushDecodeStep(st, time.Unix(1000, 0), uint64(100+idx))
		segs, err := sb.FinalizeEOS(nil, time.Unix(1001, 0), uint64(100+idx))
		if err != nil {
			t.Fatalf("FinalizeEOS(%d): %v", idx, err)
		}
		return segs[0]
	}

	// Collect 11 independent segments with identical encrypted SLPOPN\x02\n byte size so
	// 4 RAM slots + 6 NVMe slots = 10 exact slots (75% RAM = 3 slots, 90% Total = 9 slots, 100% = 10 slots).
	bySize := make(map[uint64][]SegmentOpening)
	var chosen []SegmentOpening
	var slotBytes uint64
	for idx := 0; idx < 128 && len(chosen) < 11; idx++ {
		op := makeIndependentSeg(idx)
		rawPlain, err := op.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary(%d): %v", idx, err)
		}
		if !bytes.Equal(rawPlain[:8], SLPOPNMagicV2[:]) {
			t.Fatalf("segment %d did not serialize as SLPOPN\\x02\\n", idx)
		}
		eb := uint64(len(rawPlain) + 16) // ChaCha20-Poly1305 AEAD tag is 16B
		bySize[eb] = append(bySize[eb], op)
		if len(bySize[eb]) == 11 {
			slotBytes = eb
			chosen = bySize[eb]
			break
		}
	}
	if len(chosen) < 11 {
		t.Fatalf("failed to find 11 equal-sized SLPOPN segments within 128 trials")
	}

	var brakeTransitions []bool
	var brakeMu sync.Mutex
	ring, err := NewSegmentRingBuffer(RingConfig{
		MaxRAMBytes:       4 * slotBytes,
		MaxNVMeSpoolBytes: 6 * slotBytes,
		SpoolDir:          spoolDir,
		HighWatermarkBps:  7500,
		BrakeWatermarkBps: 9000,
		OnAdmissionBrakeChange: func(active bool) {
			brakeMu.Lock()
			brakeTransitions = append(brakeTransitions, active)
			brakeMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewSegmentRingBuffer: %v", err)
	}
	defer ring.Close()

	var digests [][32]byte
	// Commit 4 segments -> crosses 75% RAM watermark (3/4 = 75%, 4/4 = 100% RAM) -> async NVMe spill!
	for i := 0; i < 4; i++ {
		d, err := ring.CommitSegment(chosen[i], uint64(200+i))
		if err != nil {
			t.Fatalf("CommitSegment(%d): %v", i, err)
		}
		digests = append(digests, d)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ring.WaitSpillIdle(ctx); err != nil {
		t.Fatalf("WaitSpillIdle: %v", err)
	}

	st := ring.Stats()
	if st.SpilledNVMeSegments == 0 {
		t.Fatalf("expected >=1 segment spilled to EncryptedNVMeSpool above 75%% RAM watermark, stats=%+v", st)
	}
	if st.AdmissionBrakeActive {
		t.Fatalf("AdmissionBrake must not engage at 40%% total capacity")
	}

	// Verify on-disk NVMe spool file is strictly encrypted (contains NO plaintext markers!).
	entries, err := os.ReadDir(spoolDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected encrypted .segenc files in spoolDir: %v", err)
	}
	diskBytes, err := os.ReadFile(filepath.Join(spoolDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("ReadFile spool: %v", err)
	}
	if bytes.Contains(diskBytes, []byte("SECRET_PLAINTEXT_ANCHOR")) || bytes.Contains(diskBytes, []byte("FP32_GDN_STATE_SNAPSHOT_")) {
		t.Fatalf("CRITICAL: plaintext leaked into NVMe spool file!")
	}

	// Commit segments 4..8 (reaching 9/10 = 90% total RAM + NVMe capacity) -> AdmissionBrake MUST engage!
	for i := 4; i < 9; i++ {
		d, err := ring.CommitSegment(chosen[i], uint64(200+i))
		if err != nil {
			t.Fatalf("CommitSegment(%d): %v", i, err)
		}
		digests = append(digests, d)
	}
	if !ring.AdmissionBrakeActive() || !errors.Is(ring.CheckNewTicketAdmission(), ErrAdmissionBrakeActive) {
		t.Fatalf("expected AdmissionBrakeActive == true at 90%% total capacity")
	}

	// Commit 10th segment (10/10 = 100% capacity, e.g. last in-flight stream finishing) -> succeeds.
	d9, err := ring.CommitSegment(chosen[9], 210)
	if err != nil {
		t.Fatalf("CommitSegment(9): %v", err)
	}
	digests = append(digests, d9)

	// Attempt 11th segment while all 10 are unresolved -> MUST fail with ErrRingCapacityExhausted, NEVER overwriting any of digests[0..9]!
	if _, err := ring.CommitSegment(chosen[10], 211); !errors.Is(err, ErrRingCapacityExhausted) {
		t.Fatalf("expected ErrRingCapacityExhausted at 100%% unresolved, got %v", err)
	}
	for i, d := range digests {
		if exists, _ := ring.HasSegment(d); !exists {
			t.Fatalf("unresolved segment %d was overwritten!", i)
		}
	}

	// Verify spilled segment 0 can still be decrypted & extracted standalone when sampled at H+2!
	extracted0, err := ring.ExtractSampledOpening(digests[0], 215)
	if err != nil {
		t.Fatalf("ExtractSampledOpening on NVMe-spilled segment 0: %v", err)
	}
	if err := extracted0.VerifyStandalone(); err != nil {
		t.Fatalf("VerifyStandalone on spilled segment 0: %v", err)
	}

	// Anchor segments 1..5 via 3s escape hatch, leaving 6..9 unanchored.
	ring.MarkAnchored(digests[1:6], 216, 1)

	// Test EXPIRED_CHAIN_HALT rejection when block timestamp gap <= 20,000 ms (e.g. 19,500 ms).
	if n, err := ring.ExpireUnanchoredOnChainHalt(1_000_000, 1_019_500); !errors.Is(err, ErrChainHaltNotProven) || n != 0 {
		t.Fatalf("expected ErrChainHaltNotProven for 19.5s gap, got n=%d err=%v", n, err)
	}

	// Resolve anchored segments 1, 2 as non-sampled at H+2 -> drops unresolved from 10 to 8 (80% < 90%) -> AdmissionBrake releases!
	if err := ring.ResolveNotSampled(digests[1], 218); err != nil {
		t.Fatalf("ResolveNotSampled(1): %v", err)
	}
	if err := ring.ResolveNotSampled(digests[2], 218); err != nil {
		t.Fatalf("ResolveNotSampled(2): %v", err)
	}
	if ring.AdmissionBrakeActive() {
		t.Fatalf("expected AdmissionBrake to release once occupancy dropped to 80%%")
	}

	// Release sampled segment 0 via valid >=2/3 staked Panel OpeningDAReceipt.
	var panelPrivs [3]*secp256k1.PrivateKey
	var panelPubs [3][]byte
	for i := 0; i < 3; i++ {
		pk, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		panelPrivs[i] = pk
		panelPubs[i] = pk.PubKey().SerializeCompressed()
	}
	daReceipt := dispatch.OpeningDAReceipt{
		ChainID:          "trueopen-devnet-1",
		TaskID:           extracted0.Header.TaskID,
		SegmentDigest:    digests[0],
		CiphertextSHA256: sha256.Sum256([]byte("ct")),
		KCTag:            sha256.Sum256([]byte("kc")),
	}
	rDigest := daReceipt.Digest()
	daReceipt.Votes = []dispatch.PanelCustodyVote{
		{VerifierIndex: 0, Signature: dispatch.SignDigest(panelPrivs[0], rDigest)},
		{VerifierIndex: 2, Signature: dispatch.SignDigest(panelPrivs[2], rDigest)},
	}
	if err := ring.ConfirmOpeningDAReceipt(digests[0], daReceipt, panelPubs); err != nil {
		t.Fatalf("ConfirmOpeningDAReceipt: %v", err)
	}
	if exists, _ := ring.HasSegment(digests[0]); exists {
		t.Fatalf("sampled segment 0 should be erased after >=2/3 OpeningDAReceipt")
	}

	// Now simulate true L5 consensus chain halt > 20s (25,000 ms gap): unanchored segments 6..9 expire cleanly,
	// while anchored segments 3..5 remain protected!
	expiredCount, err := ring.ExpireUnanchoredOnChainHalt(2_000_000, 2_025_000)
	if err != nil || expiredCount != 4 {
		t.Fatalf("expected 4 unanchored segments expired on 25s chain halt, got %d (err=%v)", expiredCount, err)
	}
	for _, anchoredDigest := range digests[3:6] {
		if exists, _ := ring.HasSegment(anchoredDigest); !exists {
			t.Fatalf("anchored segment should NOT be expired by unanchored chain halt cleanup")
		}
	}

	brakeMu.Lock()
	gotTransitions := len(brakeTransitions)
	brakeMu.Unlock()
	if gotTransitions < 2 {
		t.Fatalf("expected AdmissionBrake engage & release callbacks, got %v", brakeTransitions)
	}
}

func TestSegmentRingConcurrentRaceStress(t *testing.T) {
	ring, err := NewSegmentRingBuffer(RingConfig{
		MaxRAMBytes:       512 * 1024,
		MaxNVMeSpoolBytes: 4 << 20,
		SpoolDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewSegmentRingBuffer: %v", err)
	}
	defer ring.Close()

	const workers = 12
	const segsPerWorker = 10
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			tid := sha256.Sum256([]byte(fmt.Sprintf("race-worker-%d", workerIdx)))
			sb := NewStreamSegmenter(tid, 2*time.Second, ring)
			now := time.Unix(1_800_000_000, 0)
			for s := 0; s < segsPerWorker; s++ {
				step := makeStepInput(uint32(s), 7)
				if s == 0 {
					if _, err := sb.PushPrefillStep(step, now, 500); err != nil {
						t.Errorf("worker %d prefill: %v", workerIdx, err)
						return
					}
					continue
				}
				segs, err := sb.PushDecodeStep(step, now.Add(time.Duration(s)*3*time.Second), 501)
				if err != nil {
					t.Errorf("worker %d decode: %v", workerIdx, err)
					return
				}
				flushed, err := sb.FlushWindow(now.Add(time.Duration(s+2)*3*time.Second), 502)
				if err != nil {
					t.Errorf("worker %d flush: %v", workerIdx, err)
					return
				}
				for _, em := range segs {
					_ = ring.ResolveNotSampled(em.Header.Digest(), 505)
				}
				if flushed != nil {
					if s%3 == 0 {
						op, err := ring.ExtractSampledOpening(flushed.Header.Digest(), 505)
						if err != nil {
							t.Errorf("worker %d extract: %v", workerIdx, err)
							return
						}
						if err := op.VerifyStandalone(); err != nil {
							t.Errorf("worker %d standalone verify: %v", workerIdx, err)
							return
						}
					}
					_ = ring.ResolveNotSampled(flushed.Header.Digest(), 506)
				}
			}
			eosStep := makeStepInput(uint32(segsPerWorker), 7)
			finals, err := sb.FinalizeEOS(&eosStep, now.Add(time.Hour), 510)
			if err != nil {
				t.Errorf("worker %d finalize: %v", workerIdx, err)
				return
			}
			for _, f := range finals {
				_ = ring.ResolveNotSampled(f.Header.Digest(), 512)
			}
		}(w)
	}
	wg.Wait()

	st := ring.Stats()
	if st.UnresolvedSegments != 0 || st.UsedRAMBytes != 0 || st.UsedNVMeBytes != 0 {
		t.Fatalf("expected all segments cleanly released & zeroized, got stats=%+v", st)
	}
}

func TestCrossRepoGoVerifierCheckOpeningOnly64LayerSLPOPNAnd1ByteTamper(t *testing.T) {
	// 1. Verify Segment 0 (startPos == 0) 3-field BoundaryCapsuleRoot vs startPos > 0 4-field BoundaryCapsuleRoot.
	zeroCap := NewZeroBoundaryCapsule()
	if zeroCap.GDNCkptHash(0) != dispatch.ZeroGDNStateHash {
		t.Fatalf("GDNCkptHash(0) mismatch")
	}
	if zeroCap.ConvTailHash(0) != dispatch.ZeroConvTailHash {
		t.Fatalf("ConvTailHash(0) mismatch")
	}
	wantZeroRoot := dispatch.HashFields(
		DomainBoundaryCapsuleV1,
		dispatch.Uint32(0),
		dispatch.ZeroGDNStateHash[:],
		dispatch.ZeroConvTailHash[:],
	)
	if got := zeroCap.BoundaryCapsuleRoot(0); got != wantZeroRoot {
		t.Fatalf("3-field BoundaryCapsuleRoot(0) mismatch: got %x want %x", got, wantZeroRoot)
	}

	// 2. Build full 64-layer (48 linear GDN + 16 full attention) W8A8_E4M3_G128 segment opening [256, 260) + EOS
	// via cortex/internal/segmentring, round-trip through SegmentRingBuffer (encrypted RAM/NVMe -> SLPOPN\x02\n),
	// and adjudicate via compiled bls12_compute_1208/go_verifier --check-opening-only --require-eos!
	tmpDir := t.TempDir()
	fix, err := BuildSynthetic64LayerSLPOPNFixture(filepath.Join(tmpDir, "fixture"), 64, QuantSphereW8A8G128)
	if err != nil {
		t.Fatalf("BuildSynthetic64LayerSLPOPNFixture: %v", err)
	}
	if !bytes.Equal(fix.OpeningBytes[:8], SLPOPNMagicV2[:]) {
		t.Fatalf("expected SLPOPN\\x02\\n header, got %q", fix.OpeningBytes[:8])
	}
	if bytes.HasPrefix(fix.OpeningBytes, []byte("TOSG")) {
		t.Fatalf("legacy TOSG magic must be completely abolished")
	}

	ring, err := NewSegmentRingBuffer(RingConfig{
		MaxRAMBytes:       32 << 20,
		MaxNVMeSpoolBytes: 64 << 20,
		SpoolDir:          filepath.Join(tmpDir, "spool"),
	})
	if err != nil {
		t.Fatalf("NewSegmentRingBuffer: %v", err)
	}
	defer ring.Close()

	segDigest, err := ring.CommitSegment(fix.Opening, 800)
	if err != nil {
		t.Fatalf("CommitSegment(64-layer SLPOPN): %v", err)
	}
	extracted, err := ring.ExtractSampledOpening(segDigest, 802)
	if err != nil {
		t.Fatalf("ExtractSampledOpening: %v", err)
	}
	if err := extracted.VerifyStandalone(); err != nil {
		t.Fatalf("extracted 64-layer SLPOPN VerifyStandalone: %v", err)
	}
	roundTripSLPOPN, err := extracted.MarshalSLPOPNV2()
	if err != nil {
		t.Fatalf("extracted.MarshalSLPOPNV2: %v", err)
	}
	extractedPath := filepath.Join(tmpDir, "extracted.slpopn")
	if err := os.WriteFile(extractedPath, roundTripSLPOPN, 0o644); err != nil {
		t.Fatalf("WriteFile extracted.slpopn: %v", err)
	}

	// 3. Compile bls12_compute_1208/go_verifier in read-only mode into t.TempDir() (zero changes to bls12_compute_1208!).
	//    The go_verifier lives in the separate bls12_compute repository, which CI does not
	//    check out; TRUEOPEN_GO_VERIFIER_DIR names a checkout, and the test is skipped without one.
	goVerifierDir := os.Getenv("TRUEOPEN_GO_VERIFIER_DIR")
	if goVerifierDir == "" {
		t.Skip("TRUEOPEN_GO_VERIFIER_DIR not set: cross-repo go_verifier check skipped")
	}
	goVerifierDir = filepath.Clean(goVerifierDir)
	if _, err := os.Stat(filepath.Join(goVerifierDir, "go.mod")); err != nil {
		t.Fatalf("required cross-repo go_verifier directory missing at %s: %v", goVerifierDir, err)
	}
	verifierBin := filepath.Join(tmpDir, "go_verifier_bin")
	buildCmd := exec.Command("go", "build", "-C", goVerifierDir, "-mod=readonly", "-o", verifierBin, "./cmd/go_verifier")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build go_verifier (-mod=readonly): %v\n%s", err, string(out))
	}

	runCheckOpening := func(openingFile string) (int, string) {
		cmd := exec.Command(
			verifierBin,
			"--check-opening-only",
			"--registration", fix.RegDir,
			"--commit", fix.CommitPath,
			"--opening", openingFile,
			"--require-eos",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), string(out)
		}
		t.Fatalf("unexpected exec error: %v (%s)", err, string(out))
		return -1, ""
	}

	// Valid SLPOPN\x02\n from SegmentRingBuffer MUST return exit 0 (OPENING_VALID)!
	code, out := runCheckOpening(extractedPath)
	if code != 0 || !strings.Contains(out, "status=OPENING_VALID") {
		t.Fatalf("expected exit 0 OPENING_VALID from go_verifier, got exit=%d out=%s", code, out)
	}

	// 4. Tamper Case A: 1-byte flip directly in raw SLPOPN\x02\n binary container -> MUST return exit 30 (DATA_FAULT)!
	tamperedRaw := append([]byte(nil), roundTripSLPOPN...)
	tamperedRaw[len(tamperedRaw)-17] ^= 0x01
	tamperedRawPath := filepath.Join(tmpDir, "tampered_raw.slpopn")
	if err := os.WriteFile(tamperedRawPath, tamperedRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	codeA, outA := runCheckOpening(tamperedRawPath)
	if codeA != 30 || !strings.Contains(outA, "status=DATA_FAULT") {
		t.Fatalf("expected exit 30 DATA_FAULT on 1-byte raw SLPOPN tamper, got exit=%d out=%s", codeA, outA)
	}

	// 5. Tamper Case B: 1-byte flip inside a BoundaryCapsule fp32 GDN state leaf (valid zlib container, forged tensor)
	// -> MUST return exit 30 (DATA_FAULT)!
	forgedDoc, err := DecodeSLPOPNV2(roundTripSLPOPN)
	if err != nil {
		t.Fatalf("DecodeSLPOPNV2: %v", err)
	}
	capObj := forgedDoc["boundary_capsule"].(map[string]any)
	capLeaves := capObj["leaves"].([]any)
	leaf0 := capLeaves[0].(map[string]any)
	stBytes, err := base64.StdEncoding.DecodeString(leaf0["bytes_b64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	stBytes[0] ^= 0x80 // flip 1 bit in layer 0 GDN recurrent state
	leaf0["bytes_b64"] = base64.StdEncoding.EncodeToString(stBytes)
	forgedCapsuleSLPOPN, err := EncodeSLPOPNV2(forgedDoc, true)
	if err != nil {
		t.Fatalf("EncodeSLPOPNV2(forgedDoc): %v", err)
	}
	tamperedCapPath := filepath.Join(tmpDir, "tampered_capsule.slpopn")
	if err := os.WriteFile(tamperedCapPath, forgedCapsuleSLPOPN, 0o644); err != nil {
		t.Fatal(err)
	}
	codeB, outB := runCheckOpening(tamperedCapPath)
	if codeB != 30 || !strings.Contains(outB, "status=DATA_FAULT") {
		t.Fatalf("expected exit 30 DATA_FAULT on 1-byte GDN capsule tamper, got exit=%d out=%s", codeB, outB)
	}
}
