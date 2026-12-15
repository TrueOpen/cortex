package kvmirror

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

func TestDefaultProductionBudgetsAndStreamingMMRExactness(t *testing.T) {
	dual, err := NewDualHostKVMirror(InFlightKVRingConfig{}, SharedPrefixKVCacheConfig{})
	if err != nil {
		t.Fatalf("NewDualHostKVMirror: %v", err)
	}
	// 32 GiB / 64 KiB = 524,288 tokens = 32 * 16,384 tokens!
	if got, want := dual.InFlight.MaxCapacityTokens(), uint64(32*16384); got != want {
		t.Fatalf("default InFlightKVRing MaxCapacityTokens = %d, want %d (32x16k)", got, want)
	}
	sharedStats := dual.SharedPrefix.Stats()
	if sharedStats.MaxBytes != DefaultSharedPrefixCacheBytes || sharedStats.MaxGDNSnapshots != 64 {
		t.Fatalf("unexpected default SharedPrefixKVCache stats: %+v", sharedStats)
	}

	// Verify O(log N) incremental streamingMMR matches dispatch.MMRRootV1 bit-for-bit!
	ring, err := NewInFlightKVRing(InFlightKVRingConfig{
		KVBytesPerToken: 128,
		MaxTokens:       64,
	})
	if err != nil {
		t.Fatal(err)
	}
	streamID := sha256.Sum256([]byte("mmr-exactness-stream"))
	if err := ring.AdmitStream(streamID, 32); err != nil {
		t.Fatal(err)
	}
	var rawLeaves [][]byte
	for pos := uint32(0); pos < 25; pos++ {
		kv := bytes.Repeat([]byte{byte(pos + 1)}, 128)
		var ct [48]byte
		binary.BigEndian.PutUint32(ct[:4], pos)
		gotRoot, err := ring.AppendToken(streamID, pos, kv, ct)
		if err != nil {
			t.Fatalf("AppendToken(%d): %v", pos, err)
		}
		rawLeaves = append(rawLeaves, KVLeafPayload(pos, kv, ct))
		var wantRoot [32]byte
		copy(wantRoot[:], dispatch.MMRRootV1(DomainKVMirrorMMRV1, rawLeaves))
		if gotRoot != wantRoot {
			t.Fatalf("MMR mismatch at pos %d: got %x want %x", pos, gotRoot, wantRoot)
		}
	}
}

func Test32Concurrent16kStreamsZeroSelfEvictionAndBackpressure(t *testing.T) {
	const (
		numStreams      = 32
		tokensPerStream = 16384
		scaledKVBytes   = 64 // scaled per-token KV slice so 524,288 tokens = 32 MiB under -race
	)

	var brakeChanges []bool
	var brakeMu sync.Mutex
	dual, err := NewDualHostKVMirror(
		InFlightKVRingConfig{
			KVBytesPerToken: scaledKVBytes,
			MaxTokens:       numStreams * tokensPerStream, // exact 524,288 token budget
			OnAdmissionBrakeChange: func(active bool) {
				brakeMu.Lock()
				brakeChanges = append(brakeChanges, active)
				brakeMu.Unlock()
			},
		},
		SharedPrefixKVCacheConfig{
			MaxBytes:        256 * 1024, // intentionally tight to force aggressive LRU eviction in SharedPrefixKVCache!
			KVBytesPerToken: scaledKVBytes,
			MaxGDNSnapshots: 64,
		},
	)
	if err != nil {
		t.Fatalf("NewDualHostKVMirror: %v", err)
	}

	var streamIDs [numStreams][32]byte
	for s := 0; s < numStreams; s++ {
		streamIDs[s] = sha256.Sum256([]byte(fmt.Sprintf("thinking-stream-16k-%02d", s)))
		if err := dual.InFlight.AdmitStream(streamIDs[s], tokensPerStream); err != nil {
			t.Fatalf("AdmitStream(%d): %v", s, err)
		}
	}

	// 33rd stream MUST be rejected by AdmissionBrake without evicting ANY token from streams 0..31!
	extraStreamID := sha256.Sum256([]byte("overflow-stream-33"))
	if err := dual.InFlight.AdmitStream(extraStreamID, 256); !errors.Is(err, ErrInFlightKVAdmissionBrake) {
		t.Fatalf("expected 33rd stream to trigger ErrInFlightKVAdmissionBrake, got %v", err)
	}
	if !dual.InFlight.AdmissionBrakeActive() {
		t.Fatalf("expected InFlightKVRing AdmissionBrakeActive == true when full")
	}

	// Concurrently run all 32 16,384-token streams AND heavy SharedPrefixKVCache LRU churn!
	var wg sync.WaitGroup
	// Churner goroutines hammering SharedPrefixKVCache with thousands of evictions.
	stopChurn := make(chan struct{})
	var churnWG sync.WaitGroup
	for c := 0; c < 4; c++ {
		churnWG.Add(1)
		go func(cid int) {
			defer churnWG.Done()
			var blkToks [PrefixBlockTokens]uint32
			kvBlk := bytes.Repeat([]byte{0xAB}, scaledKVBytes*PrefixBlockTokens)
			var commits [PrefixBlockTokens][48]byte
			var iter uint32
			for {
				select {
				case <-stopChurn:
					return
				default:
					iter++
					blkToks[0] = uint32(cid)<<24 | iter
					_, _ = dual.SharedPrefix.PutBlock(fmt.Sprintf("tenant-%d", cid), "Qwen3.8-27B-FP8", [32]byte{}, blkToks, kvBlk, commits)
				}
			}
		}(c)
	}

	for s := 0; s < numStreams; s++ {
		wg.Add(1)
		go func(streamIdx int) {
			defer wg.Done()
			sid := streamIDs[streamIdx]
			kvBuf := make([]byte, scaledKVBytes)
			var ct [48]byte
			for pos := uint32(0); pos < tokensPerStream; pos++ {
				binary.BigEndian.PutUint32(kvBuf[0:4], uint32(streamIdx))
				binary.BigEndian.PutUint32(kvBuf[4:8], pos)
				binary.BigEndian.PutUint32(ct[0:4], uint32(streamIdx))
				binary.BigEndian.PutUint32(ct[4:8], pos)
				if _, err := dual.InFlight.AppendToken(sid, pos, kvBuf, ct); err != nil {
					t.Errorf("stream %d AppendToken(%d): %v", streamIdx, pos, err)
					return
				}
				if (pos+1)%dispatch.SubStreamSegmentTokens == 0 {
					segDig := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", streamIdx, pos)))
					if err := dual.InFlight.RegisterSegment(sid, segDig, pos+1-256, pos+1); err != nil {
						t.Errorf("stream %d RegisterSegment: %v", streamIdx, err)
						return
					}
				}
			}
		}(s)
	}
	wg.Wait()
	close(stopChurn)
	churnWG.Wait()

	// SharedPrefixKVCache experienced heavy LRU eviction, yet InFlightKVRing suffered ZERO evictions!
	inStats := dual.InFlight.Stats()
	shStats := dual.SharedPrefix.Stats()
	if inStats.EvictedTokens != 0 || inStats.ResidentLiveTokens != numStreams*tokensPerStream {
		t.Fatalf("expected 524,288 resident tokens and 0 evictions, got %+v", inStats)
	}
	if shStats.EvictedKVBlocks == 0 {
		t.Fatalf("expected SharedPrefixKVCache LRU evictions during churn, got %+v", shStats)
	}

	// Verify early tokens (pos 0, pos 1, pos 8192, pos 16383) of EVERY single one of the 32 streams are 100% intact!
	for s := 0; s < numStreams; s++ {
		for _, checkPos := range []uint32{0, 1, 4095, 8192, 16383} {
			kv, ct, err := dual.InFlight.ReadTokenKV(streamIDs[s], checkPos)
			if err != nil {
				t.Fatalf("stream %d early token %d missing/evicted: %v", s, checkPos, err)
			}
			if binary.BigEndian.Uint32(kv[0:4]) != uint32(s) || binary.BigEndian.Uint32(kv[4:8]) != checkPos {
				t.Fatalf("stream %d token %d KV corrupted", s, checkPos)
			}
			if binary.BigEndian.Uint32(ct[0:4]) != uint32(s) || binary.BigEndian.Uint32(ct[4:8]) != checkPos {
				t.Fatalf("stream %d token %d BLS12-381 C_t corrupted", s, checkPos)
			}
		}
	}

	// Finish stream 0 [DONE] and resolve all its 64 segments as non-sampled -> frees 16,384 slots and releases AdmissionBrake!
	if err := dual.InFlight.MarkStreamDone(streamIDs[0]); err != nil {
		t.Fatalf("MarkStreamDone(0): %v", err)
	}
	for pos := uint32(255); pos < tokensPerStream; pos += 256 {
		segDig := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", 0, pos)))
		if err := dual.InFlight.OnSegmentVRFNotSampled(streamIDs[0], segDig); err != nil {
			t.Fatalf("OnSegmentVRFNotSampled: %v", err)
		}
	}
	if dual.InFlight.AdmissionBrakeActive() {
		t.Fatalf("expected AdmissionBrake to clear once stream 0 released 16,384 slots")
	}
	if err := dual.InFlight.AdmitStream(extraStreamID, 256); err != nil {
		t.Fatalf("expected 33rd stream to be admitted after stream 0 release: %v", err)
	}
}

func TestSampledSegmentPrefixRefCountPinningAndImmediateSuffixRelease(t *testing.T) {
	ring, err := NewInFlightKVRing(InFlightKVRingConfig{
		KVBytesPerToken: 64,
		MaxTokens:       2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	sid := sha256.Sum256([]byte("sampled-prefix-pin-stream"))
	// Worst-case window 2048, actual generated 1024 (4 segments of 256 tokens).
	if err := ring.AdmitStream(sid, 2048); err != nil {
		t.Fatal(err)
	}

	for pos := uint32(0); pos < 1024; pos++ {
		kv := bytes.Repeat([]byte{byte(pos%251 + 1)}, 64)
		var ct [48]byte
		binary.BigEndian.PutUint32(ct[:4], pos)
		if _, err := ring.AppendToken(sid, pos, kv, ct); err != nil {
			t.Fatal(err)
		}
	}

	var segs [4][32]byte
	for k := uint32(0); k < 4; k++ {
		segs[k] = sha256.Sum256([]byte(fmt.Sprintf("seg-%d", k)))
		if err := ring.RegisterSegment(sid, segs[k], k*256, (k+1)*256); err != nil {
			t.Fatal(err)
		}
	}

	// Mark [DONE] -> releases unused 1024 slack immediately, while all 1024 generated tokens stay locked awaiting H+2 VRF.
	if err := ring.MarkStreamDone(sid); err != nil {
		t.Fatal(err)
	}
	if got := ring.Stats().ReservedOrPinnedTokens; got != 1024 {
		t.Fatalf("expected slack freed leaving 1024 locked tokens, got %d", got)
	}

	// H+2 VRF outcomes:
	// seg_0 [0,256)    -> NOT sampled
	// seg_1 [256,512)  -> SAMPLED (pins prefix [0,512))
	// seg_2 [512,768)  -> SAMPLED (pins prefix [0,768))
	// seg_3 [768,1024) -> NOT sampled
	if err := ring.OnSegmentVRFNotSampled(sid, segs[0]); err != nil {
		t.Fatal(err)
	}
	if err := ring.OnSegmentVRFSampled(sid, segs[1]); err != nil {
		t.Fatal(err)
	}
	if err := ring.OnSegmentVRFSampled(sid, segs[2]); err != nil {
		t.Fatal(err)
	}
	// Before tail seg_3 resolves, suffix [768,1024) must still be locked.
	if _, _, err := ring.ReadTokenKV(sid, 900); err != nil {
		t.Fatalf("token 900 released before tail VRF resolved: %v", err)
	}

	// Now tail seg_3 resolves NOT sampled -> suffix [768,1024) MUST be immediately zeroized and freed!
	if err := ring.OnSegmentVRFNotSampled(sid, segs[3]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ring.ReadTokenKV(sid, 768); !errors.Is(err, ErrTokenAlreadyReleased) {
		t.Fatalf("expected suffix token 768 freed immediately, got %v", err)
	}
	// Prefix [0, 512) pinned by BOTH seg_1 and seg_2 -> refCount == 2!
	if refs := ring.TokenPinRefCount(sid, 100); refs != 2 {
		t.Fatalf("expected token 100 refCount=2, got %d", refs)
	}
	// Mid-prefix [512, 768) pinned ONLY by seg_2 -> refCount == 1!
	if refs := ring.TokenPinRefCount(sid, 600); refs != 1 {
		t.Fatalf("expected token 600 refCount=1, got %d", refs)
	}

	// Confirm OpeningDAReceipt for seg_2 -> frees [512, 768) immediately while keeping [0, 512) pinned for seg_1!
	if err := ring.OnSegmentOpeningDAReceiptConfirmed(sid, segs[2]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ring.ReadTokenKV(sid, 600); !errors.Is(err, ErrTokenAlreadyReleased) {
		t.Fatalf("expected token 600 freed after seg_2 OpeningDAReceipt, got %v", err)
	}
	if refs := ring.TokenPinRefCount(sid, 100); refs != 1 {
		t.Fatalf("expected token 100 still pinned with refCount=1 for seg_1, got %d", refs)
	}
	if _, _, err := ring.ReadTokenKV(sid, 511); err != nil {
		t.Fatalf("expected token 511 still readable for seg_1: %v", err)
	}

	// Confirm OpeningDAReceipt for seg_1 -> frees remaining [0, 512) and cleans up stream completely!
	if err := ring.OnSegmentOpeningDAReceiptConfirmed(sid, segs[1]); err != nil {
		t.Fatal(err)
	}
	st := ring.Stats()
	if st.ActiveStreams != 0 || st.ResidentLiveTokens != 0 || st.ReservedOrPinnedTokens != 0 {
		t.Fatalf("expected 0 remaining tokens/streams after final OpeningDAReceipt, got %+v", st)
	}
}

func TestSharedPrefixTenantIsolationAnd64GDNHotSnapshots(t *testing.T) {
	salt := sha256.Sum256([]byte("node-local-secret-salt"))
	cache, err := NewSharedPrefixKVCache(SharedPrefixKVCacheConfig{
		MaxBytes:        64 << 20,
		KVBytesPerToken: 64,
		MaxGDNSnapshots: 64,
		NodeSalt:        salt,
	})
	if err != nil {
		t.Fatal(err)
	}

	var promptBlock [PrefixBlockTokens]uint32
	for i := 0; i < PrefixBlockTokens; i++ {
		promptBlock[i] = uint32(5000 + i)
	}
	kvData := bytes.Repeat([]byte{0x42}, 64*PrefixBlockTokens)
	var commits [PrefixBlockTokens][48]byte

	// Tenant A inserts shared persona card prefix block.
	keyA, err := cache.PutBlock("tenant-alpha", "Qwen3.8-27B-FP8", [32]byte{}, promptBlock, kvData, commits)
	if err != nil {
		t.Fatalf("PutBlock tenant-alpha: %v", err)
	}

	// Tenant B probes the EXACT same model_id, prevBlockKey, and tokenBlock16 -> MUST miss (0 side-channel leakage)!
	if _, hit := cache.LookupBlock("tenant-bravo", "Qwen3.8-27B-FP8", [32]byte{}, promptBlock, false); hit {
		t.Fatalf("CRITICAL: cross-tenant prefix cache hit leaked Tenant A's prompt to Tenant B!")
	}
	// Tenant A hits its own block.
	blkA, hitA := cache.LookupBlock("tenant-alpha", "Qwen3.8-27B-FP8", [32]byte{}, promptBlock, true)
	if !hitA || blkA.BlockKey != keyA {
		t.Fatalf("expected Tenant A to hit its own cached prefix block")
	}
	cache.ReleaseBlockPin(keyA)

	// GDN Hot Snapshot must enforce 512-token granularity.
	var gdnLayers [segmentring.GDNLayers][]byte
	var convCols [segmentring.ConvPrefixCols][]byte
	for i := range gdnLayers {
		gdnLayers[i] = bytes.Repeat([]byte{0x11}, 32)
	}
	for i := range convCols {
		convCols[i] = bytes.Repeat([]byte{0x22}, 16)
	}
	capSnap := segmentring.NewBoundaryCapsule(gdnLayers, convCols)

	if _, err := cache.PutGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, 256, capSnap, false); !errors.Is(err, ErrInvalidGDNSnapshotStride) {
		t.Fatalf("expected non-512 GDN snapshot to fail with ErrInvalidGDNSnapshotStride, got %v", err)
	}

	// Tenant A caches 512-tok GDN snapshot; Tenant B probing same 512-tok boundary MUST miss.
	if _, err := cache.PutGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, 512, capSnap, false); err != nil {
		t.Fatalf("PutGDNSnapshot(512): %v", err)
	}
	if _, ok := cache.AcquireGDNSnapshot("tenant-bravo", "Qwen3.8-27B-FP8", keyA, 512); ok {
		t.Fatalf("CRITICAL: cross-tenant GDN snapshot hit!")
	}

	// Pin snapshot #0 (512 tok), then insert 64 more snapshots (1024 .. 65*512) to exceed the 64-snapshot cap!
	snap0, ok := cache.AcquireGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, 512)
	if !ok {
		t.Fatalf("expected to acquire snapshot #0")
	}
	for i := uint32(2); i <= 65; i++ {
		if _, err := cache.PutGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, i*512, capSnap, false); err != nil {
			t.Fatalf("PutGDNSnapshot(%d): %v", i*512, err)
		}
	}

	st := cache.Stats()
	if st.CachedGDNSnapshots != 64 || st.EvictedGDNSnapshots == 0 {
		t.Fatalf("expected GDN snapshots capped at 64 with LRU eviction, got %+v", st)
	}
	// Snapshot #0 was ref-pinned, so it MUST still be resident, whereas unpinned oldest #1 (1024) was evicted!
	if _, stillThere := cache.AcquireGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, 1024); stillThere {
		t.Fatalf("expected oldest unpinned GDN snapshot (1024) to be evicted when cap 64 exceeded")
	}
	snap0Again, stillPinned := cache.AcquireGDNSnapshot("tenant-alpha", "Qwen3.8-27B-FP8", keyA, 512)
	if !stillPinned {
		t.Fatalf("ref-pinned GDN snapshot (512) was illegally evicted!")
	}
	cache.ReleaseGDNSnapshot(snap0.SnapshotKey)
	cache.ReleaseGDNSnapshot(snap0Again.SnapshotKey)
}

func TestRejectedOversizedAdmitStreamDoesNotSetStickyAdmissionBrake(t *testing.T) {
	ring, err := NewInFlightKVRing(InFlightKVRingConfig{
		KVBytesPerToken: 64,
		MaxTokens:       1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	oversizedID := sha256.Sum256([]byte("oversized-rejected-stream"))
	if err := ring.AdmitStream(oversizedID, 2048); !errors.Is(err, ErrInFlightKVAdmissionBrake) {
		t.Fatalf("expected ErrInFlightKVAdmissionBrake on oversized request, got %v", err)
	}
	if ring.AdmissionBrakeActive() {
		t.Fatal("CRITICAL C-S1: rejected oversized AdmitStream left a sticky permanent AdmissionBrake on an empty ring!")
	}
	normalID := sha256.Sum256([]byte("normal-admitted-stream"))
	if err := ring.AdmitStream(normalID, 256); err != nil {
		t.Fatalf("expected subsequent valid stream admitted cleanly, got %v", err)
	}
}
