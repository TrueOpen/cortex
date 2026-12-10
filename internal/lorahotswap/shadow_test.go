package lorahotswap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func encodeBF16Slice(vals []float32) []byte {
	out := make([]byte, len(vals)*2)
	for i, v := range vals {
		binary.LittleEndian.PutUint16(out[i*2:(i+1)*2], Float32ToBF16RoundNearestEven(v))
	}
	return out
}

func TestCleanBaseWeightShadowZeroULPSub15msMultiTenantHotSwap(t *testing.T) {
	// 0. First verify mathematically why naive float subtraction fails 0-ulp in BF16:
	// w = 1.0 (0x3F80), delta = 0.1333 (0x3E08 -> 0.1328125):
	// bf16(1.0 + 0.1328125) = bf16(1.1328125) = 0x3F91 (1.1328125),
	// whereas for w = 1.0, delta = 0.005 (0x3BA4): bf16(1.0 + 0.005) = 1.0078125 (0x3F81);
	// subtracting 0.005 back gives bf16(1.0078125 - 0.005) = bf16(1.0028125) = 1.0000 or for delta=0.006 (0x3BC5 -> 0.006011963):
	wOrig := Float32ToBF16RoundNearestEven(1.0)
	dSmall := Float32ToBF16RoundNearestEven(0.006)
	wMerged := Float32ToBF16RoundNearestEven(BF16ToFloat32(wOrig) + BF16ToFloat32(dSmall))
	wNaiveSub := Float32ToBF16RoundNearestEven(BF16ToFloat32(wMerged) - BF16ToFloat32(dSmall))
	if wNaiveSub == wOrig {
		// wOdd = 0x3F81 (1 + 2^-7, odd LSB) + dHalfULP (2^-8, exact half-ulp) ties-to-even -> 0x3F82;
		// subtracting dHalfULP from 0x3F82 ties-to-even -> stays 0x3F82 != 0x3F81 (permanent 1-ulp drift!).
		wOdd := uint16(0x3F81) // 1 + 2^-7 (odd LSB)
		dHalfULP := Float32ToBF16RoundNearestEven(1.0 / 256.0)
		mOdd := Float32ToBF16RoundNearestEven(BF16ToFloat32(wOdd) + BF16ToFloat32(dHalfULP)) // ties to even -> 0x3F82 (1 + 2*2^-7)
		subOdd := Float32ToBF16RoundNearestEven(BF16ToFloat32(mOdd) - BF16ToFloat32(dHalfULP)) // 0x3F82 - half_ulp -> ties to even -> stays 0x3F82 != 0x3F81 (1-ulp permanent drift!)
		if subOdd == wOdd {
			t.Fatalf("expected IEEE-754 bf16 round-to-even non-associativity drift")
		}
	}

	// 1. Build multi-layer diffusion base model (16 layers x 4096 bf16 weights + 4 fp32 norm layers).
	const elemsPerLayer = 4096
	baseLayers := make(map[string]BaseLayerTensor)
	goldenSnapshots := make(map[string][]byte)

	for i := 0; i < 16; i++ {
		name := fmt.Sprintf("flux.double_blocks.%02d.img_attn.qkv.weight", i)
		vals := make([]float32, elemsPerLayer)
		for j := range vals {
			// Include odd-LSB bf16 values susceptible to float subtraction rounding drift!
			vals[j] = BF16ToFloat32(uint16(0x3F81) + uint16(j%31))
		}
		raw := encodeBF16Slice(vals)
		golden := append([]byte(nil), raw...)
		baseLayers[name] = BaseLayerTensor{Dtype: DtypeBF16, ActiveWeights: raw}
		goldenSnapshots[name] = golden
	}
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("flux.norm_final.%02d.weight", i)
		raw := make([]byte, 1024*4)
		for j := 0; j < 1024; j++ {
			binary.LittleEndian.PutUint32(raw[j*4:(j+1)*4], 0x3f800001+uint32(j))
		}
		golden := append([]byte(nil), raw...)
		baseLayers[name] = BaseLayerTensor{Dtype: DtypeFP32, ActiveWeights: raw}
		goldenSnapshots[name] = golden
	}

	shadow, err := NewCleanBaseWeightShadow("FLUX.2-klein-4B", baseLayers)
	if err != nil {
		t.Fatalf("NewCleanBaseWeightShadow: %v", err)
	}

	// 2. Rapidly switch across 100 distinct user private LoRAs (including exact half-ulp adversarial deltas!)
	// verifying every switch completes in < 15ms and leaves 0-ulp base pollution!
	halfULPVals := make([]float32, elemsPerLayer)
	for j := range halfULPVals {
		halfULPVals[j] = 1.0 / 256.0
	}
	halfULPBytes := encodeBF16Slice(halfULPVals)

	for order := 0; order < 100; order++ {
		adapterID := fmt.Sprintf("user-lora-sha256-%04d", order)
		targetLayer1 := fmt.Sprintf("flux.double_blocks.%02d.img_attn.qkv.weight", order%16)
		targetLayer2 := fmt.Sprintf("flux.double_blocks.%02d.img_attn.qkv.weight", (order+5)%16)

		deltas := []LoRALayerDelta{
			{LayerName: targetLayer1, Scale: 1.0, DeltaBytes: halfULPBytes},
			{LayerName: targetLayer2, Scale: 0.75, DeltaBytes: halfULPBytes},
		}
		elapsed, err := shadow.SwitchLoRA(adapterID, deltas)
		if err != nil {
			t.Fatalf("SwitchLoRA(%d): %v", order, err)
		}
		if elapsed > MaxHotSwapBudget {
			t.Fatalf("SwitchLoRA(%d) took %s, exceeding <15ms budget!", order, elapsed)
		}
		// While mounted, targetLayer1 must actually reflect the merged LoRA weights!
		if bytes.Equal(baseLayers[targetLayer1].ActiveWeights, goldenSnapshots[targetLayer1]) {
			t.Fatalf("order %d mounted LoRA did not modify active layer weights", order)
		}
	}

	// 3. Unmount final LoRA for a clean base-model diffusion order and verify 0-ulp bit-for-bit identity across ALL 20 layers!
	unmountDur, err := shadow.UnmountLoRA()
	if err != nil {
		t.Fatalf("UnmountLoRA: %v", err)
	}
	if unmountDur > MaxHotSwapBudget {
		t.Fatalf("UnmountLoRA took %s > 15ms", unmountDur)
	}
	if err := shadow.VerifyFullModelZeroULP(); err != nil {
		t.Fatalf("VerifyFullModelZeroULP failed: %v", err)
	}
	for name, golden := range goldenSnapshots {
		if !bytes.Equal(baseLayers[name].ActiveWeights, golden) {
			t.Fatalf("CRITICAL: 1+ ulp base weight pollution detected in layer %q after 100 LoRA switches!", name)
		}
	}
	st := shadow.Stats()
	if st.State != StateCleanReady || st.TotalMounts != 100 || st.TotalZeroULPRestores != 100 {
		t.Fatalf("unexpected shadow stats: %+v", st)
	}
}

func TestCleanBaseWeightShadowQuarantineFailClosedAndReload(t *testing.T) {
	layerName := "realvisxl.unet.down_0.attn.to_q"
	cleanBytes := encodeBF16Slice([]float32{1.0, 2.0, 3.0, 4.0})
	liveBuf := append([]byte(nil), cleanBytes...)

	shadow, err := NewCleanBaseWeightShadow("RealVisXL-V5.0", map[string]BaseLayerTensor{
		layerName: {Dtype: DtypeBF16, ActiveWeights: liveBuf},
	})
	if err != nil {
		t.Fatal(err)
	}

	delta := LoRALayerDelta{
		LayerName:  layerName,
		Scale:      1.0,
		DeltaBytes: encodeBF16Slice([]float32{0.5, 0.5, 0.5, 0.5}),
	}
	if _, err := shadow.MountLoRA("lora-a", []LoRALayerDelta{delta}); err != nil {
		t.Fatal(err)
	}

	// Simulate cosmic-ray / faulty GPU memory bit-flip inside the shadow buffer!
	shadow.mu.Lock()
	shadow.layers[layerName].shadowClean[0] ^= 0x01
	shadow.mu.Unlock()

	// Unmount MUST detect the 1-bit digest mismatch and quarantine the worker rather than allowing false slashing!
	if _, err := shadow.UnmountLoRA(); !errors.Is(err, ErrShadowQuarantined) {
		t.Fatalf("expected ErrShadowQuarantined on 1-bit shadow corruption, got %v", err)
	}
	if shadow.Stats().State != StateQuarantined {
		t.Fatalf("expected StateQuarantined")
	}
	// Any subsequent MountLoRA or SwitchLoRA while quarantined MUST fail closed!
	if _, err := shadow.SwitchLoRA("lora-b", []LoRALayerDelta{delta}); !errors.Is(err, ErrShadowQuarantined) {
		t.Fatalf("expected SwitchLoRA rejected while quarantined, got %v", err)
	}

	// Reload verified golden base weights -> exits quarantine back to StateCleanReady!
	if err := shadow.ReloadCleanBaseWeights(map[string][]byte{layerName: cleanBytes}); err != nil {
		t.Fatalf("ReloadCleanBaseWeights: %v", err)
	}
	if err := shadow.VerifyFullModelZeroULP(); err != nil {
		t.Fatalf("VerifyFullModelZeroULP after reload: %v", err)
	}
}

func TestCleanBaseWeightShadowConcurrentRaceStress(t *testing.T) {
	layerA := "wan.blocks.0.cross_attn.q"
	layerB := "wan.blocks.1.cross_attn.v"
	cleanA := encodeBF16Slice([]float32{1.25, -0.75, 2.5, 0.125})
	cleanB := encodeBF16Slice([]float32{-1.5, 3.25, 0.5, -2.0})

	shadow, err := NewCleanBaseWeightShadow("Wan-720p", map[string]BaseLayerTensor{
		layerA: {Dtype: DtypeBF16, ActiveWeights: append([]byte(nil), cleanA...)},
		layerB: {Dtype: DtypeBF16, ActiveWeights: append([]byte(nil), cleanB...)},
	})
	if err != nil {
		t.Fatal(err)
	}

	deltaA := encodeBF16Slice([]float32{0.1, -0.2, 0.3, -0.4})
	deltaB := encodeBF16Slice([]float32{-0.3, 0.4, -0.1, 0.2})

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				id := fmt.Sprintf("adapter-%d-%d", gid, i)
				if _, err := shadow.SwitchLoRA(id, []LoRALayerDelta{
					{LayerName: layerA, Scale: 0.8, DeltaBytes: deltaA},
					{LayerName: layerB, Scale: 1.2, DeltaBytes: deltaB},
				}); err != nil {
					t.Errorf("SwitchLoRA: %v", err)
					return
				}
				_ = shadow.Stats()
			}
		}(g)
	}
	wg.Wait()

	if _, err := shadow.UnmountLoRA(); err != nil {
		t.Fatalf("final UnmountLoRA: %v", err)
	}
	if err := shadow.VerifyFullModelZeroULP(); err != nil {
		t.Fatalf("final VerifyFullModelZeroULP: %v", err)
	}
}
