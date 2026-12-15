package handraise

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

type stubBrake struct {
	active atomic.Bool
}

func (b *stubBrake) AdmissionBrakeActive() bool { return b.active.Load() }

func TestLosslessBF16KVCacheIronRuleAndDishonestAliasRejection(t *testing.T) {
	qwen27BSpec := ProfileSpec{
		ModelID:        "0101010101010101010101010101010101010101010101010101010101010101",
		ModelName:      "Qwen3.8-27B-FP8",
		ProfileVersion: 2,
		FromHeight:     1000,
		QuantSphere:    dispatch.QuantSphereW8A8G128,
		Track:          dispatch.TrackSLP9,
	}

	// 1. Implicit (omitted) --kv-cache-dtype in launch args -> MUST fail startup & handraise!
	implicitGate := NewNodeCapabilityGate(LocalNodeCapabilities{
		EnvClassID:       "sm90_h100_80gb",
		EngineLaunchArgs: []string{"vllm", "serve", "Qwen/Qwen3.8-27B-FP8", "--tensor-parallel-size", "1"},
		QuantSpheres:     map[string]bool{dispatch.QuantSphereW8A8G128: true},
		Tracks:           map[string]bool{dispatch.TrackSLP9: true},
	})
	if err := implicitGate.ValidateStartup([]ProfileSpec{qwen27BSpec}); !errors.Is(err, ErrImplicitOrFP8KVCacheForbidden) {
		t.Fatalf("expected implicit kv-cache-dtype rejection, got %v", err)
	}

	// 2. Explicit --kv-cache-dtype fp8 or auto -> MUST fail!
	for _, badFlag := range []string{"fp8", "fp8_e4m3", "auto"} {
		badGate := NewNodeCapabilityGate(LocalNodeCapabilities{
			EnvClassID:       "sm90_h100_80gb",
			KVCacheDtype:     badFlag,
			EngineLaunchArgs: []string{"--kv-cache-dtype=" + badFlag},
			QuantSpheres:     map[string]bool{dispatch.QuantSphereW8A8G128: true},
			Tracks:           map[string]bool{dispatch.TrackSLP9: true},
		})
		if err := badGate.CanHandraiseOrAccept(1500, qwen27BSpec); !errors.Is(err, ErrImplicitOrFP8KVCacheForbidden) {
			t.Fatalf("expected --kv-cache-dtype=%s rejection, got %v", badFlag, err)
		}
	}

	// 3. Dishonest aliasing 27B-FP8 -> 9B-NVFP4 -> MUST fail!
	aliasGate := NewNodeCapabilityGate(LocalNodeCapabilities{
		EnvClassID:         "sm90_h100_80gb",
		KVCacheDtype:       "bfloat16",
		EngineLaunchArgs:   []string{"--kv-cache-dtype", "bfloat16"},
		ServedModelWeights: map[string]string{"Qwen3.8-27B-FP8": "Qwen3.5-9B-NVFP4"},
		QuantSpheres:       map[string]bool{dispatch.QuantSphereW8A8G128: true},
		Tracks:             map[string]bool{dispatch.TrackSLP9: true},
	})
	if err := aliasGate.ValidateStartup([]ProfileSpec{qwen27BSpec}); !errors.Is(err, ErrDishonestModelAlias) {
		t.Fatalf("expected dishonest alias rejection, got %v", err)
	}

	// 4. TP=2 (2x5090) without fp32 AllGather reduction -> MUST fail; with FP32AllGatherReduction -> MUST pass!
	tp2Bad := NewNodeCapabilityGate(LocalNodeCapabilities{
		EnvClassID:             "sm120_2x5090_tp2",
		KVCacheDtype:           "bfloat16",
		EngineLaunchArgs:       []string{"--kv-cache-dtype", "bfloat16"},
		TPSize:                 2,
		FP32AllGatherReduction: false,
		QuantSpheres:           map[string]bool{dispatch.QuantSphereW8A8G128: true},
		Tracks:                 map[string]bool{dispatch.TrackSLP9: true},
	})
	if err := tp2Bad.CanHandraiseOrAccept(1500, qwen27BSpec); !errors.Is(err, ErrTP2RequiresFP32AllGather) {
		t.Fatalf("expected TP=2 missing fp32 AllGather rejection, got %v", err)
	}

	// 5. Honest explicit --kv-cache-dtype bfloat16 + TP=2 fp32 AllGather -> MUST pass!
	tp2Good := NewNodeCapabilityGate(LocalNodeCapabilities{
		EnvClassID:             "sm120_2x5090_tp2",
		KVCacheDtype:           "bfloat16",
		EngineLaunchArgs:       []string{"--kv-cache-dtype", "bfloat16"},
		TPSize:                 2,
		FP32AllGatherReduction: true,
		QuantSpheres:           map[string]bool{dispatch.QuantSphereW8A8G128: true, dispatch.QuantSphereW8A16: true},
		Tracks: map[string]bool{
			dispatch.TrackSLP9:               true,
			dispatch.TrackSLP9VL:             true,
			dispatch.TrackSLP9Enc:            true,
			dispatch.TrackIVC4DistilledVideo: true,
			dispatch.TrackSpeechTranscribeV1: true,
		},
	})
	if err := tp2Good.ValidateStartup([]ProfileSpec{qwen27BSpec}); err != nil {
		t.Fatalf("ValidateStartup failed on compliant bf16 KV node: %v", err)
	}
}

func TestProfileVersionFromHeightEnvClassAndTrackGates(t *testing.T) {
	brake := &stubBrake{}
	gate := NewNodeCapabilityGate(LocalNodeCapabilities{
		Operator:         "trueopen1worker",
		EnvClassID:       "sm90_h100_80gb_cuda126",
		KVCacheDtype:     "bfloat16",
		EngineLaunchArgs: []string{"--kv-cache-dtype=bfloat16"},
		QuantSpheres: map[string]bool{
			dispatch.QuantSphereW8A8G128: true,
			dispatch.QuantSphereW8A16:    true,
		},
		Tracks: map[string]bool{
			dispatch.TrackSLP9:               true,
			dispatch.TrackSLP9VL:             true,
			dispatch.TrackSLP9Enc:            true,
			dispatch.TrackIVC4DistilledVideo: true,
			dispatch.TrackSpeechTranscribeV1: true,
		},
	}, brake)

	ivc4Spec := ProfileSpec{
		ModelID:            "wan22-fastwan-720p",
		ModelName:          "Wan2.2-FastWan-720p",
		ProfileVersion:     4,
		FromHeight:         50_000,
		DeprecatedAtHeight: 100_000,
		Track:              dispatch.TrackIVC4DistilledVideo,
		RequiredEnvClassID: "sm90_h100_80gb_cuda126",
	}

	// Height < FromHeight -> rejected!
	if err := gate.CanHandraiseOrAccept(49_999, ivc4Spec); !errors.Is(err, ErrProfileNotYetActiveAtHeight) {
		t.Fatalf("expected ErrProfileNotYetActiveAtHeight at 49999, got %v", err)
	}
	// Height == FromHeight -> accepted!
	if err := gate.CanHandraiseOrAccept(50_000, ivc4Spec); err != nil {
		t.Fatalf("expected acceptance at activation height 50000: %v", err)
	}
	// Height >= DeprecatedAtHeight -> rejected!
	if err := gate.CanHandraiseOrAccept(100_000, ivc4Spec); !errors.Is(err, ErrProfileDeprecatedAtHeight) {
		t.Fatalf("expected ErrProfileDeprecatedAtHeight at 100000, got %v", err)
	}

	// Mismatched env_class_id (e.g. L40S profile offered to H100 node) -> rejected!
	l40sSpec := ivc4Spec
	l40sSpec.RequiredEnvClassID = "sm89_l40s_48gb_cuda126"
	if err := gate.CanHandraiseOrAccept(55_000, l40sSpec); !errors.Is(err, ErrEnvClassMismatch) {
		t.Fatalf("expected ErrEnvClassMismatch, got %v", err)
	}

	// Unsupported track -> rejected!
	unknownTrackSpec := ivc4Spec
	unknownTrackSpec.Track = "UNKNOWN_FUTURE_TRACK_V99"
	if err := gate.CanHandraiseOrAccept(55_000, unknownTrackSpec); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported, got %v", err)
	}

	// AdmissionBrake engaged -> rejected!
	brake.active.Store(true)
	if err := gate.CanHandraiseOrAccept(55_000, ivc4Spec); !errors.Is(err, ErrAdmissionBrakeEngaged) {
		t.Fatalf("expected ErrAdmissionBrakeEngaged when brake active, got %v", err)
	}
}

func TestVerifier60PercentInFlightWorkUnitGateAndRaceStress(t *testing.T) {
	capGate := NewNodeCapabilityGate(LocalNodeCapabilities{
		EnvClassID:       "sm90_h100_80gb",
		KVCacheDtype:     "bfloat16",
		EngineLaunchArgs: []string{"--kv-cache-dtype", "bfloat16"},
		QuantSpheres:     map[string]bool{dispatch.QuantSphereW8A8G128: true},
		Tracks:           map[string]bool{dispatch.TrackIVC4DistilledVideo: true, dispatch.TrackSLP9VL: true},
	})

	// Epoch capacity = 10,000 units -> 60% cap = 6,000 units!
	vGate := NewVerifierWorkGate(10_000, capGate)
	spec := ProfileSpec{
		ModelID:            "wan22-720p",
		ModelName:          "Wan2.2-720p",
		ProfileVersion:     3,
		FromHeight:         100,
		Track:              dispatch.TrackIVC4DistilledVideo,
		RequiredEnvClassID: "sm90_h100_80gb",
	}

	admitted, taken, _, err := vGate.TryAdmitHandraise(200, "task-video-1", 2, 3500, spec)
	if err != nil || !admitted || !taken {
		t.Fatalf("expected task-video-1 (3500/6000) admitted: admitted=%v err=%v", admitted, err)
	}
	admitted, taken, _, err = vGate.TryAdmitHandraise(200, "task-video-2", 2, 2500, spec)
	if err != nil || !admitted || !taken {
		t.Fatalf("expected task-video-2 (6000/6000 = exact 60%%) admitted: admitted=%v err=%v", admitted, err)
	}
	// Duplicate call for already-admitted round is idempotent without double counting!
	admitted, taken, _, err = vGate.TryAdmitHandraise(200, "task-video-2", 2, 2500, spec)
	if err != nil || !admitted || taken {
		t.Fatalf("expected idempotent re-check on task-video-2")
	}

	// Adding even 1 more unit (6001 > 6000 = 60.01%) MUST be suppressed!
	admitted, _, reason, err := vGate.TryAdmitHandraise(200, "task-video-3", 2, 1, spec)
	if err != nil || admitted || reason == "" {
		t.Fatalf("expected 60%% gate suppression at 6001/10000, got admitted=%v err=%v", admitted, err)
	}

	// Release task-video-1 (3500 units) -> inFlight drops to 2500 -> task-video-3 (2000 units) now fits!
	vGate.Release("task-video-1", 2)
	admitted, taken, _, err = vGate.TryAdmitHandraise(200, "task-video-3", 2, 2000, spec)
	if err != nil || !admitted || !taken {
		t.Fatalf("expected task-video-3 admitted after release")
	}
	vGate.Release("task-video-2", 2)
	vGate.Release("task-video-3", 2)

	// Concurrent -race stress: 32 goroutines competing for 60% cap (6,000 / 10,000);
	// assert inFlightWorkUnits NEVER exceeds 6,000!
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for iter := 0; iter < 50; iter++ {
				tid := fmt.Sprintf("race-task-%d-%d", gid, iter)
				ok, reserved, _, err := vGate.TryAdmitHandraise(200, tid, 2, 1200, spec)
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				st := vGate.Stats()
				if st.InFlightWorkUnits > 6000 {
					t.Errorf("CRITICAL: InFlightWorkUnits=%d exceeded 60%% cap (6000)!", st.InFlightWorkUnits)
				}
				if ok && reserved {
					vGate.Release(tid, 2)
				}
			}
		}(g)
	}
	wg.Wait()

	if st := vGate.Stats(); st.InFlightWorkUnits != 0 || st.ActiveDuties != 0 {
		t.Fatalf("expected 0 in-flight units after release, got %+v", st)
	}

	// Verify homogeneous pool filter and 3.5*W deadline scaling helpers.
	filtered := FilterHomogeneousPool([]dispatch.EnvClassMember{
		{Slot: 7, Weight: 100, EnvClassID: "sm90_h100_80gb"},
		{Slot: 3, Weight: 100, EnvClassID: "sm89_l40s_48gb"},
		{Slot: 2, Weight: 50, EnvClassID: "sm90_h100_80gb"},
	}, "sm90_h100_80gb")
	if len(filtered) != 2 || filtered[0].Slot != 2 || filtered[1].Slot != 7 {
		t.Fatalf("unexpected homogeneous pool filtering result: %+v", filtered)
	}
	if dl := ScaledDeadlineBlocks(10, 200, 100); dl != 70 { // ceil(3.5 * 10 * 200 / 100) = 70
		t.Fatalf("expected scaled deadline 70 blocks, got %d", dl)
	}
}

func TestValidateLocalModelAliasConfigSanityCheck(t *testing.T) {
	if err := ValidateLocalModelAliasConfigSanityCheck("Qwen3.8-27B-FP8", "RedHatAI/Qwen3.8-27B-FP8-dynamic"); err != nil {
		t.Fatalf("expected valid FP8 alias config to pass: %v", err)
	}
	// R2-CX-09: 8-bit GPTQ / AWQ checkpoints under BF16/FP16/FP8 must NOT hard-fail startup, only emit an advisory warning!
	for _, ok8Bit := range []string{"Qwen3.8-27B-GPTQ-8bit", "Qwen3.8-27B-AWQ-int8", "Llama-3-70B-GPTQ"} {
		if err := ValidateLocalModelAliasConfigSanityCheck("Qwen3.8-27B-BF16", ok8Bit); err != nil && ok8Bit != "Llama-3-70B-GPTQ" {
			t.Fatalf("expected 8-bit GPTQ/AWQ checkpoint %q not to hard-fail startup sanity check: %v", ok8Bit, err)
		}
		if warn := ModelAliasConfigWarning("Qwen3.8-27B-BF16", ok8Bit); warn == "" {
			t.Fatalf("expected advisory warning for GPTQ/AWQ checkpoint %q", ok8Bit)
		}
	}
	// Unambiguous 4-bit tokens (including 4-bit GPTQ/AWQ) and parameter downgrades MUST still fail!
	for _, bad := range []string{
		"Qwen3.8-27B-NVFP4",
		"Qwen3.8-27B-FP4",
		"Qwen3.8-27B-INT4",
		"Qwen3.8-27B-GPTQ-Int4",
		"Qwen3.8-27B-AWQ-4bit",
		"Qwen3.8-27B-4-bit",
		"Qwen3.8-27B-w4a16",
		"Qwen3.8-27B-w4a8",
		"Qwen3.8-27B-nf4",
		"Qwen3.8-27B-q4_k_m",
		"Qwen3.8-9B-BF16",
	} {
		if err := ValidateLocalModelAliasConfigSanityCheck("Qwen3.8-27B-BF16", bad); !errors.Is(err, ErrDishonestModelAlias) {
			t.Fatalf("expected 4-bit or smaller-param alias %q to be rejected, got %v", bad, err)
		}
	}
	if err := CheckLocalBF16KVCacheConfig("Qwen3.8-27B-FP8", "FP8", []string{"--kv-cache-dtype", "bfloat16"}, "bfloat16"); err != nil {
		t.Fatalf("expected explicit bfloat16 KV cache config to pass: %v", err)
	}
}
