package handraise

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/TrueOpen/wire/dispatch"
)

var (
	ErrImplicitOrFP8KVCacheForbidden = errors.New("handraise: lossless *-FP8 / W8A16 / W8A8_E4M3_G128 tier requires explicit --kv-cache-dtype bfloat16 (implicit/fp8 KV cache forbidden)")
	ErrDishonestModelAlias           = errors.New("handraise: dishonest model aliasing detected (ADR-0047 iron rule 1)")
	ErrTP2RequiresFP32AllGather      = errors.New("handraise: TP>1 lossless tier requires fp32 AllGather reduction")
	ErrProfileNotYetActiveAtHeight   = errors.New("handraise: ProfileVersion not yet active at current block height (< from_height)")
	ErrProfileDeprecatedAtHeight     = errors.New("handraise: ProfileVersion deprecated at current block height")
	ErrEnvClassMismatch              = errors.New("handraise: local env_class_id does not match required homogeneous profile env_class_id")
	ErrCapabilityUnsupported         = errors.New("handraise: node lacks required quantization sphere or verification track capability")
	ErrAdmissionBrakeEngaged         = errors.New("handraise: admission brake engaged (>=90% segment ring or InFlightKVRing backpressure)")
)

// AdmissionBrakeSource reports whether local memory/spool backpressure forbids new work.
type AdmissionBrakeSource interface {
	AdmissionBrakeActive() bool
}

// ProfileSpec captures the chain-activated ProfileVersion capability & height requirements.
type ProfileSpec struct {
	ModelID            string
	ModelName          string
	ProfileVersion     uint32
	FromHeight         uint64
	DeprecatedAtHeight uint64
	QuantSphere        string // e.g. dispatch.QuantSphereW8A16, dispatch.QuantSphereW8A8G128, "NVFP4"
	Track              string // e.g. slp9, slp9-vl, slp9-enc, ivc4, SPEECH_TRANSCRIBE_V1, IVC_STEP_SAMPLE_V1, SPEECH_GENERATION_V1
	RequiredEnvClassID string // homogeneous GPU microarchitecture group (e.g. sm90_h100_80gb)
	RequireBF16KVCache bool
}

// LocalNodeCapabilities describes the local Cortex Worker / Verifier hardware, engine flags,
// and registered verification / quantization capabilities.
type LocalNodeCapabilities struct {
	Operator               string
	EnvClassID             string
	KVCacheDtype           string
	EngineLaunchArgs       []string
	ServedModelWeights     map[string]string
	QuantSpheres           map[string]bool
	Tracks                 map[string]bool
	TPSize                 int
	FP32AllGatherReduction bool
}

// IsLosslessTier reports whether a model / quantization tier falls under ADR-0047's lossless
// precision iron rule (*-FP8, W8A16, W8A8_E4M3_G128), which MUST lock --kv-cache-dtype bfloat16.
func IsLosslessTier(modelName, quantSphere string) bool {
	qs := strings.ToUpper(strings.TrimSpace(quantSphere))
	switch qs {
	case strings.ToUpper(dispatch.QuantSphereW8A16),
		strings.ToUpper(dispatch.QuantSphereW8A8G128),
		"FP8", "BF16", "BFLOAT16", "FP16":
		return true
	}
	upperName := strings.ToUpper(strings.TrimSpace(modelName))
	if strings.Contains(upperName, "NVFP4") {
		return false
	}
	if strings.HasSuffix(upperName, "-FP8") || strings.Contains(upperName, "-FP8-") || strings.Contains(upperName, "W8A16") || strings.Contains(upperName, "W8A8") {
		return true
	}
	return false
}

// ValidateLocalModelAliasConfigSanityCheck is a local operator startup self-check (lint)
// catching accidental model-name alias typos in local cortex YAML configuration (e.g. mapping a
// local *-FP8 / W8A16 / W8A8 / BF16 / FP16 label to a 4-bit label or smaller parameter count).
// NOTE (C-S2 / N-S5): Self-reported YAML strings do NOT enforce honesty against a dishonest
// operator; real enforcement comes solely from sampled audit commitments.
func ValidateLocalModelAliasConfigSanityCheck(advertisedModel, servedWeights string) error {
	adv := strings.TrimSpace(advertisedModel)
	srv := strings.TrimSpace(servedWeights)
	if adv == "" || srv == "" {
		return nil
	}
	if err := dispatch.ValidateHonestModelMapping(adv, srv); err != nil {
		return fmt.Errorf("%w: %v", ErrDishonestModelAlias, err)
	}
	advUpper := strings.ToUpper(adv)
	srvUpper := strings.ToUpper(srv)
	isLowBitSrv := strings.Contains(srvUpper, "NVFP4") ||
		strings.Contains(srvUpper, "FP4") ||
		strings.Contains(srvUpper, "INT4") ||
		strings.Contains(srvUpper, "4BIT") ||
		strings.Contains(srvUpper, "4-BIT") ||
		strings.Contains(srvUpper, "W4A16") ||
		strings.Contains(srvUpper, "W4A8") ||
		strings.Contains(srvUpper, "NF4") ||
		strings.Contains(srvUpper, "Q4_") ||
		strings.Contains(srvUpper, "AWQ") ||
		strings.Contains(srvUpper, "GPTQ")
	if (strings.Contains(advUpper, "-FP8") || strings.Contains(advUpper, "W8A8") || strings.Contains(advUpper, "W8A16") || strings.Contains(advUpper, "BF16") || strings.Contains(advUpper, "FP16")) && isLowBitSrv {
		return fmt.Errorf("%w: advertised lossless %q mapped to %q", ErrDishonestModelAlias, advertisedModel, servedWeights)
	}
	return nil
}

// ValidateHonestModelMapping is a deprecated alias for ValidateLocalModelAliasConfigSanityCheck.
func ValidateHonestModelMapping(advertisedModel, servedWeights string) error {
	return ValidateLocalModelAliasConfigSanityCheck(advertisedModel, servedWeights)
}

// ParseEngineKVCacheDtype extracts --kv-cache-dtype from vLLM/engine CLI arguments.
func ParseEngineKVCacheDtype(launchArgs []string) (val string, explicit bool, conflict bool) {
	for i := 0; i < len(launchArgs); i++ {
		arg := strings.TrimSpace(launchArgs[i])
		var found string
		var matched bool
		if arg == "--kv-cache-dtype" || arg == "--kv_cache_dtype" {
			if i+1 < len(launchArgs) {
				found = strings.TrimSpace(launchArgs[i+1])
				i++
			}
			matched = true
		} else if strings.HasPrefix(arg, "--kv-cache-dtype=") {
			found = strings.TrimSpace(strings.TrimPrefix(arg, "--kv-cache-dtype="))
			matched = true
		} else if strings.HasPrefix(arg, "--kv_cache_dtype=") {
			found = strings.TrimSpace(strings.TrimPrefix(arg, "--kv_cache_dtype="))
			matched = true
		}
		if matched {
			if explicit && !strings.EqualFold(val, found) {
				return "", true, true
			}
			val = found
			explicit = true
		}
	}
	return val, explicit, false
}

// CheckLocalBF16KVCacheConfig is a local operator startup self-check verifying that local YAML
// launch args / reported dtype explicitly lock `--kv-cache-dtype bfloat16` on lossless tiers so
// an honest operator does not accidentally incur fp8-KV drift self-faults. It is NOT a remote
// attestation of what a dishonest Worker's engine loaded (C-S2).
func CheckLocalBF16KVCacheConfig(modelName, quantSphere string, launchArgs []string, reportedKVCacheDtype string) error {
	if !IsLosslessTier(modelName, quantSphere) {
		return nil
	}
	argVal, explicitInArgs, conflict := ParseEngineKVCacheDtype(launchArgs)
	if conflict {
		return fmt.Errorf("%w: conflicting --kv-cache-dtype flags in engine launch args", ErrImplicitOrFP8KVCacheForbidden)
	}
	if len(launchArgs) > 0 {
		if !explicitInArgs || strings.ToLower(argVal) != "bfloat16" {
			return fmt.Errorf("%w: engine args must explicitly pass --kv-cache-dtype bfloat16 (got %q, explicit=%v)",
				ErrImplicitOrFP8KVCacheForbidden, argVal, explicitInArgs)
		}
	}
	rep := strings.ToLower(strings.TrimSpace(reportedKVCacheDtype))
	if len(launchArgs) == 0 && rep != "bfloat16" {
		return fmt.Errorf("%w: runtime kv_cache_dtype must be locked to bfloat16, got %q", ErrImplicitOrFP8KVCacheForbidden, reportedKVCacheDtype)
	}
	if rep != "" && rep != "bfloat16" {
		return fmt.Errorf("%w: engine runtime reported kv_cache_dtype=%q != bfloat16", ErrImplicitOrFP8KVCacheForbidden, reportedKVCacheDtype)
	}
	return nil
}

// EnforceLosslessBF16KVCache is a compatibility alias for CheckLocalBF16KVCacheConfig.
func EnforceLosslessBF16KVCache(modelName, quantSphere string, launchArgs []string, reportedKVCacheDtype string) error {
	return CheckLocalBF16KVCacheConfig(modelName, quantSphere, launchArgs, reportedKVCacheDtype)
}

// NodeCapabilityGate enforces startup precision checks, ProfileVersion / from_height activation,
// homogeneous env_class_id matching, verification track support, and AdmissionBrake backpressure.
type NodeCapabilityGate struct {
	mu      sync.RWMutex
	caps    LocalNodeCapabilities
	brakes  []AdmissionBrakeSource
}

// NewNodeCapabilityGate constructs a thread-safe capability and height gate.
func NewNodeCapabilityGate(caps LocalNodeCapabilities, brakes ...AdmissionBrakeSource) *NodeCapabilityGate {
	return &NodeCapabilityGate{
		caps:   cloneNodeCapabilities(caps),
		brakes: append([]AdmissionBrakeSource(nil), brakes...),
	}
}

func cloneNodeCapabilities(in LocalNodeCapabilities) LocalNodeCapabilities {
	out := in
	out.EngineLaunchArgs = append([]string(nil), in.EngineLaunchArgs...)
	if in.ServedModelWeights != nil {
		out.ServedModelWeights = make(map[string]string, len(in.ServedModelWeights))
		for k, v := range in.ServedModelWeights {
			out.ServedModelWeights[k] = v
		}
	}
	if in.QuantSpheres != nil {
		out.QuantSpheres = make(map[string]bool, len(in.QuantSpheres))
		for k, v := range in.QuantSpheres {
			out.QuantSpheres[k] = v
		}
	}
	if in.Tracks != nil {
		out.Tracks = make(map[string]bool, len(in.Tracks))
		for k, v := range in.Tracks {
			out.Tracks[k] = v
		}
	}
	return out
}

// Capabilities returns a deep copy of the gate's configured LocalNodeCapabilities.
func (g *NodeCapabilityGate) Capabilities() LocalNodeCapabilities {
	if g == nil {
		return LocalNodeCapabilities{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return cloneNodeCapabilities(g.caps)
}

// ValidateStartup checks all configured profiles at daemon boot, refusing startup immediately
// if any lossless tier implicitly enables fp8 KV cache, aliases dishonestly, or lacks TP=2 fp32 AllGather.
func (g *NodeCapabilityGate) ValidateStartup(configuredProfiles []ProfileSpec) error {
	g.mu.RLock()
	defer g.mu.RUnlock()

	for _, spec := range configuredProfiles {
		if err := g.checkStaticProfileLocked(spec); err != nil {
			return fmt.Errorf("startup gate rejected profile %s@v%d: %w", spec.ModelName, spec.ProfileVersion, err)
		}
	}
	return nil
}

// CanHandraiseOrAccept verifies that spec is active at currentHeight, local capabilities match
// (bf16 KV lock, quant sphere, verification track, exact env_class_id), and no AdmissionBrake is active.
func (g *NodeCapabilityGate) CanHandraiseOrAccept(currentHeight uint64, spec ProfileSpec) error {
	if g == nil {
		return nil
	}
	if spec.ProfileVersion == 0 {
		return fmt.Errorf("handraise: ProfileVersion must be >= 1")
	}
	if currentHeight < spec.FromHeight {
		return fmt.Errorf("%w: profile %s@v%d activates at height %d, current=%d",
			ErrProfileNotYetActiveAtHeight, spec.ModelID, spec.ProfileVersion, spec.FromHeight, currentHeight)
	}
	if spec.DeprecatedAtHeight > 0 && currentHeight >= spec.DeprecatedAtHeight {
		return fmt.Errorf("%w: profile %s@v%d deprecated at height %d, current=%d",
			ErrProfileDeprecatedAtHeight, spec.ModelID, spec.ProfileVersion, spec.DeprecatedAtHeight, currentHeight)
	}

	g.mu.RLock()
	for _, b := range g.brakes {
		if b != nil && b.AdmissionBrakeActive() {
			g.mu.RUnlock()
			return ErrAdmissionBrakeEngaged
		}
	}
	err := g.checkStaticProfileLocked(spec)
	g.mu.RUnlock()
	return err
}

func (g *NodeCapabilityGate) checkStaticProfileLocked(spec ProfileSpec) error {
	if served, ok := g.caps.ServedModelWeights[spec.ModelName]; ok {
		if err := ValidateLocalModelAliasConfigSanityCheck(spec.ModelName, served); err != nil {
			return err
		}
	}
	if served, ok := g.caps.ServedModelWeights[spec.ModelID]; ok {
		if err := ValidateLocalModelAliasConfigSanityCheck(spec.ModelName, served); err != nil {
			return err
		}
	}

	needBF16KV := spec.RequireBF16KVCache || IsLosslessTier(spec.ModelName, spec.QuantSphere)
	if needBF16KV {
		effectiveName := spec.ModelName
		if effectiveName == "" {
			effectiveName = "LOSSLESS-FP8"
		}
		if err := CheckLocalBF16KVCacheConfig(effectiveName, spec.QuantSphere, g.caps.EngineLaunchArgs, g.caps.KVCacheDtype); err != nil {
			return err
		}
		if g.caps.TPSize > 1 && !g.caps.FP32AllGatherReduction {
			return fmt.Errorf("%w: TP=%d without fp32 AllGather reduction", ErrTP2RequiresFP32AllGather, g.caps.TPSize)
		}
	}

	if spec.QuantSphere != "" && !g.caps.QuantSpheres[spec.QuantSphere] {
		return fmt.Errorf("%w: missing quantization sphere %q", ErrCapabilityUnsupported, spec.QuantSphere)
	}
	if spec.Track != "" && !g.caps.Tracks[spec.Track] {
		return fmt.Errorf("%w: missing verification track %q", ErrCapabilityUnsupported, spec.Track)
	}
	if spec.RequiredEnvClassID != "" && g.caps.EnvClassID != spec.RequiredEnvClassID {
		return fmt.Errorf("%w: local=%q required=%q", ErrEnvClassMismatch, g.caps.EnvClassID, spec.RequiredEnvClassID)
	}
	return nil
}
