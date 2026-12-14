package handraise

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/TrueOpen/wire/dispatch"
)

var (
	ErrImplicitOrFP8KVCacheForbidden = errors.New("handraise: lossless *-FP8 / W8A16 / W8A8_E4M3_G128 tier requires explicit --kv-cache-dtype bfloat16 in local config")
	ErrDishonestModelAlias           = errors.New("handraise: local model alias configuration mismatch (lossless tier mapped to 4-bit or smaller parameter label)")
	ErrTP2RequiresFP32AllGather      = errors.New("handraise: TP>1 lossless tier requires fp32 AllGather reduction in local config")
	ErrProfileNotYetActiveAtHeight   = errors.New("handraise: ProfileVersion not yet active at current block height (< from_height)")
	ErrProfileDeprecatedAtHeight     = errors.New("handraise: ProfileVersion deprecated at current block height")
	ErrEnvClassMismatch              = errors.New("handraise: local env_class_id does not match required homogeneous profile env_class_id")
	ErrCapabilityUnsupported         = errors.New("handraise: node lacks required quantization sphere or verification track capability")
	ErrAdmissionBrakeEngaged         = errors.New("handraise: admission brake engaged (>=90% segment ring or InFlightKVRing backpressure)")
	// ErrProfileTokenizerWarming is a WorkerProfileHold refusal: the profile's tokenizer
	// vocabulary is still on its first load, so a Worker order taken now would be built from
	// the engine's per-token bytes. It is transient, like the admission brake.
	ErrProfileTokenizerWarming = errors.New("handraise: profile tokenizer vocabulary is still loading; no Worker orders for this profile until the load ends")
)

// WorkerProfileHold holds back Worker orders of one profile for a short local reason
// (the first load of its tokenizer vocabulary). It applies to Worker handraises and
// acceptances only (CanWorkerHandraiseOrAccept), never to Verifier duties, and returns an
// error wrapping ErrProfileTokenizerWarming while it holds.
type WorkerProfileHold interface {
	WorkerProfileHold(modelID string, profileVersion uint32) error
}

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
// precision tier (*-FP8, W8A16, W8A8_E4M3_G128, BF16, FP16), whose local config sanity check
// requires explicit --kv-cache-dtype bfloat16.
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

var (
	localParamBPattern  = regexp.MustCompile(`(?i)(?:^|[^0-9])([0-9]+(?:\.[0-9]+)?)b(?:[^a-z0-9]|$)`)
	localFourBitWordPat = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(4bit|4-bit|w4a16|w4a8|q4)(?:[^a-z0-9]|$)`)
)

func extractLocalParamBillions(name string) float64 {
	m := localParamBPattern.FindStringSubmatch(name)
	if len(m) < 2 {
		return 0
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	return v
}

func hasUnambiguous4BitToken(upper string) bool {
	for _, tok := range []string{"NVFP4", "FP4", "INT4", "4BIT", "4-BIT", "W4A16", "W4A8", "NF4", "Q4_"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return localFourBitWordPat.MatchString(upper)
}

func advertisesLosslessOr8BitFloat(upper string) bool {
	return strings.Contains(upper, "FP8") ||
		strings.Contains(upper, "W8A8") ||
		strings.Contains(upper, "W8A16") ||
		strings.Contains(upper, "BF16") ||
		strings.Contains(upper, "FP16")
}

// ModelAliasConfigWarning returns an advisory warning message (not a startup-blocking error)
// when advertisedModel names a lossless/FP8/BF16/FP16 tier and servedWeights contains ambiguous
// quantization family tokens (such as GPTQ or AWQ without an explicit 4-bit marker, which may be
// valid 8-bit checkpoints) (R2-CX-09).
func ModelAliasConfigWarning(advertisedModel, servedWeights string) string {
	advUpper := strings.ToUpper(strings.TrimSpace(advertisedModel))
	srvUpper := strings.ToUpper(strings.TrimSpace(servedWeights))
	if advUpper == "" || srvUpper == "" {
		return ""
	}
	if advertisesLosslessOr8BitFloat(advUpper) && !hasUnambiguous4BitToken(srvUpper) {
		if strings.Contains(srvUpper, "GPTQ") || strings.Contains(srvUpper, "AWQ") {
			return fmt.Sprintf("local model alias config maps %q to %q (GPTQ/AWQ checkpoint; verify weights match the profile's registered precision)", advertisedModel, servedWeights)
		}
	}
	return ""
}

// ValidateLocalModelAliasConfigSanityCheck is a local operator startup self-check (lint)
// catching accidental model-name alias typos in local cortex YAML configuration (e.g. mapping a
// local *-FP8 / W8A16 / W8A8 / BF16 / FP16 label to an unambiguous 4-bit label or smaller
// parameter count) without blocking valid 8-bit GPTQ/AWQ checkpoints (C-S2, R2-CX-09).
// NOTE: Self-reported YAML strings do NOT enforce honesty against a dishonest operator;
// authoritative model verification relies exclusively on sampled audit commitments.
func ValidateLocalModelAliasConfigSanityCheck(advertisedModel, servedWeights string) error {
	adv := strings.TrimSpace(advertisedModel)
	srv := strings.TrimSpace(servedWeights)
	if adv == "" || srv == "" {
		return nil
	}
	advUpper := strings.ToUpper(adv)
	srvUpper := strings.ToUpper(srv)
	if advertisesLosslessOr8BitFloat(advUpper) && !hasUnambiguous4BitToken(advUpper) && hasUnambiguous4BitToken(srvUpper) {
		return fmt.Errorf("%w: advertised %q mapped to 4-bit checkpoint %q", ErrDishonestModelAlias, advertisedModel, servedWeights)
	}
	advB := extractLocalParamBillions(adv)
	srvB := extractLocalParamBillions(srv)
	if advB > 0 && srvB > 0 && srvB+1e-6 < advB {
		return fmt.Errorf("%w: parameter count mismatch %q (%.1fB) -> %q (%.1fB)", ErrDishonestModelAlias, advertisedModel, advB, servedWeights, srvB)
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
	mu     sync.RWMutex
	caps   LocalNodeCapabilities
	brakes []AdmissionBrakeSource
	hold   WorkerProfileHold
}

// SetWorkerProfileHold installs the per-profile hold CanWorkerHandraiseOrAccept consults;
// nil removes it.
func (g *NodeCapabilityGate) SetWorkerProfileHold(hold WorkerProfileHold) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.hold = hold
	g.mu.Unlock()
}

// CanWorkerHandraiseOrAccept is CanHandraiseOrAccept for a Worker handraise or order
// acceptance: it also refuses while the WorkerProfileHold holds the profile back
// (ErrProfileTokenizerWarming). Verifier duties use CanHandraiseOrAccept: a Verifier builds
// no committed output, so a tokenizer still loading changes nothing for it.
func (g *NodeCapabilityGate) CanWorkerHandraiseOrAccept(currentHeight uint64, spec ProfileSpec) error {
	if err := g.CanHandraiseOrAccept(currentHeight, spec); err != nil || g == nil {
		return err
	}
	g.mu.RLock()
	hold := g.hold
	g.mu.RUnlock()
	if hold == nil {
		return nil
	}
	return hold.WorkerProfileHold(spec.ModelID, spec.ProfileVersion)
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

// AddAdmissionBrake adds a backpressure source built after the gate (the V1
// audit material key directory). While it reports active, CanHandraiseOrAccept
// refuses with ErrAdmissionBrakeEngaged like the built-in brakes.
func (g *NodeCapabilityGate) AddAdmissionBrake(b AdmissionBrakeSource) {
	if g == nil || b == nil {
		return
	}
	g.mu.Lock()
	g.brakes = append(g.brakes, b)
	g.mu.Unlock()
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

// ValidateStartup runs local operator config sanity checks on all configured profiles at daemon boot,
// failing fast if local YAML omits --kv-cache-dtype bfloat16 on lossless tiers, maps a lossless tier to
// a 4-bit or smaller-parameter checkpoint, or omits TP>1 fp32 AllGather.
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
