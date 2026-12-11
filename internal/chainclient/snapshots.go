package chainclient

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/identity"
)

type ParamsSnapshot struct {
	ServiceUnbondingPeriodBlocks Uint64String `json:"service_unbonding_period_blocks"`
	DailySupportWindowBlocks     Uint64String `json:"daily_support_window_blocks"`
	// MaxManifestURIBytes is ModelParamsV1.max_manifest_uri_bytes, the cap on
	// a registered profile's manifest_uri.
	MaxManifestURIBytes uint32 `json:"max_manifest_uri_bytes"`
}

type CortexNodeSnapshot struct {
	OperatorAddress          string       `json:"operator_address"`
	CurrentServiceAddress    string       `json:"current_service_address"`
	CurrentServicePubkey     string       `json:"current_service_pubkey"`
	AuthorizationNonce       Uint64String `json:"service_authorization_nonce"`
	Status                   string       `json:"status"`
	RegisteredHeight         Uint64String `json:"registered_height"`
	UpdatedHeight            Uint64String `json:"updated_height"`
	CurrentDescriptorVersion Uint64String `json:"current_descriptor_version"`
}

func (s CortexNodeSnapshot) Validate() error {
	if s.OperatorAddress == "" {
		return fmt.Errorf("Keeper Cortex node operator address is required")
	}
	if s.Status == "" {
		return fmt.Errorf("Keeper Cortex node status is required")
	}
	if s.CurrentServiceAddress == "" || s.CurrentServicePubkey == "" {
		return fmt.Errorf("Keeper Cortex node current service key is required")
	}
	if s.AuthorizationNonce.Uint64() == 0 {
		return fmt.Errorf("Keeper Cortex node service authorization nonce is required")
	}
	return nil
}

type ServiceBondSnapshot struct {
	OperatorAddress string       `json:"operator_address"`
	ActiveBond      Uint64String `json:"active_bond"`
	// EffectiveActiveBond is the stored bond in force before
	// EffectiveBondEpoch (a top-up only takes effect from that epoch); read it
	// through EffectiveBond.
	EffectiveActiveBond   Uint64String `json:"effective_active_bond"`
	ReservedLiability     Uint64String `json:"reserved_liability"`
	PendingUnbondingTotal Uint64String `json:"pending_unbonding_total"`
	BondVersion           Uint64String `json:"bond_version"`
	EffectiveBondEpoch    Uint64String `json:"effective_bond_epoch"`
	Status                string       `json:"status"`
	NodeJailCount         Uint64String `json:"node_jail_count"`
}

func (s ServiceBondSnapshot) Validate() error {
	if s.OperatorAddress == "" || s.Status == "" {
		return fmt.Errorf("Keeper service bond identity and status are required")
	}
	if s.BondVersion.Uint64() == 0 {
		return fmt.Errorf("Keeper service bond version is required")
	}
	return nil
}

// EffectiveBond is the bond the chain counts at height: the chain's
// EffectiveActiveBond (node x/hub/types bond_exposure.go and bond_epoch.go).
// From effective_bond_epoch on it is active_bond; before it, the stored
// effective_active_bond, never above active_bond. The chain uses this figure,
// not active_bond, for the min_stake floor, the available bond
// (effective - reserved), the task liability and the
// worker_bond_order_value_multiple rule, so a top-up made in the current epoch
// does not count yet.
//
// With epochLength 0 (unknown) the epoch cannot be told, and the lower of the
// two figures is returned: the chain's figure is never below it. A missing
// effective_active_bond reads as 0, so an answer without it refuses rather
// than admits.
func (s ServiceBondSnapshot) EffectiveBond(height, epochLength uint64) uint64 {
	active, stored := s.ActiveBond.Uint64(), s.EffectiveActiveBond.Uint64()
	if epochLength > 0 && height/epochLength >= s.EffectiveBondEpoch.Uint64() {
		return active
	}
	return min(stored, active)
}

// AvailableBond is EffectiveBond less the reserved task liability, at least 0:
// the chain's available_bond.
func (s ServiceBondSnapshot) AvailableBond(height, epochLength uint64) uint64 {
	effective, reserved := s.EffectiveBond(height, epochLength), s.ReservedLiability.Uint64()
	if reserved >= effective {
		return 0
	}
	return effective - reserved
}

// candidateEligibleBondStatuses mirrors the chain's IsCandidateEligibleBondStatus
// (node x/hub/types/service_support.go): the live statuses REGISTERED and ACTIVE,
// plus JAILED.
//
// REGISTERED is the one that matters. A freshly staked bond is REGISTERED, and it
// only becomes ACTIVE once a model support activates, which needs ActivationKind
// set, which is only set when the node completes a first duty. Requiring ACTIVE
// before working is therefore not a stricter version of the same rule, it is a
// cycle: the node can never reach the state its own gate demands. The protocol
// names this and carves out a cold-start exception for REGISTERED: a node with
// fresh declared_support and sufficient stake is admitted into the first
// candidate set precisely to avoid deadlocking on its first task.
//
// JAILED is admissible for a different reason, and deliberately: the candidate
// selection hard filter tests jail_count against the pool-ejection threshold
// rather than the status, so the chain has already excluded a node that jailed
// too often. The same rule forbids rejecting a node solely because
// ServiceBond.status=JAILED. A narrower local test would only refuse work the
// chain would have accepted.
//
// UNBONDING, EXITED and TOMBSTONED stay out: those are exits, not starts.
var candidateEligibleBondStatuses = []string{"REGISTERED", "ACTIVE", "JAILED"}

// CandidateEligible reports whether this bond's status admits taking on work.
// It exists so the readiness gate and the handraise gate cannot drift apart or
// from the chain; see candidateEligibleBondStatuses for why the set is what it is.
func (s ServiceBondSnapshot) CandidateEligible() bool {
	for _, status := range candidateEligibleBondStatuses {
		if strings.EqualFold(s.Status, status) {
			return true
		}
	}
	return false
}

// CandidateEligibleBondStatuses is the admissible set, for an error message that
// tells an operator which statuses would have worked.
func CandidateEligibleBondStatuses() string {
	return strings.Join(candidateEligibleBondStatuses, ", ")
}

type ServiceKeySnapshot struct {
	CurrentDescriptorVersion Uint64String `json:"current_descriptor_version"`
	ParticipantType          string       `json:"participant_type"`
	OperatorAddress          string       `json:"operator_address"`
	ServiceAddress           string       `json:"service_address"`
	ServicePubkey            string       `json:"service_pubkey"`
	AuthorizationNonce       Uint64String `json:"authorization_nonce"`
	RevokedHeight            Uint64String `json:"revoked_height"`
	Status                   string       `json:"status"`
	// HasPendingRotation is set while a MsgRotateServiceKey replacement is
	// registered but not yet active (wire PHASE1_CONTRACT "Delayed key
	// cutover"). The current fields above stay authoritative until
	// activation; Cortex stops taking new duty meanwhile (CD §8.4).
	HasPendingRotation bool                              `json:"has_pending_rotation,omitempty"`
	PendingRotation    PendingServiceKeyRotationSnapshot `json:"pending_rotation,omitempty"`
	// HasPrevious is set while the binding retains the one generation the
	// last rotation replaced. Previous is proof-only (wire PHASE1_CONTRACT
	// "Retained message generations"): it verifies material that generation
	// signed before PreviousRetiredHeight and never authorizes live traffic.
	HasPrevious bool                       `json:"has_previous,omitempty"`
	Previous    PreviousServiceKeySnapshot `json:"previous,omitempty"`
}

// PendingServiceKeyRotationSnapshot is hub.v1.PendingServiceKeyRotationState.
type PendingServiceKeyRotationSnapshot struct {
	RegisteredHeight       uint64 `json:"registered_height"`
	EffectiveHeight        uint64 `json:"effective_height"`
	NextAuthorizationNonce uint64 `json:"next_service_authorization_nonce"`
}

// PreviousServiceKeySnapshot is the previous_* triple of
// hub.v1.CurrentServiceKeyViewV1.
type PreviousServiceKeySnapshot struct {
	ServicePubkey      string `json:"service_pubkey"`
	AuthorizationNonce uint64 `json:"authorization_nonce"`
	// RetiredHeight is the strict proof cutoff: material bound to this height
	// or later is not provable by the previous key.
	RetiredHeight uint64 `json:"retired_height"`
}

type ModelSnapshot struct {
	ModelID                  string       `json:"model_id"`
	Status                   string       `json:"status"`
	RegisteredHeight         Uint64String `json:"registered_height"`
	TotalRegistrationFeePaid Uint64String `json:"total_registration_fee_paid"`
	ConfirmedWorkerCount     Uint64String `json:"confirmed_worker_count"`
	LastStatusChangeHeight   Uint64String `json:"last_status_change_height"`
	StatusSource             string       `json:"status_source"`
}

func (s ModelSnapshot) Validate() error {
	if s.ModelID == "" || s.Status == "" || s.RegisteredHeight.Uint64() == 0 {
		return fmt.Errorf("Keeper model identity, status, and registered height are required")
	}
	return nil
}

type ProfileSnapshot struct {
	ModelID                   string         `json:"model_id"`
	ProfileVersion            ProfileVersion `json:"profile_version"`
	Status                    string         `json:"status"`
	RegisteredHeight          Uint64String   `json:"registered_height"`
	HardwareTierFloor         Uint64String   `json:"hardware_tier_floor"`
	TokenizerHash             HexHash        `json:"tokenizer_hash"`
	RuntimeHash               HexHash        `json:"runtime_hash"`
	QuantHash                 HexHash        `json:"quant_hash"`
	LastStatusChangeHeight    Uint64String   `json:"last_status_change_height"`
	ResourceTier              Uint64String   `json:"resource_tier"`
	MinStake                  Uint64String   `json:"min_stake"`
	ChallengeOpenWindowBlocks Uint64String   `json:"challenge_open_window_blocks"`
	ActiveSupporterCount      Uint64String   `json:"active_supporter_count"`
	ActiveSupportStake        Uint64String   `json:"active_support_stake"`
	RegistrationFeePaid       Uint64String   `json:"registration_fee_paid"`
	PreviousProfileVersion    ProfileVersion `json:"previous_profile_version"`
	EligibleWorkerStake       Uint64String   `json:"eligible_worker_stake"`
	StatusSource              string         `json:"status_source"`
}

func (s ProfileSnapshot) Validate() error {
	if s.ModelID == "" || s.ProfileVersion.Uint32() == 0 || s.Status == "" || s.RegisteredHeight.Uint64() == 0 {
		return fmt.Errorf("Keeper profile identity, status, and registered height are required")
	}
	if s.TokenizerHash == (HexHash{}) || s.RuntimeHash == (HexHash{}) || s.QuantHash == (HexHash{}) {
		return fmt.Errorf("Keeper profile execution hashes are required")
	}
	return nil
}

// CurrentModelSnapshot is the current Node model aggregate state. It is kept
// separate from the legacy snapshot until every registry consumer migrates.
// CurrentModelSnapshot is ModelState. ModelID is the canonical lowercase hex of
// the Hash32; support aggregates are per model, not per profile.
type CurrentModelSnapshot struct {
	ModelID              string         `json:"model_id"`
	ProposerAddress      string         `json:"proposer_address"`
	Status               string         `json:"status"`
	LatestProfileVersion ProfileVersion `json:"latest_profile_version"`
	StatusSource         string         `json:"status_source"`
	RegistrationFeePaid  Uint64String   `json:"registration_fee_paid"`
	CreatedHeight        Uint64String   `json:"created_height"`
	UpdatedHeight        Uint64String   `json:"updated_height"`
	ActiveSupportStake   Uint64String   `json:"active_support_stake"`
	ActiveSupporterCount uint32         `json:"active_supporter_count"`
	SupportMinStake      Uint64String   `json:"support_min_stake"`
	Provider             string         `json:"provider"`
	RepoID               string         `json:"repo_id"`
}

func (s CurrentModelSnapshot) Validate() error {
	if !identity.ValidModelIDHex(s.ModelID) || s.ProposerAddress == "" || s.Status == "" || s.StatusSource == "" || s.LatestProfileVersion.Uint32() == 0 || s.CreatedHeight.Uint64() == 0 || s.UpdatedHeight.Uint64() < s.CreatedHeight.Uint64() {
		return fmt.Errorf("current Keeper model identity, status, proposer, and heights are required")
	}
	if s.Provider == "" || s.RepoID == "" {
		return fmt.Errorf("current Keeper model source coordinates are required")
	}
	return nil
}

type CurrentMetricSpecSnapshot struct {
	CompareLogprobDiff bool   `json:"compare_logprob_diff"`
	CompareRankDelta   bool   `json:"compare_rank_delta"`
	CompareTopKJaccard bool   `json:"compare_topk_jaccard"`
	CompareUnionJS     bool   `json:"compare_union_js"`
	ComparedTopK       uint32 `json:"compared_top_k"`
	NumericScale       string `json:"numeric_scale"`
}

type CurrentInferEvidenceRequirementSnapshot struct {
	EvidenceKind            int32        `json:"evidence_kind"`
	CommitmentSchemaVersion uint32       `json:"commitment_schema_version"`
	MaxEncodedSizeBytes     Uint64String `json:"max_encoded_size_bytes"`
	// RegistrationHash is the requirement's registration_hash, lowercase hex,
	// empty when the chain carries none. For a diffusion profile it is the
	// model id of the step checker registry entry the profile version is
	// pinned to (wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 3).
	RegistrationHash string `json:"registration_hash,omitempty"`
}

// DiffusionRegistrationHash is the registration_hash of a diffusion profile's
// single WORKER_ANCHOR_OPENING requirement, or "" when the profile is not a
// diffusion profile or its requirement carries none.
func (s CurrentProfileSnapshot) DiffusionRegistrationHash() string {
	if !s.IsDiffusion() {
		return ""
	}
	requirements := s.VerificationProfile.EvidenceSchema.RequiredInferEvidence
	if len(requirements) != 1 {
		return ""
	}
	return requirements[0].RegistrationHash
}

type CurrentEvidenceSchemaSnapshot struct {
	SchemaVersion         uint32                                    `json:"schema_version"`
	RequiredInferEvidence []CurrentInferEvidenceRequirementSnapshot `json:"required_infer_evidence"`
}

func (s CurrentEvidenceSchemaSnapshot) Validate() error {
	if s.SchemaVersion != 1 || len(s.RequiredInferEvidence) == 0 {
		return fmt.Errorf("current Keeper evidence schema version and requirements are required")
	}
	var previous int32
	for index, requirement := range s.RequiredInferEvidence {
		if requirement.EvidenceKind <= 0 || (index > 0 && requirement.EvidenceKind <= previous) ||
			requirement.CommitmentSchemaVersion == 0 || requirement.MaxEncodedSizeBytes.Uint64() == 0 {
			return fmt.Errorf("current Keeper evidence requirement %d is invalid", index)
		}
		previous = requirement.EvidenceKind
	}
	return nil
}

type CurrentVerificationProfileSnapshot struct {
	VerificationProfileID         uint32                        `json:"verification_profile_id"`
	JudgmentFunctionVersion       string                        `json:"judgment_function_version"`
	VerificationMode              string                        `json:"verification_mode"`
	TokenScope                    string                        `json:"token_scope"`
	IncludeGeneratedSpecialTokens bool                          `json:"include_generated_special_tokens"`
	IncludePromptTokens           bool                          `json:"include_prompt_tokens"`
	IncludePaddingTokens          bool                          `json:"include_padding_tokens"`
	RequireOutputTokenIDs         bool                          `json:"require_output_token_ids"`
	RequireFinishReason           bool                          `json:"require_finish_reason"`
	Metrics                       CurrentMetricSpecSnapshot     `json:"metrics"`
	CanonicalEncodingVersion      string                        `json:"canonical_encoding_version"`
	EvidenceSchemaHash            ProtoBytes32                  `json:"evidence_schema_hash"`
	MetricAggregateProofVersion   string                        `json:"metric_aggregate_proof_version"`
	EvidenceSchema                CurrentEvidenceSchemaSnapshot `json:"evidence_schema"`
}

type CurrentVerificationThresholdsSnapshot struct {
	PassMinFiniteCount            uint32 `json:"pass_min_finite_count"`
	PassMaxMissingComparedCount   uint32 `json:"pass_max_missing_compared_count"`
	PassMeanAbsLogprobDiffMax     uint32 `json:"pass_mean_abs_logprob_diff_max"`
	PassAbsLogprobDiffP95Max      uint32 `json:"pass_abs_logprob_diff_p95_max"`
	PassAbsLogprobDiffP99Max      uint32 `json:"pass_abs_logprob_diff_p99_max"`
	PassRankDeltaNonzeroRateMax   uint32 `json:"pass_rank_delta_nonzero_rate_max"`
	PassTopKJaccardMeanMin        uint32 `json:"pass_topk_jaccard_mean_min"`
	PassUnionJSP99Max             uint32 `json:"pass_union_js_p99_max"`
	RejectMeanAbsLogprobDiffMin   uint32 `json:"reject_mean_abs_logprob_diff_min"`
	RejectAbsLogprobDiffP95Min    uint32 `json:"reject_abs_logprob_diff_p95_min"`
	RejectAbsLogprobDiffP99Min    uint32 `json:"reject_abs_logprob_diff_p99_min"`
	RejectRankDeltaNonzeroRateMin uint32 `json:"reject_rank_delta_nonzero_rate_min"`
	RejectTopKJaccardMeanMax      uint32 `json:"reject_topk_jaccard_mean_max"`
	RejectUnionJSP99Min           uint32 `json:"reject_union_js_p99_min"`
}

type CurrentBatchVerificationSnapshot struct {
	Enabled                       bool   `json:"enabled"`
	MinSampleCount                uint32 `json:"min_sample_count"`
	MinValidSampleCount           uint32 `json:"min_valid_sample_count"`
	PassMinSamplePassRatioBPS     uint32 `json:"pass_min_sample_pass_ratio_bps"`
	RejectMinSampleRejectRatioBPS uint32 `json:"reject_min_sample_reject_ratio_bps"`
}

type CurrentPricingProfileSnapshot struct {
	InitialOutputPrice Uint64String `json:"initial_output_price"`
	VerifyRatioBPS     uint32       `json:"verify_ratio_bps"`
	MinOrderValue      Uint64String `json:"min_order_value"`
}

type CurrentTimeoutBootstrapProfileSnapshot struct {
	InferTimeoutBootstrapBlocks  uint32       `json:"infer_timeout_bootstrap_blocks"`
	VerifyTimeoutBootstrapBlocks uint32       `json:"verify_timeout_bootstrap_blocks"`
	CommitTimeoutBootstrapBlocks uint32       `json:"commit_timeout_bootstrap_blocks"`
	BootstrapValidUntilEpoch     Uint64String `json:"bootstrap_valid_until_epoch"`
}

type CurrentProfileSnapshot struct {
	ModelID                   string                                 `json:"model_id"`
	ProfileVersion            ProfileVersion                         `json:"profile_version"`
	ManifestHash              ProtoBytes32                           `json:"manifest_hash"`
	TokenizerHash             ProtoBytes32                           `json:"tokenizer_hash"`
	RuntimeClass              string                                 `json:"runtime_class"`
	RequiredTopK              uint32                                 `json:"required_top_k"`
	TaskTypes                 []string                               `json:"task_types"`
	GenerationType            string                                 `json:"generation_type"`
	ResourceTier              uint32                                 `json:"resource_tier"`
	MinStake                  Uint64String                           `json:"min_stake"`
	ChallengeOpenWindowBlocks Uint64String                           `json:"challenge_open_window_blocks"`
	VerificationProfile       CurrentVerificationProfileSnapshot     `json:"verification_profile"`
	VerificationThresholds    CurrentVerificationThresholdsSnapshot  `json:"verification_thresholds"`
	BatchVerification         CurrentBatchVerificationSnapshot       `json:"batch_verification"`
	PricingProfile            CurrentPricingProfileSnapshot          `json:"pricing_profile"`
	TimeoutBootstrapProfile   CurrentTimeoutBootstrapProfileSnapshot `json:"timeout_bootstrap_profile"`
	SchemaHash                ProtoBytes32                           `json:"schema_hash"`
	Status                    string                                 `json:"status"`
	StatusSource              string                                 `json:"status_source"`
	RegistrationFeePaid       Uint64String                           `json:"registration_fee_paid"`
	PreviousProfileVersion    ProfileVersion                         `json:"previous_profile_version"`
	ProposerAddress           string                                 `json:"proposer_address"`
	RegistrationDigest        ProtoBytes32                           `json:"registration_digest"`
	CreatedHeight             Uint64String                           `json:"created_height"`
	UpdatedHeight             Uint64String                           `json:"updated_height"`
	Source                    CurrentProfileSourceSnapshot           `json:"source"`
	ToolCallParser            CurrentParserSnapshot                  `json:"tool_call_parser"`
	ReasoningParser           CurrentParserSnapshot                  `json:"reasoning_parser"`
	// ManifestURI is where the registrant hosts the manifest body. The chain
	// checks only its syntax and length; content is authenticated by
	// ManifestHash.
	ManifestURI string `json:"manifest_uri"`
}

// CurrentProfileSourceSnapshot is ProfileSourceRefV1: the per-profile part of
// the source reference. provider and repo_id are on the model.
type CurrentProfileSourceSnapshot struct {
	SourceURI       string `json:"source_uri"`
	Revision        string `json:"revision"`
	ResolverVersion string `json:"resolver_version"`
	RepoType        string `json:"repo_type"`
}

// CurrentParserSnapshot is ParserRefV1; the zero value means no parser.
type CurrentParserSnapshot struct {
	Name    string `json:"name"`
	Version uint32 `json:"version"`
}

func (s CurrentProfileSnapshot) Validate() error {
	if s.ModelID == "" || s.ProfileVersion.Uint32() == 0 || s.ProposerAddress == "" || s.Status == "" || s.StatusSource == "" || s.CreatedHeight.Uint64() == 0 || s.UpdatedHeight.Uint64() < s.CreatedHeight.Uint64() {
		return fmt.Errorf("current Keeper profile identity, status, proposer, and heights are required")
	}
	for _, field := range []ProtoBytes32{s.ManifestHash, s.TokenizerHash, s.SchemaHash, s.RegistrationDigest, s.VerificationProfile.EvidenceSchemaHash} {
		if !field.IsSet() {
			return fmt.Errorf("current Keeper profile bytes32 fields are required")
		}
	}
	if err := s.VerificationProfile.EvidenceSchema.Validate(); err != nil {
		return err
	}
	return validateExecutionProjection(s)
}

// validateExecutionProjection checks the members the runtime class gives a
// meaning to.
func validateExecutionProjection(s CurrentProfileSnapshot) error {
	if s.RuntimeClass == "" || len(s.TaskTypes) == 0 || s.GenerationType == "" || s.ResourceTier == 0 || s.MinStake.Uint64() == 0 || s.ChallengeOpenWindowBlocks.Uint64() == 0 {
		return fmt.Errorf("current Keeper profile execution projection is incomplete")
	}
	// The top-k members belong to the text runtime class, which compares token
	// log-probabilities. A diffusion profile has no token metrics at all and
	// registers both as zero, so reading one through the text rule refused
	// every image and video profile as incomplete.
	switch s.RuntimeClass {
	case RuntimeClassDiffusionStepSample, RuntimeClassSpeechTranscribeV1, RuntimeClassIVC4:
		if s.RequiredTopK != 0 || s.VerificationProfile.Metrics.ComparedTopK != 0 {
			return fmt.Errorf("a diffusion profile has no token metrics, got required_top_k %d and compared_top_k %d",
				s.RequiredTopK, s.VerificationProfile.Metrics.ComparedTopK)
		}
	default:
		if s.RequiredTopK == 0 || s.RequiredTopK != s.VerificationProfile.Metrics.ComparedTopK {
			return fmt.Errorf("current Keeper profile execution projection is incomplete")
		}
	}
	return nil
}

// The runtime classes a registered profile may name. The class selects which
// registration rules the profile was admitted under, and so which of its
// members mean anything.
const (
	RuntimeClassCausalLMPrefillLogprobs = "CAUSAL_LM_PREFILL_LOGPROBS_V1"
	RuntimeClassDiffusionStepSample     = "DIFFUSION_STEP_SAMPLE_V1"
	RuntimeClassSpeechTranscribeV1      = "SPEECH_TRANSCRIBE_V1"
	RuntimeClassIVC4                    = "ivc4"
)

// IsDiffusion reports whether the profile is checked by whole-file / anchor
// audit sampling (diffusion, speech TTS/ASR, or ivc4 distilled video) rather
// than by token log-probabilities.
func (s CurrentProfileSnapshot) IsDiffusion() bool {
	return s.RuntimeClass == RuntimeClassDiffusionStepSample ||
		s.RuntimeClass == RuntimeClassSpeechTranscribeV1 ||
		s.RuntimeClass == RuntimeClassIVC4
}

type CurrentModelProfileSnapshot struct {
	Model   CurrentModelSnapshot   `json:"model"`
	Profile CurrentProfileSnapshot `json:"profile"`
}

func (s CurrentModelProfileSnapshot) Validate() error {
	if err := s.Model.Validate(); err != nil {
		return err
	}
	if err := s.Profile.Validate(); err != nil {
		return err
	}
	if s.Model.ModelID != s.Profile.ModelID || s.Model.ProposerAddress != s.Profile.ProposerAddress {
		return fmt.Errorf("current Keeper model/profile identities do not match")
	}
	return nil
}

// ModelCapabilitySnapshot is ModelCapabilityState: one row per (operator,
// model), independent of profile version.
type ModelCapabilitySnapshot struct {
	OperatorAddress        string `json:"operator_address"`
	ModelID                string `json:"model_id"`
	InferenceCapability    bool   `json:"inference_capability"`
	VerificationCapability bool   `json:"verification_capability"`
	// AuditCapability is ModelCapabilityState.audit_capability (field 7, wire
	// v0.6.3-verifier-flow.1): the node may serve on anchor audit panels. It
	// may be the only capability of an audit-only node.
	AuditCapability   bool         `json:"audit_capability,omitempty"`
	CapabilityVersion Uint64String `json:"capability_version"`
}

func (s ModelCapabilitySnapshot) Validate() error {
	if s.OperatorAddress == "" || !identity.ValidModelIDHex(s.ModelID) {
		return fmt.Errorf("Keeper model capability identity is required")
	}
	if !s.InferenceCapability && !s.VerificationCapability && !s.AuditCapability {
		return fmt.Errorf("Keeper model capability must enable inference or verification")
	}
	if s.CapabilityVersion.Uint64() == 0 {
		return fmt.Errorf("Keeper model capability version is required")
	}
	return nil
}

// ModelSupportSnapshot is ModelSupportState: support is declared per model,
// and FirstSupportProfileVersion only records which profile the first
// activating task ran under.
type ModelSupportSnapshot struct {
	OperatorAddress            string         `json:"operator_address"`
	ModelID                    string         `json:"model_id"`
	DeclaredSupport            bool           `json:"declared_support"`
	SupportActive              bool           `json:"support_active"`
	ActivationKind             int32          `json:"activation_kind"`
	FirstActivationDuty        int32          `json:"first_activation_duty"`
	FirstSupportTaskID         ProtoBytes32   `json:"first_support_task_id"`
	FirstSupportOrderValue     Uint64String   `json:"first_support_order_value"`
	P30CutoffEpoch             *Uint64String  `json:"p30_cutoff_epoch,omitempty"`
	P30Bootstrap               *bool          `json:"p30_bootstrap,omitempty"`
	SupportFreshUntilEpoch     Uint64String   `json:"support_fresh_until_epoch"`
	LastRefreshTaskID          ProtoBytes32   `json:"last_refresh_task_id"`
	LastRefreshHeight          Uint64String   `json:"last_refresh_height"`
	ActiveSupportStakeSnapshot Uint64String   `json:"active_support_stake_snapshot"`
	SupportVersion             Uint64String   `json:"support_version"`
	FirstSupportProfileVersion ProfileVersion `json:"first_support_profile_version"`
	SuspendReason              int32          `json:"suspend_reason"`
}

func (s ModelSupportSnapshot) Validate() error {
	if s.OperatorAddress == "" || !identity.ValidModelIDHex(s.ModelID) {
		return fmt.Errorf("Keeper model support identity is required")
	}
	if s.SupportVersion.Uint64() == 0 {
		return fmt.Errorf("Keeper model support version is required")
	}
	if s.SupportActive && !s.DeclaredSupport {
		return fmt.Errorf("Keeper active model support must remain declared")
	}
	if s.P30CutoffEpoch != nil && s.P30Bootstrap != nil || s.P30Bootstrap != nil && !*s.P30Bootstrap {
		return fmt.Errorf("Keeper model support P30 source must be an epoch or true bootstrap flag")
	}
	if s.ActivationKind == 2 && s.P30CutoffEpoch == nil && s.P30Bootstrap == nil {
		return fmt.Errorf("Keeper Worker model support P30 source is required")
	}
	return nil
}

func (s ServiceKeySnapshot) Validate() error {
	if s.ParticipantType == "" || s.OperatorAddress == "" {
		return fmt.Errorf("Keeper current service key participant is required")
	}
	if s.ServiceAddress == "" || s.ServicePubkey == "" || s.Status == "" {
		return fmt.Errorf("Keeper service key material and status are required")
	}
	if len(s.ServicePubkey) != 66 || s.ServicePubkey != strings.ToLower(s.ServicePubkey) || (s.ServicePubkey[:2] != "02" && s.ServicePubkey[:2] != "03") {
		return fmt.Errorf("Keeper service key public key must be lowercase compressed secp256k1 hex")
	}
	if decoded, err := hex.DecodeString(s.ServicePubkey); err != nil || len(decoded) != 33 {
		return fmt.Errorf("Keeper service key public key must be lowercase compressed secp256k1 hex")
	}
	if s.AuthorizationNonce.Uint64() == 0 {
		return fmt.Errorf("Keeper service key authorization nonce is required")
	}
	// An explicit emergency-revoke height is present only for a REVOKED key:
	// a terminal state alone does not set the cutoff, and rotation folds it
	// into the previous key's retirement height and clears it. Whether the
	// cutoff has been reached is not decided here, because this snapshot
	// carries no height; the readers that know the height they are serving
	// compare the two themselves.
	if s.RevokedHeight.Uint64() != 0 && s.Status != "REVOKED" {
		return fmt.Errorf("Keeper service key revoke height is set on a %s key", s.Status)
	}
	if s.HasPrevious {
		p := s.Previous
		if decoded, err := hex.DecodeString(p.ServicePubkey); err != nil || len(decoded) != 33 || p.ServicePubkey != strings.ToLower(p.ServicePubkey) || (p.ServicePubkey[:2] != "02" && p.ServicePubkey[:2] != "03") {
			return fmt.Errorf("Keeper previous service key public key must be lowercase compressed secp256k1 hex")
		}
		if p.AuthorizationNonce == 0 || p.AuthorizationNonce >= s.AuthorizationNonce.Uint64() || p.RetiredHeight == 0 {
			return fmt.Errorf("Keeper previous service key requires an older nonce and a retirement height")
		}
	}
	return nil
}

type AssignmentSnapshot struct {
	SessionID                string         `json:"session_id"`
	TaskID                   string         `json:"task_id"`
	OrderSequence            Uint64String   `json:"order_sequence"`
	OrderDigest              HexHash        `json:"order_digest"`
	SelectedWorker           string         `json:"selected_worker"`
	InferDeadlineHeight      Uint64String   `json:"infer_deadline_height"`
	WinnerConfirmHeight      Uint64String   `json:"winner_confirm_height"`
	ModelID                  string         `json:"model_id"`
	ProfileVersion           ProfileVersion `json:"profile_version"`
	AcceptedOrderPayloadHash HexHash        `json:"accepted_order_payload_hash"`
	// BuilderOperatorAddress is the Builder that received the Task and therefore
	// holds its input. BuilderSet rotation never moves it. Keeper builds that
	// predate the field omit it, so it is required at the point of use rather
	// than here; what is enforced here is that a present value is canonical.
	BuilderOperatorAddress string `json:"builder_operator_address"`
	// TaskReceiptFactsSnapshot is embedded, so accepted_task_hash and
	// generation_params_digest are promoted fields here and inline keys in this
	// snapshot's JSON. The pre-freeze Query/Task response that Task() reads
	// carries neither, so on that path both stay absent; their producer is
	// KeeperABCIClient.TaskReceiptFacts, which reads them from the frozen
	// section 16.2 views. They are therefore required at the point of use rather
	// than here, exactly like BuilderOperatorAddress above; what is enforced at
	// decode is that a present value is exactly 32 bytes.
	//
	// Both json tags carry omitempty so an absent fact stays absent through a
	// round trip: ProtoBytes32.MarshalJSON refuses a value that is not 32 bytes,
	// and the reconciler hashes json.Marshal of this snapshot as the
	// authoritative task material. With omitempty an unpopulated snapshot
	// marshals to exactly the bytes it did before these fields existed.
	TaskReceiptFactsSnapshot
}

type InferReceiptSnapshot struct {
	OutputLeafCount        Uint64String `json:"output_leaf_count"`
	GeneratedTokenCount    Uint64String `json:"generated_token_count"`
	SessionID              string       `json:"session_id"`
	TaskID                 string       `json:"task_id"`
	WinnerWorker           string       `json:"winner_worker"`
	InferReceiptCommitHash HexHash      `json:"infer_receipt_commit_hash"`
	InferReceiptHash       HexHash      `json:"infer_receipt_hash"`
	OutputHash             HexHash      `json:"output_hash"`
	// OutputSizeBytes is task.v1.InferReceiptState.output_size_bytes, the
	// size the Worker signed for. It is a first-class field because the chain
	// carries it: it used to be smuggled into TokenCount and WorkUnit, two
	// columns the frozen receipt deleted, which made a deleted fact look
	// populated and left the live one with nowhere to land. Nothing signs it --
	// output_hash is V1's only output content commitment -- but it is what a
	// candidate Verifier reports at V3 and what V7a's range fetch is judged
	// against.
	OutputSizeBytes            Uint64String `json:"output_size_bytes,omitempty"`
	TraceCommitRoot            HexHash      `json:"trace_commit_root"`
	CheckpointCommitRoot       HexHash      `json:"checkpoint_commit_root"`
	BatchLogRoot               HexHash      `json:"batch_log_root"`
	TokenCount                 Uint64String `json:"token_count"`
	WorkUnit                   Uint64String `json:"work_unit"`
	WorkerSignature            string       `json:"worker_signature"`
	CanonicalOutputPackageHash HexHash      `json:"canonical_output_package_hash"`
	OutputDeliveryCommitment   HexHash      `json:"output_delivery_commitment"`
	OpenVerifyHeight           Uint64String `json:"open_verify_height"`
	ReceiptMode                string       `json:"receipt_mode"`
	ReceiptHeight              Uint64String `json:"receipt_height"`
	VerifyOpenDeadlineHeight   Uint64String `json:"verify_open_deadline_height"`
}

type VerifierAssignmentSnapshot struct {
	VerifyRound                       Uint64String      `json:"verify_round"`
	SelectedVerifierIndexes           map[string]uint32 `json:"selected_verifier_indexes,omitempty"`
	SessionID                         string            `json:"session_id"`
	TaskID                            string            `json:"task_id"`
	OpenVerifyHeight                  Uint64String      `json:"open_verify_height"`
	FormalVerifierSet                 CSVStrings        `json:"formal_verifier_set"`
	SampleSeedReadyHeight             Uint64String      `json:"sample_seed_ready_height"`
	VerificationSampleSeed            HexHash           `json:"verification_sample_seed"`
	CommitDeadlineHeight              Uint64String      `json:"commit_deadline_height"`
	WorkerRevealDeadlineHeight        Uint64String      `json:"worker_reveal_deadline_height"`
	RevealDeadlineHeight              Uint64String      `json:"reveal_deadline_height"`
	VerifyDeadlineHeight              Uint64String      `json:"verify_deadline_height"`
	SampleSeedStatus                  string            `json:"sample_seed_status"`
	VerifierCandidateWindowHash       HexHash           `json:"verifier_candidate_window_hash"`
	ParamVersion                      string            `json:"param_version"`
	SampleRandomnessAggregationBlocks Uint64String      `json:"sample_randomness_aggregation_blocks"`
	WorkerRevealWindowBlocks          Uint64String      `json:"worker_reveal_window_blocks"`
	RevealWindowBlocks                Uint64String      `json:"reveal_window_blocks"`
	Stage3BuilderGraceBlocks          Uint64String      `json:"stage3_builder_grace_blocks"`
}

// taskVerdictPrefix is the protobuf enum-name prefix of task.v1.TaskVerdict.
const taskVerdictPrefix = "TASK_VERDICT_"

// NormalizeTaskVerdict reduces either encoding of a task.v1.TaskVerdict to the
// short form this repository uses internally.
//
// The same verdict reaches cortexd spelled two ways. A Keeper snapshot carries
// the protobuf enum's String(), i.e. the full name "TASK_VERDICT_PASS", and the
// snapshot constructors strip the prefix so every snapshot field holds "PASS".
// A chain event attribute (event.Attributes["verdict"]) carries the full name
// and nothing strips it. Comparing the two literally therefore always fails:
// before this function existed the prefix was trimmed inline at the two
// snapshot sites only, and internal/daemon's reconciler compared a snapshot's
// "PASS" against an event's "TASK_VERDICT_PASS" -- so every EventTaskSettled
// was quarantined as a verdict mismatch and no settlement was ever recorded
// locally (~37.8k occurrences per testnet node before the fix).
//
// Every value crossing a package boundary as a verdict string goes through
// here, so the convention has one definition instead of a copied TrimPrefix.
// Input that is already short, empty, or an unknown value is returned trimmed
// and otherwise unchanged: this normalizes an encoding, it does not validate.
func NormalizeTaskVerdict(verdict string) string {
	return strings.TrimPrefix(strings.TrimSpace(verdict), taskVerdictPrefix)
}

type SettlementSnapshot struct {
	TaskVerdict      string       `json:"task_verdict"`
	SettlementHeight Uint64String `json:"settlement_height"`
}

type TaskSettlementSnapshot struct {
	SessionID          string       `json:"session_id"`
	TaskID             string       `json:"task_id"`
	SettlementID       string       `json:"settlement_id"`
	Verdict            string       `json:"task_verdict"`
	SettlementHeight   Uint64String `json:"settlement_height"`
	TaskFinalityHeight Uint64String `json:"task_finality_height"`
}

func (s TaskSettlementSnapshot) Validate() error {
	if s.TaskID == "" || s.SettlementID == "" || s.Verdict == "" || s.SettlementHeight.Uint64() == 0 {
		return fmt.Errorf("Keeper settlement is incomplete")
	}
	return nil
}

type ChallengeCommitSnapshot struct {
	ChallengeID     string       `json:"challenge_id"`
	VerifierAddress string       `json:"verifier_address"`
	CommitHash      HexHash      `json:"commit_hash"`
	CommitHeight    Uint64String `json:"commit_height"`
	Status          string       `json:"status"`
}

type ChallengeResultReceiptSnapshot struct {
	ChallengeID      string       `json:"challenge_id"`
	VerifierAddress  string       `json:"verifier_address"`
	ResultRevealHash HexHash      `json:"result_reveal_hash"`
	AcceptedHeight   Uint64String `json:"accepted_height"`
	Status           string       `json:"status"`
}

type ChallengeFullResultRevealSnapshot struct {
	ChallengeID     string       `json:"challenge_id"`
	VerifierAddress string       `json:"verifier_address"`
	ResultDigest    HexHash      `json:"result_digest"`
	AcceptedHeight  Uint64String `json:"accepted_height"`
	Source          string       `json:"source"`
	Status          string       `json:"status"`
}

type TaskChallengeSummarySnapshot struct {
	SessionID          string `json:"session_id"`
	TaskID             string `json:"task_id"`
	OpenChallengeCount uint64 `json:"open_challenge_count"`
}

type TaskSnapshot struct {
	Status             string                     `json:"status"`
	UpdatedHeight      Uint64String               `json:"updated_height"`
	Assignment         AssignmentSnapshot         `json:"assignment"`
	InferReceipt       InferReceiptSnapshot       `json:"infer_receipt"`
	VerifierAssignment VerifierAssignmentSnapshot `json:"verifier_assignment"`
	Settlement         SettlementSnapshot         `json:"settlement"`
	CurrentContract    bool                       `json:"-"`
}

// TaskStatusTerminal is the status a settled task reports. The Keeper compacts
// such a task into TaskTerminalSummaryState, so the snapshot built from it
// (snapshotFromTerminalTask) carries the settlement and the assignment identity
// and nothing else: no verifier assignment, no infer deadline. Those fields
// read zero because the chain no longer holds them, not because anyone
// disagrees about their value, and every reader that cross-checks them has to
// make that allowance -- Validate below does, and so does the Keeper event
// enrichment in internal/daemon.
const TaskStatusTerminal = "TERMINAL"

// Validate does not require a non-zero order_sequence. Keeper creates a
// session's StreamState without assigning NextExpectedSequence, so the first
// order of every session is sequence 0 and the Keeper answers Query/Task with
// exactly that; requiring non-zero failed the authority read for every
// session-opening task. Nothing is lost - the sequence carries no completeness
// signal of its own, and task_id, which is required here, already commits to it
// through H_FIELDS_V1(TRUEOPEN_TASK_ID_V1, session_id, order_sequence).
func (s TaskSnapshot) Validate() error {
	if s.Status == TaskStatusTerminal {
		if s.Assignment.SessionID == "" || s.Assignment.TaskID == "" ||
			!s.Assignment.AcceptedTaskHash.IsSet() ||
			s.Assignment.ModelID == "" || s.Assignment.ProfileVersion.Uint32() == 0 || s.Settlement.TaskVerdict == "" {
			return fmt.Errorf("Keeper terminal task authority is incomplete")
		}
		return nil
	}
	if s.CurrentContract {
		if s.Status == "" || s.Assignment.SessionID == "" || s.Assignment.TaskID == "" ||
			!s.Assignment.AcceptedTaskHash.IsSet() ||
			s.Assignment.AcceptedOrderPayloadHash.IsZero() || s.Assignment.ModelID == "" ||
			s.Assignment.ProfileVersion.Uint32() == 0 {
			return fmt.Errorf("Keeper current task authority is incomplete")
		}
		if !s.InferReceipt.OutputHash.IsZero() {
			if s.InferReceipt.TaskID != s.Assignment.TaskID || s.InferReceipt.WinnerWorker != s.Assignment.SelectedWorker ||
				s.InferReceipt.InferReceiptHash.IsZero() || s.InferReceipt.ReceiptHeight.Uint64() == 0 {
				return fmt.Errorf("Keeper current infer receipt is incomplete")
			}
		}
		if len(s.VerifierAssignment.FormalVerifierSet) > 0 {
			if s.VerifierAssignment.TaskID != s.Assignment.TaskID || s.VerifierAssignment.OpenVerifyHeight.Uint64() == 0 ||
				s.VerifierAssignment.SampleSeedReadyHeight.Uint64() == 0 || s.VerifierAssignment.VerificationSampleSeed.IsZero() ||
				s.VerifierAssignment.CommitDeadlineHeight.Uint64() == 0 || s.VerifierAssignment.VerifyDeadlineHeight.Uint64() == 0 {
				return fmt.Errorf("Keeper current verifier assignment is incomplete")
			}
		}
		return nil
	}
	if s.Status == "" || s.Assignment.SessionID == "" || s.Assignment.TaskID == "" || s.Assignment.SelectedWorker == "" {
		return fmt.Errorf("Keeper task status and assignment identity are required")
	}
	if s.Assignment.AcceptedOrderPayloadHash.IsZero() {
		return fmt.Errorf("Keeper task accepted payload digest is required")
	}
	if s.Assignment.ModelID == "" || s.Assignment.ProfileVersion.Uint32() == 0 {
		return fmt.Errorf("Keeper task model and profile are required")
	}
	if s.Assignment.InferDeadlineHeight.Uint64() == 0 {
		return fmt.Errorf("Keeper task infer deadline is required")
	}
	if !s.InferReceipt.OutputHash.IsZero() {
		if s.InferReceipt.SessionID != s.Assignment.SessionID || s.InferReceipt.TaskID != s.Assignment.TaskID || s.InferReceipt.WinnerWorker != s.Assignment.SelectedWorker {
			return fmt.Errorf("Keeper infer receipt identity does not match assignment")
		}
		// canonical_output_package_hash and output_delivery_commitment are NOT in
		// this set. Node deleted both from task.v1.InferReceiptState
		// (proto/CHAIN_BINDINGS.md:265) and cortex-detailed-design.md:1032 puts "a parallel
		// commitment such as a package hash or a delivery hash" among the §13 hard
		// boundaries: output_hash is V1's only output content commitment. Demanding a
		// deleted parallel commitment here refused the authority read for every task
		// that reached this branch.
		if s.InferReceipt.InferReceiptCommitHash.IsZero() || s.InferReceipt.InferReceiptHash.IsZero() || s.InferReceipt.TraceCommitRoot.IsZero() || s.InferReceipt.CheckpointCommitRoot.IsZero() {
			return fmt.Errorf("Keeper infer receipt commitments are required")
		}
		if s.InferReceipt.TokenCount.Uint64() == 0 || s.InferReceipt.WorkUnit.Uint64() == 0 || s.InferReceipt.WorkerSignature == "" || s.InferReceipt.ReceiptMode == "" || s.InferReceipt.ReceiptHeight.Uint64() == 0 {
			return fmt.Errorf("Keeper infer receipt audit facts are required")
		}
	}
	if len(s.VerifierAssignment.FormalVerifierSet) > 0 {
		if s.VerifierAssignment.SessionID != s.Assignment.SessionID || s.VerifierAssignment.TaskID != s.Assignment.TaskID {
			return fmt.Errorf("Keeper verifier assignment identity does not match task")
		}
		if s.VerifierAssignment.OpenVerifyHeight.Uint64() == 0 || s.VerifierAssignment.SampleSeedReadyHeight.Uint64() == 0 || s.VerifierAssignment.CommitDeadlineHeight.Uint64() == 0 || s.VerifierAssignment.VerifyDeadlineHeight.Uint64() == 0 {
			return fmt.Errorf("Keeper verifier assignment base heights are required")
		}
		if s.VerifierAssignment.SampleSeedStatus == "" || s.VerifierAssignment.VerifierCandidateWindowHash.IsZero() || s.VerifierAssignment.ParamVersion == "" || s.VerifierAssignment.SampleRandomnessAggregationBlocks.Uint64() == 0 || s.VerifierAssignment.WorkerRevealWindowBlocks.Uint64() == 0 || s.VerifierAssignment.RevealWindowBlocks.Uint64() == 0 || s.VerifierAssignment.Stage3BuilderGraceBlocks.Uint64() == 0 {
			return fmt.Errorf("Keeper verifier assignment parameter snapshot is required")
		}
		workerRevealDeadline := s.VerifierAssignment.WorkerRevealDeadlineHeight.Uint64()
		revealDeadline := s.VerifierAssignment.RevealDeadlineHeight.Uint64()
		switch s.VerifierAssignment.SampleSeedStatus {
		case "PENDING":
			if !s.VerifierAssignment.VerificationSampleSeed.IsZero() || workerRevealDeadline != 0 || revealDeadline != 0 {
				return fmt.Errorf("Keeper pending verifier assignment contains ready-only fields")
			}
		case "READY":
			if s.VerifierAssignment.VerificationSampleSeed.IsZero() {
				return fmt.Errorf("Keeper ready verifier assignment is missing its sample seed")
			}
			if (workerRevealDeadline == 0) != (revealDeadline == 0) || (workerRevealDeadline != 0 && (workerRevealDeadline >= revealDeadline || revealDeadline >= s.VerifierAssignment.VerifyDeadlineHeight.Uint64())) {
				return fmt.Errorf("Keeper verifier reveal deadlines are inconsistent")
			}
		default:
			return fmt.Errorf("Keeper verifier sample seed status %q is unsupported", s.VerifierAssignment.SampleSeedStatus)
		}
	}
	return nil
}

type AssignmentAccepted struct {
	TaskID string `json:"task_id"`
	Height uint64 `json:"height"`
}

type AssignmentFinalized struct {
	TaskID              string     `json:"task_id"`
	SessionID           string     `json:"session_id"`
	OrderSequence       uint64     `json:"order_sequence"`
	OrderDigest         codec.Hash `json:"order_digest"`
	Winner              string     `json:"winner"`
	WinnerConfirmHeight uint64     `json:"winner_confirm_height"`
	InferDeadlineHeight uint64     `json:"infer_deadline_height"`
	ModelID             string     `json:"model_id"`
	ProfileVersion      uint32     `json:"profile_version"`
	Capability          string     `json:"capability"`
	Input               []byte     `json:"input"`
	// BuilderOperatorAddress is the Builder that received the Task. Its Nexus
	// holds the input and must receive the output.
	BuilderOperatorAddress string `json:"builder_operator_address"`
}
