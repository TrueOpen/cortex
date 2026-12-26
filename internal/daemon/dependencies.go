package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/diagnostics"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/txclient"
)

const (
	// UnsafeInsecureDescriptorMarker records that a plaintext http:// Builder
	// endpoint is accepted: both where the on-chain descriptor publishes it and
	// where the task-data transport dials it. V1 Task payloads are application
	// plaintext, so this exposes prompts and outputs on the wire.
	UnsafeInsecureDescriptorMarker = "UNSAFE_INSECURE_DESCRIPTOR"
	// UnsafeDescriptorTLSDowngradeMarker records that a Builder endpoint the
	// descriptor published as https:// or grpcs:// is dialled in the clear. It
	// is reported on top of UnsafeInsecureDescriptorMarker rather than instead
	// of it, because the downgrade cannot be configured without the plaintext
	// opt-in — the extra fact it carries is that consensus state asked for TLS
	// and this node is not honouring it.
	UnsafeDescriptorTLSDowngradeMarker = "UNSAFE_DESCRIPTOR_TLS_DOWNGRADE"
)

type DependencyOptions struct {
	ModelClient    modelservice.Client
	ModelTransport modelservice.Transport
	TaskDataClient builderclient.TaskDataClient
	TxClient       txclient.Client
	Keeper         KeeperClient
}

// KeeperClient is the runtime's Keeper injection point. It is deliberately
// minimal, and the runtime narrows it to richer capabilities where it needs
// them: TaskReceiptFactsReader for the frozen Task reads the Worker receipt and
// verifier result paths sign, TaskLiabilityReader, KeeperModelRegistryReader.
// The client BuildRuntimeWithOptions constructs on its own,
// *chainclient.KeeperABCIClient, implements all of them - task_facts.go asserts
// that one statically. A client injected through DependencyOptions.Keeper that
// does not implement TaskReceiptFactsReader still builds, and NewTaskFacts turns
// it into a reader that fails closed by name rather than a silent nil.
type KeeperClient interface {
	ChainHeight(context.Context) (uint64, error)
}

// ErrTypedNilKeeperClient refuses an injected Keeper that is an interface value
// holding a nil pointer, such as (*chainclient.KeeperABCIClient)(nil).
//
// That value is NOT == nil, so every `Keeper == nil` fallback in this package
// and in runtime.go treats it as a usable client, and every capability narrowing
// succeeds on it: the method set belongs to the type, not to the value. The
// first actual call then dereferences a nil receiver and panics somewhere far
// from the injection that caused it.
//
// It is refused here, at the one place a DependencyOptions.Keeper enters the
// daemon, rather than nil-checked at each use: the downstream code deliberately
// treats nil as "no Keeper configured", and a value that lies about being nil
// has no honest reading anywhere below this line.
var ErrTypedNilKeeperClient = errors.New("injected Keeper client is a typed nil")

// requireUsableKeeperClient is that refusal. reflect is the only way to ask an
// interface value whether the pointer inside it is nil; the alternative is
// waiting for the panic.
func requireUsableKeeperClient(keeper KeeperClient) error {
	if keeper == nil {
		return nil
	}
	value := reflect.ValueOf(keeper)
	switch value.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.UnsafePointer, reflect.Interface:
		if value.IsNil() {
			return fmt.Errorf(
				"%w (%T): it is not == nil, so it would be selected as a usable Keeper and "+
					"panic on its first call; pass a constructed client or leave the option unset",
				ErrTypedNilKeeperClient, keeper)
		}
	}
	return nil
}

type Dependencies struct {
	Model          modelservice.Client
	Manifests      *modelmanifest.Fetcher
	Builder        builderclient.Client
	OutputPackages builderclient.OutputPackageStore
	TaskData       builderclient.TaskDataClient
	Keeper         KeeperClient
	Tx             txclient.Client
	Diagnostics    diagnostics.Diagnostics
}

func BuildDependencies(cfg config.Config, opts DependencyOptions) (Dependencies, error) {
	if err := cfg.Validate(); err != nil {
		return Dependencies{}, err
	}
	// Refused before the mode branch: a typed-nil Keeper is a caller fault
	// whatever the mode, and config.ModeFake returns from this function before
	// the option is ever read.
	if err := requireUsableKeeperClient(opts.Keeper); err != nil {
		return Dependencies{}, err
	}

	report := diagnostics.Diagnostics{
		Mode:                 cfg.Mode,
		ModelTransport:       cfg.ModelManagement.Transport,
		KeeperEndpoint:       cfg.Node.RPCEndpoint,
		NexusIngress:         cfg.Nexus.IngressURL,
		NexusBuilderOperator: cfg.Nexus.BuilderOperatorAddress,
	}
	if cfg.Nexus.AllowInsecureDescriptor {
		report.SecurityWarnings = append(report.SecurityWarnings, UnsafeInsecureDescriptorMarker)
	}
	if cfg.Nexus.DowngradeDescriptorTLS {
		report.SecurityWarnings = append(report.SecurityWarnings, UnsafeDescriptorTLSDowngradeMarker)
	}
	deps := Dependencies{Diagnostics: report}

	if cfg.Mode == config.ModeFake {
		deps.Model = modelservice.NewFakeService()
		deps.Builder = builderclient.NewFakeClient()
		deps.Diagnostics.Dependencies = []diagnostics.DependencyStatus{
			fixtureReady("chain", cfg.Node.RPCEndpoint),
			fixtureReady("model_service", cfg.ModelManagement.Endpoint),
			fixtureReady("store", cfg.Store.Path),
			fixtureReady("keeper", cfg.Node.RPCEndpoint),
			fixtureReady("keeper_identity", cfg.LocalIdentity.OperatorAddress),
			fixtureReady("model_support", strings.Join(cfg.LocalIdentity.SupportedModelProfiles, ",")),
			fixtureReady("builder_descriptor", "fixture"),
			fixtureReady("tx_broadcaster", cfg.Node.RESTEndpoint),
		}
		return deps, nil
	}

	deps.Keeper = opts.Keeper
	if deps.Keeper == nil {
		nodeTransport, err := nodeHTTPTransport(cfg)
		if err != nil {
			return Dependencies{}, err
		}
		nodeKeeper, err := newNodeKeeperClient(cfg, nodeTransport)
		if err != nil {
			return Dependencies{}, err
		}
		deps.Keeper = tuneKeeperClient(nodeKeeper)
	}
	deps.Tx = opts.TxClient
	modelReady := opts.ModelClient != nil || opts.ModelTransport != nil || isLocalModelTransport(cfg) || isFakeModelTransport(cfg)
	// chain, keeper and store start unprobed: the readiness controller replaces
	// them with live results.
	model := modelStatus(modelEndpoint(cfg), isLocalModelTransport(cfg) || isFakeModelTransport(cfg), modelReady, "model transport is required")
	if cfg.DiffusionOnly() && opts.ModelClient == nil && opts.ModelTransport == nil {
		model = noTextModelServiceStatus()
	}
	deps.Diagnostics.Dependencies = []diagnostics.DependencyStatus{
		unprobed("chain", cfg.Node.RPCEndpoint),
		model,
		unprobed("store", cfg.Store.Path),
		unprobed("keeper", cfg.Node.RPCEndpoint),
		builderDescriptorStatus(cfg, false, "Builder service descriptor has not been verified yet"),
		txBroadcasterStatus(cfg, opts.TxClient != nil),
	}
	if cfg.Diffusion.Enabled() {
		deps.Diagnostics.Dependencies = append(deps.Diagnostics.Dependencies,
			diffusionServiceStatus(cfg, false, "readiness probe has not completed yet"))
	}
	switch {
	case opts.ModelClient != nil:
		deps.Model = opts.ModelClient
	case opts.ModelTransport != nil:
		deps.Model = modelservice.NewRemoteClient(opts.ModelTransport)
	case cfg.AuditOnly():
		// An audit-only node has no model service: no client is built, and the
		// workload that needs one (inference, logprob verification) never runs.
	case cfg.DiffusionOnly():
		// Nor has a diffusion-only node: it generates through the ivc worker
		// service (DiffusionWorker), refuses text profiles, and declares no
		// logprob verification capability.
	case isLocalModelTransport(cfg):
		// Only models bound to their chain repo_id are advertised or served.
		// The binding needs a chain read, so it happens in the model-service
		// readiness check (bindLocalModels), which keeps the node unready
		// until every configured model is bound and served.
		local := modelservice.NewLocalService(cfg.ModelManagement.Endpoint, cfg.LocalIdentity.ModelServiceID, cfg.ModelManagement.MaxConcurrency, cfg.ModelManagement.InferTimeout(), cfg.ModelManagement.ProbeTimeout())
		if d := cfg.ModelManagement.IdleConnTimeout(); d > 0 {
			local.SetIdleConnTimeout(d)
		}
		// An engine shared with other clients may require a bearer key. A
		// configured file that cannot be read, or holds no key, stops startup:
		// running on would only show every request refused with 401.
		if path := strings.TrimSpace(cfg.ModelManagement.APIKeyFile); path != "" {
			key, err := readModelAPIKey(path)
			if err != nil {
				return Dependencies{}, fmt.Errorf("model_management.api_key_file: %w", err)
			}
			local.SetAPIKey(key)
		}
		// Each chain-registered profile's output_decoding.eos_token_ids decide
		// which generated tokens the committed output covers. They are read
		// from the profile manifest through the same cache, manifest_uri and
		// mirrors as the startup manifest gate, and accepted only from bytes
		// that hash to the chain's manifest_hash. This holds for this
		// operator's own registrations too, which the gate lets through
		// unfetched: they are read from manifest_uri, or from a copy the
		// operator placed in the cache as <manifest_hash hex>.json, which is
		// hash-checked like any other source.
		manifests, err := modelmanifest.NewFetcher(modelmanifest.FetcherConfig{
			CacheDir:       cfg.ManifestCacheDir(),
			IPFSGateway:    cfg.ModelManifest.IPFSGateway,
			Mirrors:        cfg.ModelManifest.Mirrors,
			HFHubCacheDirs: []string{cfg.HFHubCacheDir()},
		}, nil)
		if err != nil {
			return Dependencies{}, fmt.Errorf("model_manifest: %w", err)
		}
		deps.Manifests = manifests
		local.SetAnchorCommitTimeout(cfg.ModelManagement.AnchorCommitTimeout())
		local.SetAnchorSeedRule(cfg.ModelManagement.AnchorSeedRule)
		local.SetOutputDecodingSource(manifests)
		// A manifest that declares DECODE_VECTORS makes this engine prove,
		// before any decode is committed or compared, that it reproduces every
		// declared case. The vectors file is read from the manifest cache as
		// <sha256 hex>.decode_vectors.json or from the mirrors, and only bytes
		// hashing to the manifest's committed digest are accepted.
		local.SetDecodeVectorsSource(manifests)
		// The chat path builds each committed output, and the frames streamed
		// to the Builder, from the vocabulary of the tokenizer.json the
		// profile manifest pins, read from <sha256 hex>.tokenizer.json in the
		// manifest cache or from the engine's Hugging Face hub cache and
		// accepted only when it hashes to the manifest's digest. A profile
		// whose tokenizer cannot be obtained keeps the engine's per-token
		// bytes, as before.
		local.SetTokenizerSource(manifests)
		if resolver := newKeeperLocalProfileResolver(deps.Keeper); resolver != nil {
			local.SetProfileResolver(resolver)
		}
		// A production Worker must not commit an output the Verifiers' decode
		// comparison would fault: corroborate every committed output against
		// the engine's own decode of its token ids before publishing.
		local.SetDetokenizeCorroboration(true)
		// Which comparison that corroboration runs is a rollout switch: the
		// pre-D5 byte equality until every Verifier accepts the D5
		// truncation-tail rule (model_management.relaxed_tail_selfcheck).
		local.SetRelaxedTailSelfCheck(cfg.ModelManagement.RelaxedTailSelfCheck)
		deps.Model = local
	case isFakeModelTransport(cfg):
		fake, err := modelservice.NewSharedFakeService(cfg.LocalIdentity.ModelServiceID, cfg.TaskExecution.FixtureRoot, configuredModelIDs(cfg)...)
		if err != nil {
			return Dependencies{}, err
		}
		deps.Model = fake
		packages, err := builderclient.NewFixtureOutputPackageStore(cfg.TaskExecution.FixtureRoot)
		if err != nil {
			return Dependencies{}, err
		}
		deps.OutputPackages = packages
	}
	deps.TaskData = opts.TaskDataClient
	// The Builder client is a local validator now: no Nexus call takes
	// cfg.Nexus.IngressURL as a target. The ingress URL survives only as the
	// readiness cross-check against the Builder's on-chain descriptor
	// (Runtime.checkBuilderDescriptorReadiness).
	deps.Builder = builderclient.NewNexusClient()
	return deps, nil
}

type keeperCurrentModelProfileReader interface {
	CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error)
}

type keeperLocalProfileResolver struct {
	currentModelProfile keeperCurrentModelProfileReader
}

func newKeeperLocalProfileResolver(keeper KeeperClient) modelservice.LocalProfileResolver {
	reader, ok := keeper.(keeperCurrentModelProfileReader)
	if !ok {
		return nil
	}
	return keeperLocalProfileResolver{currentModelProfile: reader}
}

func (r keeperLocalProfileResolver) ResolveLocalProfile(ctx context.Context, modelID string, profileVersion string) (chainclient.CurrentProfileSnapshot, error) {
	snapshot, err := r.currentModelProfile.CurrentModelProfile(ctx, modelID, profileVersion)
	if err != nil {
		return chainclient.CurrentProfileSnapshot{}, err
	}
	return snapshot.Profile, nil
}

// fixtureReady reports a dependency that is satisfied by a fixture rather than
// by a live check. Fake mode substitutes in-process fakes for every boundary, so
// claiming readiness there is truthful.
func fixtureReady(name string, endpoint string) diagnostics.DependencyStatus {
	return diagnostics.DependencyStatus{
		Name:       name,
		Endpoint:   diagnostics.RedactEndpoint(endpoint),
		Configured: strings.TrimSpace(endpoint) != "",
		Ready:      true,
	}
}

// unprobed reports a dependency whose readiness has not been established yet.
//
// This replaces a constructor that hardcoded Ready: true for chain, keeper and
// store. Those three were therefore reported ready for the lifetime of the
// process no matter what: on a devnet whose chain had been unreachable for
// hours, and whose nodes had already exited once on `invalid CometBFT latest
// block height "0"`, `cortexctl diagnostics` still said the chain was ready.
// Startup cannot know whether a remote boundary works, so it must not claim to.
func unprobed(name string, endpoint string) diagnostics.DependencyStatus {
	return diagnostics.DependencyStatus{
		Name:       name,
		Endpoint:   diagnostics.RedactEndpoint(endpoint),
		Configured: strings.TrimSpace(endpoint) != "",
		Ready:      false,
		Error:      "readiness probe has not completed yet",
	}
}

// realStatus, unprobed and fixtureReady are the three constructors every
// dependency row in this package is built by, so the endpoint credential
// stripping lives in them. cortexctl prints this record and operators paste
// that output into issues.
func realStatus(name string, endpoint string, ready bool, message string) diagnostics.DependencyStatus {
	status := diagnostics.DependencyStatus{
		Name:       name,
		Endpoint:   diagnostics.RedactEndpoint(endpoint),
		Configured: strings.TrimSpace(endpoint) != "",
		Ready:      ready,
	}
	if !ready {
		status.Error = message
	}
	return status
}

func modelStatus(endpoint string, local bool, ready bool, message string) diagnostics.DependencyStatus {
	status := realStatus("model_service", endpoint, ready, message)
	if local {
		status.Configured = true
	}
	return status
}

// configuredModelIDs lists the chain model identifiers this node declares
// support for. The fake model service advertises them so handraise eligibility
// can match real Keeper records without a live model service.
type keeperCurrentModelReader interface {
	CurrentModel(context.Context, string) (chainclient.CurrentModelSnapshot, error)
}

// bindLocalModels binds every configured model id to the repo_id its chain
// ModelState names, and refuses when the local vLLM does not serve that
// repository. The operator configures the model id explicitly; nothing is
// derived from the repository name.
func bindLocalModels(ctx context.Context, keeper KeeperClient, local *modelservice.LocalService, modelIDs []string) error {
	if len(modelIDs) == 0 {
		return fmt.Errorf("no model id is configured for the local model service")
	}
	reader, ok := keeper.(keeperCurrentModelReader)
	if !ok {
		return fmt.Errorf("Keeper client cannot read ModelState to bind local models")
	}
	for _, modelID := range modelIDs {
		model, err := reader.CurrentModel(ctx, modelID)
		if err != nil {
			return fmt.Errorf("query ModelState %s: %w", modelID, err)
		}
		if err := model.Validate(); err != nil {
			return err
		}
		if model.ModelID != modelID {
			return fmt.Errorf("ModelState %s answered for model %s", modelID, model.ModelID)
		}
		if err := local.BindModel(modelID, model.Provider, model.RepoID); err != nil {
			return err
		}
		if err := local.CheckServed(ctx, modelID); err != nil {
			return fmt.Errorf("model %s (%s %s): %w", modelID, model.Provider, model.RepoID, err)
		}
	}
	return nil
}

// textModelIDs is configuredModelIDs without the diffusion (image, video,
// speech) profiles: those are served by the diffusion service, and the local
// text engine never serves their repository, so binding them would keep a node
// that runs both a text engine and a diffusion profile unready forever. The
// chain's profile decides which is which; without a profile reader every id is
// kept, as before.
func textModelIDs(ctx context.Context, keeper any, cfg config.Config) ([]string, error) {
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil, err
	}
	reader, ok := keeper.(diffusionProfileReader)
	if !ok {
		return configuredModelIDs(cfg), nil
	}
	seen := make(map[string]bool, len(profiles))
	diffusion := make(map[string]bool, len(profiles))
	for _, profile := range profiles {
		current, err := reader.CurrentModelProfile(ctx, profile.ModelID, fmt.Sprintf("%d", profile.ProfileVersion))
		if err != nil {
			return nil, fmt.Errorf("query Keeper model profile %s@%d: %w", profile.ModelID, profile.ProfileVersion, err)
		}
		if current.Profile.IsDiffusion() {
			diffusion[profile.ModelID] = true
		}
	}
	ids := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		if seen[profile.ModelID] || diffusion[profile.ModelID] {
			continue
		}
		seen[profile.ModelID] = true
		ids = append(ids, profile.ModelID)
	}
	return ids, nil
}

// DependencyProfileTokenizerPrefix names the readiness rows that report each
// configured text profile's tokenizer vocabulary (ProfileTokenizerDependencyName).
// They never gate readiness: a profile without its vocabulary still serves,
// building outputs from the engine's per-token bytes, and these rows are how
// that degraded state is seen.
const DependencyProfileTokenizerPrefix = "profile_tokenizer:"

// ProfileTokenizerDependencyName is the readiness row of one profile's
// tokenizer vocabulary.
func ProfileTokenizerDependencyName(modelID, profileVersion string) string {
	return DependencyProfileTokenizerPrefix + modelID + "@" + profileVersion
}

// ConfiguredTextProfiles lists the supported_model_profiles a local model
// service serves on the text path: those whose committed outputs a profile
// tokenizer builds. It is empty unless model_management.transport is local.
func ConfiguredTextProfiles(cfg config.Config) []modelservice.ProfileRef {
	if !isLocalModelTransport(cfg) {
		return nil
	}
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil
	}
	refs := make([]modelservice.ProfileRef, 0, len(profiles))
	for _, profile := range profiles {
		if profile.Capability != modelservice.CapabilityLLMTextV1 {
			continue
		}
		refs = append(refs, modelservice.ProfileRef{ModelID: profile.ModelID, ProfileVersion: strconv.FormatUint(uint64(profile.ProfileVersion), 10)})
	}
	return refs
}

func configuredModelIDs(cfg config.Config) []string {
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(profiles))
	ids := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		if _, ok := seen[profile.ModelID]; ok {
			continue
		}
		seen[profile.ModelID] = struct{}{}
		ids = append(ids, profile.ModelID)
	}
	return ids
}

// builderDescriptorStatus reports the Builder descriptor verification slot.
// Verification is only possible once an operator names the Builder that owns the
// configured ingress; until then the slot stays ready but unconfigured so a
// deployment without a published descriptor is not silently held down.
// txBroadcasterStatus records the direct Cosmos transaction path.
//
// Two things about it were misreported for as long as it existed. The endpoint
// is node.rest_endpoint, not node.rpc_endpoint: the probe reads the Cosmos Auth
// account over REST (txclient.Broadcaster) and never dials CometBFT RPC, so
// printing :26657 pointed operators at the wrong port. And it is Optional
// unless an enabled workload path actually submits a transaction — normal
// Worker and Verifier material goes through Nexus/Builder — which the workload
// gate already knew (workloadDependenciesReady) while the record did not.
func txBroadcasterStatus(cfg config.Config, ready bool) diagnostics.DependencyStatus {
	status := realStatus("tx_broadcaster", cfg.Node.RESTEndpoint, ready,
		"tx broadcaster is unavailable; it is required only for enabled direct transaction paths")
	status.Optional = !cfg.RequiresWorkloadTx()
	return status
}

func builderDescriptorStatus(cfg config.Config, verified bool, message string) diagnostics.DependencyStatus {
	if !cfg.Nexus.VerifiesBuilderDescriptor() {
		return diagnostics.DependencyStatus{Name: "builder_descriptor", Configured: false, Ready: true}
	}
	return realStatus("builder_descriptor", cfg.Nexus.BuilderOperatorAddress, verified, message)
}

func isLocalModelTransport(cfg config.Config) bool {
	return strings.EqualFold(strings.TrimSpace(cfg.ModelManagement.Transport), "local")
}

func isFakeModelTransport(cfg config.Config) bool {
	return strings.EqualFold(strings.TrimSpace(cfg.ModelManagement.Transport), "fake")
}

func modelEndpoint(cfg config.Config) string {
	if isFakeModelTransport(cfg) {
		return cfg.TaskExecution.FixtureRoot
	}
	return cfg.ModelManagement.Endpoint
}

// readModelAPIKey reads the engine's bearer key from path, without the
// surrounding whitespace an editor or `echo` leaves. The error never carries
// the file's content.
func readModelAPIKey(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", fmt.Errorf("%s holds no key", path)
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return "", fmt.Errorf("%s holds more than one line or word; it must hold only the key", path)
	}
	return key, nil
}
