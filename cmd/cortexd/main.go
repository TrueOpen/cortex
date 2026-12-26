package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/adminapi"
	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/buildinfo"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/diagnostics"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelregistry"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/observability"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/taskfacts"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/worker"
)

var runtimeBuilder = buildDaemonRuntime

// auditHost is what the audit capability's block-producer check reads; tests
// replace it.
var auditHost = auditduty.OSHost

func buildDaemonRuntime(ctx context.Context, cfg config.Config) (*daemon.Runtime, error) {
	return daemon.BuildRuntimeWithOptions(ctx, cfg, daemonRuntimeOptions())
}

// daemonRuntimeOptions carries what cortexd, and only cortexd, adds to a runtime
// built from configuration: the logging seams. Tests build runtimes without
// them, which is why the observer is an option rather than a default inside the
// daemon package.
func daemonRuntimeOptions() daemon.RuntimeOptions {
	return daemon.RuntimeOptions{
		TaskTraceObserver: func(record observability.LogRecord) {
			observability.Emit(record)
		},
	}
}

// signerForRuntime resolves the signer built during runtime construction. It
// is a variable so tests can inject a stub without standing up a signing
// service or a key file.
var signerForRuntime = func(rt *daemon.Runtime) signer.Signer { return rt.SigningClient() }

func main() {
	observability.SetDefaultLogger(os.Stderr)
	if err := run(context.Background(), os.Args[1:]); err != nil {
		slog.Error("cortexd failed", slog.Any("error", err))
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	cmd := newRootCommand(ctx, os.Stdout)
	cmd.SetArgs(normalizeLegacyDaemonArgs(args))
	return cmd.Execute()
}

func normalizeLegacyDaemonArgs(args []string) []string {
	normalized := append([]string(nil), args...)
	if len(normalized) == 1 && normalized[0] == "version" {
		return []string{"--version"}
	}
	for i, arg := range normalized {
		if arg == "-config" {
			normalized[i] = "--config"
		} else if arg == "-version" {
			normalized[i] = "--version"
		} else if strings.HasPrefix(arg, "-config=") {
			normalized[i] = "--" + strings.TrimPrefix(arg, "-")
		}
	}
	return normalized
}

type daemonFlags struct {
	configPath                   string
	mode                         string
	chainID                      string
	adminSocket                  string
	modelEndpoint                string
	modelTransport                      string
	modelMaxConcurrency                 string
	modelIdleConnTimeoutMS              string
	nodeRPC                      string
	nodeGRPC                     string
	nodeREST                     string
	keeperAPI                    string
	keeperPollInterval           string
	keeperMaxLagBlocks           string
	keeperReadBehindBlocks       string
	keeperFastJoinLookback       string
	inventoryEnabled             string
	inventorySource              string
	inventoryNvidiaSMIPath       string
	inventoryRegion              string
	inventoryRefreshIntervalMS   string
	inventoryValidityBlocks      string
	taskRetryDelay               string
	taskMaxRetryAttempts         string
	taskInputResolver            string
	taskFixtureRoot                     string
	taskMaxOutputBytes                  string
	taskAsyncOutputFramePersistence     string
	nexusIngress                 string
	nexusAuthTokenFile           string
	evidenceRoot                 string
	artifactsRoot                string
	storePath                    string
	signerURI                    string
	signerReadinessProofInterval string
	signerPasswordEnv            string
	signerPasswordFile           string
	signerPasswordStdin          bool
	operatorAddress              string
	serviceKeyRef                string
	modelProfiles                string
	modelServiceID               string
	nexusBuilderOperator         string
	nexusAllowInsecureDescriptor bool
	nexusDowngradeDescriptorTLS  bool
	modelAPIKeyFile              string
	modelServiceTLSCAFile        string
	modelServiceTLSPubkeyHash    string
	nodeTLSCAFile                string
	nodeTLSPubkeyHash            string
	healthBind                   string
	dispatchBuilders             string
	anchorAdmissionFile          string
	anchorAdmissionMaxAgeS       string
	intakeGateFile               string
	intakeGateMaxAgeS            string
	billingAttachTokenMetadata   bool
	inlineOutputMaxBytes         string
	inlineUploadMaxMS            string
	inlineUploadStallMS          string
	releaseSlotAtDelivery        string
	finishingPerSlot             string
	finishingMaxBytes            string
	asrEnforcePaidDurationCap    bool
}

func newRootCommand(ctx context.Context, stdout io.Writer) *cobra.Command {
	var values daemonFlags
	cmd := &cobra.Command{
		Use:           "cortexd",
		Short:         "Run the Cortex control-plane daemon",
		Version:       buildinfo.Current(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			overrides := make(map[string]string)
			for flagName, key := range map[string]string{
				"mode": "mode", "chain-id": "chain_id", "admin-socket": "admin_socket",
				"model-endpoint": "model_endpoint", "model-transport": "model_transport",
				"model-max-concurrency":         "model_max_concurrency",
				"model-idle-conn-timeout-ms":    "model_idle_conn_timeout_ms",
				"node-rpc":              "node_rpc", "node-rest": "node_rest", "node-grpc": "node_grpc", "keeper-api": "keeper_api",
				"keeper-poll-interval-ms": "keeper_poll_interval_ms", "keeper-max-lag-blocks": "keeper_max_lag_blocks",
				"keeper-read-behind-blocks":        "keeper_read_behind_blocks",
				"keeper-fast-join-lookback-blocks": "keeper_fast_join_lookback_blocks", "task-retry-delay-ms": "task_retry_delay_ms",
				"inventory-enabled": "inventory_enabled", "inventory-source": "inventory_source", "inventory-nvidia-smi-path": "inventory_nvidia_smi_path",
				"inventory-region": "inventory_region", "inventory-refresh-interval-ms": "inventory_refresh_interval_ms", "inventory-validity-blocks": "inventory_validity_blocks",
				"task-max-retry-attempts": "task_max_retry_attempts",
				"task-input-resolver":     "task_input_resolver",
				"task-fixture-root":       "task_fixture_root",
				"task-max-output-bytes":                   "task_max_output_bytes",
				"task-async-output-frame-persistence":     "task_async_output_frame_persistence",
				"nexus-ingress":           "nexus_ingress",
				"nexus-auth-token-file":   "nexus_auth_token_file",
				"evidence-root":           "evidence_root",
				"artifacts-root":          "artifacts_root",
				"store-path":              "store_path", "signer-uri": "signer_uri",
				"signer-readiness-proof-interval-ms": "signer_readiness_proof_interval_ms",
				"signer-password-env":                "signer_password_env", "signer-password-file": "signer_password_file",
				"signer-password-stdin": "signer_password_stdin",
				"operator-address":      "operator_address", "service-key-ref": "service_key_ref",
				"model-profiles":                  "model_profiles",
				"model-service-id":                "model_service_id",
				"nexus-builder-operator-address":  "nexus_builder_operator_address",
				"nexus-allow-insecure-descriptor": "nexus_allow_insecure_descriptor",
				"nexus-downgrade-descriptor-tls":  "nexus_downgrade_descriptor_tls",
				"model-api-key-file":              "model_api_key_file",
				"model-service-tls-ca-file":       "model_service_tls_ca_file",
				"model-service-tls-pubkey-hash":   "model_service_tls_pubkey_hash",
				"node-tls-ca-file":                "node_tls_ca_file",
				"node-tls-pubkey-hash":            "node_tls_pubkey_hash",
				"health-bind":                     "health_bind",
				"dispatch-builders":               "dispatch_builders",
				"anchor-admission-file":           "anchor_admission_file",
				"anchor-admission-max-age-s":      "anchor_admission_max_age_s",
				"intake-gate-file":                "intake_gate_file",
				"intake-gate-max-age-s":           "intake_gate_max_age_s",
				"billing-attach-token-metadata":   "billing_attach_token_metadata",
				"inline-output-max-bytes":         "inline_output_max_bytes",
				"inline-upload-max-ms":            "inline_upload_max_ms",
				"inline-upload-stall-ms":          "inline_upload_stall_ms",
				"release-slot-at-delivery":        "release_slot_at_delivery",
				"finishing-per-slot":              "finishing_per_slot",
				"finishing-max-bytes":             "finishing_max_bytes",
				"asr-enforce-paid-duration-cap":   "asr_enforce_paid_duration_cap",
			} {
				if cmd.Flags().Changed(flagName) {
					overrides[key] = cmd.Flags().Lookup(flagName).Value.String()
				}
			}
			cfg, err := config.LoadFileWithOverrides(values.configPath, overrides)
			if err != nil {
				return err
			}
			return runDaemon(cmd.Context(), cfg)
		},
	}
	cmd.SetContext(ctx)
	cmd.SetOut(stdout)
	cmd.SetErr(stdout)
	flags := cmd.Flags()
	flags.StringVar(&values.configPath, "config", "configs/dev.yaml", "path to YAML config file")
	flags.StringVar(&values.mode, "mode", "", "runtime mode (overrides CORTEX_MODE)")
	flags.StringVar(&values.chainID, "chain-id", "", "chain ID (overrides CORTEX_CHAIN_ID)")
	flags.StringVar(&values.adminSocket, "admin-socket", "", "admin Unix socket path")
	flags.StringVar(&values.modelEndpoint, "model-endpoint", "", "model service endpoint")
	flags.StringVar(&values.modelTransport, "model-transport", "", "model transport: fake, local, or grpc")
	flags.StringVar(&values.modelMaxConcurrency, "model-max-concurrency", "", "concurrent inference requests the model service can hold (required for transport local)")
	flags.StringVar(&values.modelIdleConnTimeoutMS, "model-idle-conn-timeout-ms", "", "pooled HTTP idle keep-alive timeout to the local model engine in milliseconds (0 uses default 4000ms)")
	flags.StringVar(&values.nodeRPC, "node-rpc", "", "CometBFT RPC endpoint")
	flags.StringVar(&values.nodeGRPC, "node-grpc", "", "Cosmos SDK gRPC endpoint (grpcs://host:port) for Keeper state reads; empty keeps them on --node-rpc")
	flags.StringVar(&values.nodeREST, "node-rest", "", "Cosmos REST endpoint")
	flags.StringVar(&values.keeperAPI, "keeper-api", "", "deprecated Keeper REST endpoint (ignored for reads)")
	flags.StringVar(&values.keeperPollInterval, "keeper-poll-interval-ms", "", "Keeper polling interval in milliseconds")
	flags.StringVar(&values.keeperMaxLagBlocks, "keeper-max-lag-blocks", "", "maximum allowed Keeper lag in blocks")
	flags.StringVar(&values.keeperReadBehindBlocks, "keeper-read-behind-blocks", "", "keep the chain event scan this many blocks below the reported tip (0: read to the tip)")
	flags.StringVar(&values.keeperFastJoinLookback, "keeper-fast-join-lookback-blocks", "", "with an empty store, start reading chain events this many blocks behind the tip instead of at genesis (0: replay from genesis)")
	flags.StringVar(&values.inventoryEnabled, "inventory-enabled", "", "report this host's GPUs to the Builders (display only)")
	flags.StringVar(&values.inventorySource, "inventory-source", "", "where the GPUs are read from: nvidia_smi or none")
	flags.StringVar(&values.inventoryNvidiaSMIPath, "inventory-nvidia-smi-path", "", "path of nvidia-smi")
	flags.StringVar(&values.inventoryRegion, "inventory-region", "", "operator-reported ISO 3166-1 alpha-2 region, upper case")
	flags.StringVar(&values.inventoryRefreshIntervalMS, "inventory-refresh-interval-ms", "", "how often the GPUs are read again, in milliseconds")
	flags.StringVar(&values.inventoryValidityBlocks, "inventory-validity-blocks", "", "how many blocks one inventory report is valid (2..14400)")
	flags.StringVar(&values.taskRetryDelay, "task-retry-delay-ms", "", "task retry delay in milliseconds")
	flags.StringVar(&values.taskMaxRetryAttempts, "task-max-retry-attempts", "", "bound on task queue retries for rows with no protocol deadline")
	flags.StringVar(&values.taskInputResolver, "task-input-resolver", "", "task input resolver: fixture or nexus")
	flags.StringVar(&values.taskFixtureRoot, "task-fixture-root", "", "fixture root for the fixture input resolver")
	flags.StringVar(&values.taskMaxOutputBytes, "task-max-output-bytes", "", "bound on the Verifier output artifact fetch in bytes; 0 takes the built-in default")
	flags.StringVar(&values.taskAsyncOutputFramePersistence, "task-async-output-frame-persistence", "", "enable asynchronous batched output frame persistence (default true; false reverts to synchronous per-frame persistence)")
	flags.StringVar(&values.nexusIngress, "nexus-ingress", "", "Nexus ingress endpoint")
	flags.StringVar(&values.nexusAuthTokenFile, "nexus-auth-token-file", "", "Nexus token file path")
	flags.StringVar(&values.evidenceRoot, "evidence-root", "", "deprecated; use --artifacts-root")
	flags.StringVar(&values.artifactsRoot, "artifacts-root", "", "task artifacts root path")
	flags.StringVar(&values.storePath, "store-path", "", "Pebble database directory")
	flags.StringVar(&values.signerURI, "signer-uri", "", "signer service or key-file URI")
	flags.StringVar(&values.signerReadinessProofInterval, "signer-readiness-proof-interval-ms", "", "signer readiness proof interval in milliseconds")
	flags.StringVar(&values.signerPasswordEnv, "signer-password-env", "", "environment variable containing the signer password")
	flags.StringVar(&values.signerPasswordFile, "signer-password-file", "", "file containing the signer password")
	flags.BoolVar(&values.signerPasswordStdin, "signer-password-stdin", false, "read the signer password from standard input")
	flags.StringVar(&values.operatorAddress, "operator-address", "", "Cortex operator address")
	flags.StringVar(&values.serviceKeyRef, "service-key-ref", "", "service key reference")
	flags.StringVar(&values.modelProfiles, "model-profiles", "", "comma-separated model profile bindings")
	flags.StringVar(&values.modelServiceID, "model-service-id", "", "model service ID")
	flags.StringVar(&values.nexusBuilderOperator, "nexus-builder-operator-address", "", "Builder operator address that owns the configured Nexus ingress")
	flags.BoolVar(&values.nexusAllowInsecureDescriptor, "nexus-allow-insecure-descriptor", false, "allow a plaintext http:// Builder endpoint from the on-chain service descriptor (devnet only)")
	flags.BoolVar(&values.nexusDowngradeDescriptorTLS, "nexus-downgrade-descriptor-tls", false, "dial an https:// Builder endpoint from the on-chain service descriptor in plaintext; requires --nexus-allow-insecure-descriptor (devnet only)")
	flags.StringVar(&values.modelAPIKeyFile, "model-api-key-file", "", "file holding the bearer key for a local engine started with --api-key (model_management.api_key_file)")
	flags.StringVar(&values.modelServiceTLSCAFile, "model-service-tls-ca-file", "", "model service certificate / CA PEM for the grpc transport")
	flags.StringVar(&values.modelServiceTLSPubkeyHash, "model-service-tls-pubkey-hash", "", "sha256 of the model service certificate SubjectPublicKeyInfo (64 lowercase hex)")
	flags.StringVar(&values.nodeTLSCAFile, "node-tls-ca-file", "", "chain node certificate / CA PEM for the https node endpoints")
	flags.StringVar(&values.nodeTLSPubkeyHash, "node-tls-pubkey-hash", "", "sha256 of the chain node certificate SubjectPublicKeyInfo (64 lowercase hex)")
	flags.StringVar(&values.healthBind, "health-bind", "", "health HTTP bind address")
	flags.StringVar(&values.dispatchBuilders, "dispatch-builders", "", "comma-separated Builder operators to keep a standing handraise with (dispatch.builders)")
	flags.StringVar(&values.anchorAdmissionFile, "anchor-admission-file", "", "anchor sidecar admission signal; while it refuses, is missing or stale, no task is taken under a Profile requiring WORKER_ANCHOR_OPENING (dispatch.anchor_admission.file)")
	flags.StringVar(&values.anchorAdmissionMaxAgeS, "anchor-admission-max-age-s", "", "oldest anchor admission signal still trusted, in seconds; 0 takes the default of 45, three write periods of the anchor sidecar (dispatch.anchor_admission.max_age_s)")
	flags.StringVar(&values.intakeGateFile, "intake-gate-file", "", "operator intake signal; while it says no, is missing or stale, the node drains and takes no new order (dispatch.intake_gate.file)")
	flags.StringVar(&values.intakeGateMaxAgeS, "intake-gate-max-age-s", "", "oldest intake signal still trusted, in seconds; 0 takes the default of 15 (dispatch.intake_gate.max_age_s)")
	flags.BoolVar(&values.billingAttachTokenMetadata, "billing-attach-token-metadata", false, "attach engine-reported prompt_tokens and generated_token_ids to off-chain receipt metadata (task_execution.attach_billing_token_metadata)")
	flags.StringVar(&values.inlineOutputMaxBytes, "inline-output-max-bytes", "", "max multimedia output bytes streamed inline without chain wait; 0 disables (diffusion.inline_output_max_bytes)")
	flags.StringVar(&values.inlineUploadMaxMS, "inline-upload-max-ms", "", "longest one inline upload may take while it moves, in ms; 0 is 9000, 5000 is the old fixed deadline (diffusion.inline_upload_max_ms)")
	flags.StringVar(&values.inlineUploadStallMS, "inline-upload-stall-ms", "", "after the first 5 s an inline upload ends when nothing moved for this many ms; 0 is 2000 (diffusion.inline_upload_stall_ms)")
	flags.StringVar(&values.releaseSlotAtDelivery, "release-slot-at-delivery", "", "give a diffusion order's slot back once its output reached the dispatch Builder; the receipt path finishes off the slot (diffusion.release_slot_at_delivery)")
	flags.StringVar(&values.finishingPerSlot, "finishing-per-slot", "", "orders finishing off their slot at once, per model slot; 0 is 4 (diffusion.finishing_per_slot)")
	flags.StringVar(&values.finishingMaxBytes, "finishing-max-bytes", "", "memory bound of the deliveries held for finishing orders; 0 is 512 MiB (diffusion.finishing_max_bytes)")
	flags.BoolVar(&values.asrEnforcePaidDurationCap, "asr-enforce-paid-duration-cap", false, "enforce paid duration budget cap on ASR inputs and attach measured_audio_duration_ms (diffusion.enforce_asr_paid_duration_cap)")
	return cmd
}

// receivingBuilderProvider preserves the verified Builder identity snapshot
// that the Worker needs to authenticate the storage confirmation.
func receivingBuilderProvider(rt *daemon.Runtime) worker.ReceivingBuilderProvider {
	if rt == nil {
		return nil
	}
	return daemon.NewReceivingBuilders(rt.BuilderEndpoints, rt.SelectedTaskBuilders)
}

// taskFactsReader exposes the Keeper's frozen section 16.2 Task reads to the
// Worker receipt path and the Verifier result path. The narrowing lives in
// daemon.NewTaskFacts, which fails closed by name for a Keeper that cannot serve
// them rather than returning a nil this callsite would have to interpret.
func taskFactsReader(rt *daemon.Runtime) taskfacts.Reader {
	if rt == nil {
		return nil
	}
	return daemon.NewTaskFacts(rt.Dependencies.Keeper)
}

func runDaemon(ctx context.Context, cfg config.Config) error {
	// The posture is announced before anything is built, so a node that came up
	// with a relaxed security posture says so in its first log lines rather than
	// only in a diagnostics call nobody makes.
	if cfg.Mode == config.ModeIntegration {
		slog.Info("SECURITY WARNING: mode=integration: real dependencies with relaxed Nexus security flags; never promote this configuration to production")
	}
	if cfg.Nexus.DowngradeDescriptorTLS {
		slog.Info("SECURITY WARNING: " + daemon.UnsafeDescriptorTLSDowngradeMarker + ": a Builder endpoint published as https:// or grpcs:// is dialled in plaintext; task prompts and outputs travel in the clear until the Builder republishes its descriptor")
	}
	// Run local operator config sanity checks (CheckLocalBF16KVCacheConfig & ValidateLocalModelAliasConfigSanityCheck)
	// before booting any runtime or network service so accidental YAML typos fail fast locally (C-S2).
	if _, _, _, err := daemon.ValidateADR0047ModelStartup(cfg); err != nil {
		return err
	}

	runtime, err := runtimeBuilder(ctx, cfg)
	if err != nil {
		return err
	}
	defer runtime.Close()
	dependencies := runtime.Dependencies
	warnSignerCannotSubmitTx(cfg, runtime)

	v1Judge, err := newV1Judge(cfg, runtime)
	if err != nil {
		return err
	}
	registry := newModelRegistry(cfg, runtime, v1Judge)
	modelRegistryEnabled := registry != nil
	diffusion, err := newDiffusionWorker(cfg, runtime)
	if err != nil {
		return err
	}
	taskManager, err := newTaskRunnerWithDiffusion(cfg, runtime, diffusion)
	if err != nil {
		return err
	}
	adminServer := adminapi.NewServer(cfg.Admin.UDSPath, adminapi.New(adminapi.ServiceConfig{
		ModelRegistry: registry,
		TreasuryStatus: adminapi.TreasuryStatus{
			Destination: "trueopen1treasury",
			Denom:       cfg.Tx.FeeDenom,
		},
		Capability: adminapi.Capability{
			ModelRegistry:     modelRegistryEnabled,
			ChallengeVerifier: cfg.ChallengeVerifier.Enabled,
		},
		Diagnostics:                dependencies.Diagnostics,
		DiagnosticsProvider:        func(context.Context) diagnostics.Diagnostics { return runtime.DiagnosticsSnapshot() },
		EvidenceCleanupPlan:        evidenceCleanupPlanner(cfg, runtime),
		EvidenceCleanupExecute:     evidenceCleanupExecutor(cfg, runtime),
		EvidenceCleanupDiagnostics: evidenceCleanupDiagnostics(cfg, runtime),
		TaskQueueRequeue:           taskQueueRequeuer(runtime, taskManager),
		TaskQueueList:              taskQueueLister(runtime, taskManager),
		TaskSettlement:             taskSettlementSubmitter(runtime),
		ModelAvailable:             modelAvailabilityLister(cfg, runtime),
		SupportGate:                v1Judge.supportGate(),
	}))
	if err := adminServer.Start(ctx); err != nil {
		return err
	}

	health := newRuntimeHealth(cfg)
	if cfg.Nexus.AllowInsecureDescriptor {
		health.SetWarning(daemon.UnsafeInsecureDescriptorMarker)
	}
	if cfg.Nexus.DowngradeDescriptorTLS {
		health.SetWarning(daemon.UnsafeDescriptorTLSDowngradeMarker)
	}
	registerDispatchHealth(health, runtime)
	registerDiffusionHealth(health, cfg)
	registerProfileTokenizerHealth(health, cfg)
	if err := health.Apply(dependencies.Diagnostics.Dependencies); err != nil {
		return err
	}
	health.AttachMetrics(observability.NewMetricsHandler(nodeStateSource(runtime, health, taskManager)))
	httpHandler := health.Handler()
	if runtime != nil {
		httpHandler = runtime.ADR0047HTTPHandler(httpHandler)
	}
	server := newHealthHTTPServer(cfg.Health.Bind, httpHandler)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("cortexd health listening", "bind", cfg.Health.Bind, "version", buildinfo.Current())
		errCh <- server.ListenAndServe()
	}()

	runtimeCtx, stopRuntime := context.WithCancel(ctx)
	runtimeDone := make(chan struct{})
	defer func() {
		stopRuntime()
		<-runtimeDone
	}()
	runtimeErrCh := make(chan error, 1)
	runners, cleanupRuntime, err := runtimeRunnersWithHealthAndTaskRunner(cfg, runtime, health, taskManager)
	if err != nil {
		stopRuntime()
		close(runtimeDone)
		_ = adminServer.Close()
		_ = server.Shutdown(context.Background())
		return err
	}
	// Appended here rather than inside runtimeRunners because it is the only
	// runner that needs the model registry, which is built in this function.
	if renewer := newSupportRenewer(cfg, runtime, registry, v1Judge); renewer != nil {
		runners = append(runners, renewer.Run)
	}
	auditRunner, err := newAuditDuty(cfg, runtime, auditHost())
	if err != nil {
		cleanupRuntime()
		stopRuntime()
		close(runtimeDone)
		_ = adminServer.Close()
		_ = server.Shutdown(context.Background())
		return err
	}
	if auditRunner != nil {
		runners = append(runners, auditRunner.Run)
	}
	auditMaterial, err := newAuditMaterialPlane(cfg, runtime, diffusion)
	if err != nil {
		cleanupRuntime()
		stopRuntime()
		close(runtimeDone)
		_ = adminServer.Close()
		_ = server.Shutdown(context.Background())
		return err
	}
	runners = append(runners, auditMaterialRunners(auditMaterial)...)
	v1Verify, err := newV1Verify(cfg, runtime)
	if err != nil {
		cleanupRuntime()
		stopRuntime()
		close(runtimeDone)
		_ = adminServer.Close()
		_ = server.Shutdown(context.Background())
		return err
	}
	runners = append(runners, v1VerifyRunners(v1Verify)...)
	runners = append(runners, diffusionRunners(cfg, diffusion)...)
	if len(runners) > 0 {
		go func() {
			defer close(runtimeDone)
			defer cleanupRuntime()
			errCh := make(chan error, len(runners))
			for _, runner := range runners {
				runner := runner
				go func() {
					errCh <- runner(runtimeCtx)
				}()
			}
			var firstErr error
			for i := 0; i < len(runners); i++ {
				if err := <-errCh; err != nil {
					stopRuntime()
					if firstErr == nil {
						firstErr = err
					}
				}
			}
			// Every runner returning nil while the context is still live is not
			// a healthy idle state: nothing is polling Keeper or serving the
			// workload any more, but the process stays up and /readyz keeps
			// answering from the last dependency values it saw. Fail instead of
			// lingering as a node that looks available and does nothing.
			if firstErr == nil && runtimeCtx.Err() == nil {
				firstErr = errors.New("all runtime runners exited while the daemon was still running")
			}
			if firstErr != nil {
				runtimeErrCh <- firstErr
			}
		}()
	} else {
		close(runtimeDone)
	}

	select {
	case <-ctx.Done():
		stopRuntime()
		<-runtimeDone
		if err := adminServer.Close(); err != nil {
			return err
		}
		return server.Shutdown(context.Background())
	case err := <-runtimeErrCh:
		stopRuntime()
		_ = adminServer.Close()
		_ = server.Shutdown(context.Background())
		return err
	case err := <-errCh:
		stopRuntime()
		<-runtimeDone
		_ = adminServer.Close()
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func newHealthHTTPServer(bind string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:     bind,
		Handler:  handler,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
	}
}

// nodeStateSource reads what /metrics reports from the same state the admin
// socket serves: the diagnostics snapshot (chain cursor and tip), the readiness
// dependencies behind /readyz, and the task queue cortexctl task list shows.
func nodeStateSource(rt *daemon.Runtime, health *observability.Health, tasks *daemon.TaskRunner) observability.NodeStateSource {
	return func(ctx context.Context) (observability.NodeState, error) {
		report := rt.DiagnosticsSnapshot()
		ready, dependencies := health.Readiness()
		state := observability.NodeState{
			Version:           buildinfo.Current(),
			ChainCursorHeight: report.ChainCursorHeight,
			ChainTipHeight:    report.ChainTipHeight,
			ChainLagBlocks:    report.ChainLagBlocks,
			Ready:             ready,
			Dependencies:      dependencies,
		}
		if a, ok := rt.AnchorAdmission().Status(); ok {
			state.AnchorAdmission = &observability.AnchorAdmissionState{Accepting: a.Accepting, RefusedOffers: a.RefusedOffers,
				Limited: a.Limited, Slots: a.Slots, Reserved: a.Reserved, Free: a.Free}
		}
		if g, ok := rt.IntakeGate().Status(); ok {
			state.IntakeGate = &observability.IntakeGateState{Accepting: g.Accepting, Changes: g.Changes}
		}
		if s := rt.NodeSwitch; s != nil {
			nodes, changes := s.State()
			state.ChainNodes = &observability.ChainNodesState{Changes: changes, Failed: s.Failed()}
			for _, n := range nodes {
				state.ChainNodes.Nodes = append(state.ChainNodes.Nodes, observability.ChainNodeRow{InUse: n.InUse, Answered: n.Answered, Height: n.Height})
			}
		}
		if n, ok := rt.EngineGenerations(); ok {
			state.EngineGenerationsInFlight = &n
		}
		if c := rt.PanelCapacity(); c != nil {
			p := c.State()
			state.PanelDuties = &observability.PanelDutiesState{Open: p.Open, Max: p.Max, SkippedHandraises: p.SkippedHandraises}
		}
		state.ProfileTokenizers, state.VocabularyUnknownIDFallbacks, state.TokenizerWarmupRefusals = profileTokenizerMetrics(rt)
		if rt.Store != nil && rt.Dispatch != nil {
			answers, err := layout.DispatchAnswerCounts(ctx, rt.Store)
			if err != nil {
				return observability.NodeState{}, fmt.Errorf("read dispatch answers: %w", err)
			}
			for a, n := range answers {
				state.DispatchAnswers = append(state.DispatchAnswers, observability.DispatchAnswerRow{Builder: a.Builder, Answer: a.Answer, BuilderSide: a.BuilderSide, Count: n})
			}
		}
		if tasks == nil {
			return state, nil
		}
		records, err := tasks.ListActiveTasks(ctx)
		if err != nil {
			return observability.NodeState{}, fmt.Errorf("read task queue: %w", err)
		}
		for _, record := range records {
			state.TaskQueue = append(state.TaskQueue, observability.TaskQueueRow{Role: record.Role, Status: record.Status, AutoHalted: record.AutoHalted})
		}
		return state, nil
	}
}

// profileTokenizerMetrics reads the tokenizer vocabulary state of every
// configured text profile of a local model service.
func profileTokenizerMetrics(rt *daemon.Runtime) ([]observability.ProfileTokenizerRow, *uint64, *uint64) {
	if rt == nil {
		return nil, nil, nil
	}
	local, ok := rt.Dependencies.Model.(*modelservice.LocalService)
	if !ok || local == nil {
		return nil, nil, nil
	}
	states := make([]string, len(modelservice.TokenizerStates))
	for i, s := range modelservice.TokenizerStates {
		states[i] = string(s)
	}
	var rows []observability.ProfileTokenizerRow
	for _, status := range rt.ProfileTokenizerStatuses() {
		rows = append(rows, observability.ProfileTokenizerRow{ModelID: status.ModelID, ProfileVersion: status.ProfileVersion,
			State: string(status.State), States: states, LoadSeconds: status.LoadDuration.Seconds()})
	}
	fallbacks, refusals := local.VocabularyUnknownIDFallbacks(), local.TokenizerWarmupRefusals()
	return rows, &fallbacks, &refusals
}

func newRuntimeHealth(cfg config.Config) *observability.Health {
	// Fake mode runs neither the readiness controller nor the Keeper poller, so
	// neither lifecycle dependency can ever be satisfied there.
	dynamicRuntime := cfg.UsesRealDependencies()
	return observability.NewIntegrationHealthWithRuntimeRequirements(
		cfg.RequiresWorkloadTx(),
		dynamicRuntime,
		dynamicRuntime,
	)
}

func taskQueueRequeuer(rt *daemon.Runtime, managers ...*daemon.TaskRunner) func(context.Context, adminapi.TaskQueueRequeueRequest) (adminapi.TaskQueueRequeueResponse, error) {
	if rt == nil || rt.Store == nil {
		return nil
	}
	var manager *daemon.TaskRunner
	if len(managers) > 0 {
		manager = managers[0]
	}
	if manager == nil {
		manager = daemon.NewTaskRunner(daemon.TaskRunnerConfig{Store: rt.Store})
	}
	return func(ctx context.Context, req adminapi.TaskQueueRequeueRequest) (adminapi.TaskQueueRequeueResponse, error) {
		retryAt := time.Now().UTC().Add(time.Duration(req.RetryDelayMS) * time.Millisecond)
		record, err := manager.RequeueActiveTask(ctx, req.QueueID, req.Reason, retryAt)
		if err != nil {
			return adminapi.TaskQueueRequeueResponse{}, err
		}
		return adminapi.TaskQueueRequeueResponse{QueueID: record.QueueID, TaskID: record.TaskID, Status: record.Status, RetryCount: int(record.RetryCount), RetryAt: retryAt.Format(time.RFC3339), LastError: record.LastError}, nil
	}
}

func taskQueueLister(rt *daemon.Runtime, managers ...*daemon.TaskRunner) func(context.Context, adminapi.TaskQueueListRequest) (adminapi.TaskQueueListResponse, error) {
	if rt == nil || rt.Store == nil {
		return nil
	}
	var manager *daemon.TaskRunner
	if len(managers) > 0 {
		manager = managers[0]
	}
	if manager == nil {
		manager = daemon.NewTaskRunner(daemon.TaskRunnerConfig{Store: rt.Store})
	}
	return func(ctx context.Context, req adminapi.TaskQueueListRequest) (adminapi.TaskQueueListResponse, error) {
		records, err := manager.ListActiveTasks(ctx)
		if err != nil {
			return adminapi.TaskQueueListResponse{}, err
		}
		rows := make([]adminapi.TaskQueueRow, 0, len(records))
		for _, record := range records {
			if req.Status != "" && !strings.EqualFold(req.Status, record.Status) {
				continue
			}
			at := ""
			if record.RetryAtUnixMilli > 0 {
				at = time.UnixMilli(record.RetryAtUnixMilli).UTC().Format(time.RFC3339)
			}
			rows = append(rows, adminapi.TaskQueueRow{QueueID: record.QueueID, TaskID: record.TaskID, Role: record.Role, Stage: record.Stage, Status: record.Status, RetryCount: int(record.RetryCount), RetryAt: at, DueHeight: record.DueHeight, LastError: record.LastError, AutoHalted: record.AutoHalted, HaltCode: record.HaltCode, HaltReason: record.HaltReason})
			if req.Limit > 0 && len(rows) >= req.Limit {
				break
			}
		}
		return adminapi.TaskQueueListResponse{Rows: rows}, nil
	}
}

func evidenceCleanupPlanner(cfg config.Config, runtime *daemon.Runtime) func(context.Context) (evidence.CleanupPlan, error) {
	return func(ctx context.Context) (evidence.CleanupPlan, error) {
		if runtime == nil || runtime.Store == nil {
			return evidence.CleanupPlan{}, fmt.Errorf("evidence cleanup store is unavailable")
		}
		height := uint64(0)
		processedHeight, err := runtime.Store.KeeperLastProcessedHeight(ctx)
		if err != nil {
			return evidence.CleanupPlan{}, err
		}
		height = processedHeight
		return evidence.PlanCleanup(ctx, newEvidenceCleanupConfig(cfg, runtime, height))
	}
}

func evidenceCleanupExecutor(cfg config.Config, runtime *daemon.Runtime) func(context.Context, string) (evidence.CleanupResult, error) {
	return func(ctx context.Context, digest string) (evidence.CleanupResult, error) {
		if runtime == nil || runtime.Store == nil {
			return evidence.CleanupResult{}, fmt.Errorf("evidence cleanup store is unavailable")
		}
		height := uint64(0)
		processedHeight, err := runtime.Store.KeeperLastProcessedHeight(ctx)
		if err != nil {
			return evidence.CleanupResult{}, err
		}
		height = processedHeight
		cfg := newEvidenceCleanupConfig(cfg, runtime, height)
		cfg.ConfirmDigest = digest
		return evidence.Cleanup(ctx, cfg)
	}
}

func evidenceCleanupDiagnostics(cfg config.Config, runtime *daemon.Runtime) func(context.Context) (evidence.CleanupDiagnosticsReport, error) {
	return func(ctx context.Context) (evidence.CleanupDiagnosticsReport, error) {
		if runtime == nil || runtime.Store == nil {
			return evidence.CleanupDiagnosticsReport{}, fmt.Errorf("evidence cleanup store is unavailable")
		}
		height := uint64(0)
		processedHeight, err := runtime.Store.KeeperLastProcessedHeight(ctx)
		if err != nil {
			return evidence.CleanupDiagnosticsReport{}, err
		}
		height = processedHeight
		return evidence.CleanupDiagnostics(ctx, newEvidenceCleanupConfig(cfg, runtime, height))
	}
}

func newEvidenceCleanupConfig(cfg config.Config, runtime *daemon.Runtime, height uint64) evidence.CleanupConfig {
	return evidence.CleanupConfig{
		Root: cfg.Artifacts.Root, Index: &evidence.LayoutStoreIndex{Store: runtime.Store}, CurrentHeight: height,
		RetentionPolicyVersion: cfg.Artifacts.RetentionPolicyVersion,
		MinimumRetentionBlocks: cfg.Artifacts.MinimumRetentionBlocks,
		SweepGracePeriod:       cfg.Artifacts.SweepGracePeriod,
		TaskStatus: func(ctx context.Context, taskHash codec.Hash) (evidence.TaskCleanupStatus, error) {
			if rec, ok, err := layout.DispatchScopeOwner(ctx, runtime.Store, layout.StoredHash(taskHash)); err != nil {
				return evidence.TaskCleanupStatus{}, err
			} else if ok {
				// A per-ticket evidence scope (S5 Q8) follows its task (S6 Q9).
				taskHash = codec.Hash(rec.TaskHash)
			}
			metadata, err := (&evidence.LayoutStoreIndex{Store: runtime.Store}).Evidence(ctx, taskHash)
			if err != nil {
				return evidence.TaskCleanupStatus{}, err
			}
			openChallenge := false
			if reader, ok := runtime.Dependencies.Keeper.(interface {
				TaskChallengeSummary(context.Context, string, string) (chainclient.TaskChallengeSummarySnapshot, error)
			}); ok && metadata.SessionID != "" && metadata.TaskID != "" {
				summary, err := reader.TaskChallengeSummary(ctx, metadata.SessionID, metadata.TaskID)
				if err != nil {
					return evidence.TaskCleanupStatus{}, err
				}
				openChallenge = summary.OpenChallengeCount > 0
			}
			return evidence.TaskCleanupStatus{TerminalOrSettled: metadata.TerminalOrSettled, OpenChallenge: openChallenge}, nil
		},
	}
}

type runtimeRunner func(context.Context) error

// outputStreamLimitsWarmRunner reads the governed stream limits once at
// startup. They are genesis-only and the Keeper client retains them, so this is
// the read the first task would have made, moved off the path between that
// task being admitted and its generation starting -- two sequential chain round
// trips, measured at 291ms on devnet.
//
// It never fails the daemon. A chain that is unreachable at boot is a state
// this node already recovers from, through the poller's retries and the
// readiness gate holding the workload back, and failing here would turn that
// into a node that refuses to come up. The limits stay lazily readable, so a
// warm that did not happen costs the first task exactly what it costs today.
//
// It also outlives its own work: the supervisor reads a runner returning while
// the daemon is still up as a component that died, and reports every runner
// having exited as a failure.
func outputStreamLimitsWarmRunner(keeper any) runtimeRunner {
	reader, ok := keeper.(chainclient.OutputStreamLimitsReader)
	if !ok || reader == nil {
		return nil
	}
	return func(ctx context.Context) error {
		if limits, err := reader.OutputStreamLimits(ctx); err != nil {
			observability.LogAtDepth(slog.LevelWarn, 1,
				"output stream limits were not read at startup, the first task will read them",
				slog.Any("error", err))
		} else {
			observability.LogAtDepth(slog.LevelInfo, 1, "output stream limits read at startup",
				slog.Uint64("min_output_stream_frame_bytes", uint64(limits.MinOutputStreamFrameBytes)),
				slog.Uint64("max_output_mmr_leaves", limits.MaxOutputMMRLeaves),
				slog.Uint64("snapshot_height", limits.SnapshotHeight))
		}
		<-ctx.Done()
		return nil
	}
}

func runtimeRunnersWithHealthAndTaskRunner(cfg config.Config, rt *daemon.Runtime, health *observability.Health, taskRunner *daemon.TaskRunner) ([]runtimeRunner, func(), error) {
	if rt == nil {
		return nil, func() {}, nil
	}
	var runners []runtimeRunner
	cleanup := func() {}
	inventoryReporter, inventoryOff := newNodeInventoryReporter(cfg, rt)
	logNodeInventoryOff(cfg, inventoryOff)
	workload := func() []runtimeRunner {
		runs := workloadRunners(rt, taskRunner)
		if inventoryReporter != nil && len(runs) > 0 {
			runs = append(runs, inventoryReporter.Run)
		}
		return runs
	}
	poller := newKeeperPollerWithTaskRunner(cfg, rt, taskRunner)
	if rt.NodeSwitch != nil {
		runners = append(runners, rt.NodeSwitch.Run)
	}
	if poller != nil {
		runners = append(runners, poller.Run)
		if tip := rt.ChainTip; tip != nil {
			tip.OnNewBlock(func() { poller.Wake(daemon.WakeBlock) })
			// The runner's deadlines are heights: judge them on each block.
			// Wake is a no-op on a nil runner.
			tip.OnNewBlock(taskRunner.Wake)
			runners = append(runners, tip.Run)
		}
		// Keeps the configured Builders resolved ahead of the tasks that
		// open output streams to them (see daemon.BuilderEndpointWarmer).
		if warm := daemon.NewBuilderEndpointWarmer(rt.BuilderEndpoints, cfg.Dispatch.Builders, 0, nil); warm != nil {
			runners = append(runners, warm.Run)
		}
	}
	// Warmed alongside the poller rather than on its own, so a deployment with
	// no poller is not left with the warm as its only runner: one that returns
	// is the supervisor's signal that the runtime is finished.
	if poller != nil {
		if warm := outputStreamLimitsWarmRunner(rt.Dependencies.Keeper); warm != nil {
			runners = append(runners, warm)
		}
	}
	if cfg.UsesRealDependencies() && rt.SupportsDynamicReadiness() {
		controller := daemon.NewReadinessController(daemon.ReadinessControllerConfig{
			Interval: intervalFromMillis(cfg.Keeper.PollIntervalMS),
			Check:    rt.CheckWorkloadReadiness,
			Stop:     rt.DeactivateWorkload,
			Observe:  readinessObserver(health, newReadinessLog()),
			ObserveWorkload: func(running bool) {
				if health == nil {
					return
				}
				_ = health.SetDependency(observability.DependencyWorkload, running)
			},
			OnRetryableFailure: logWorkloadStartFailure,
			Start: func(ctx context.Context, readiness daemon.WorkloadReadiness, started func()) error {
				if err := rt.ActivateWorkload(readiness.ServiceAddress, readiness.ServicePubkey); err != nil {
					return err
				}
				return runRuntimeRunnerGroupWithStarted(ctx, workload(), started)
			},
		})
		runners = append(runners, controller.Run)
		return runners, cleanup, nil
	}

	legacyWorkload := workload()
	// Without dynamic readiness the workload runners start unconditionally and
	// run for the process lifetime, so the workload is live from here on.
	if health != nil && len(legacyWorkload) > 0 {
		_ = health.SetDependency(observability.DependencyWorkload, true)
	}
	runners = append(runners, legacyWorkload...)
	return runners, cleanup, nil
}

// readinessRestateInterval bounds how often a boundary that stays down repeats
// its reason. Long enough that a node down for hours does not restate at the
// Keeper poll interval, short enough that a fresh log tail still says why the
// node is not serving.
const readinessRestateInterval = 5 * time.Minute

func newReadinessLog() *observability.ReadinessLog {
	return &observability.ReadinessLog{
		Emit: func(record observability.LogRecord) {
			observability.Emit(record)
		},
		Restate: readinessRestateInterval,
	}
}

// readinessObserver fans one readiness snapshot out to everything that reports
// it. The log is not optional decoration here: /readyz and cortexctl
// diagnostics only answer an operator who already suspects a problem and knows
// those surfaces exist, so a node that fails closed has to say which module
// held it down, and why, in its own log.
func readinessObserver(health *observability.Health, readinessLog *observability.ReadinessLog) func(daemon.WorkloadReadiness) {
	return func(readiness daemon.WorkloadReadiness) {
		statuses := readiness.DependencyStatuses()
		readinessLog.Observe(readiness.Ready(), statuses)
		if health == nil {
			return
		}
		for _, status := range statuses {
			_ = health.SetDependency(status.Name, status.Ready)
		}
		// A profile serving without its tokenizer vocabulary never holds the
		// node down, so /readyz would not name it; the detail line does.
		for _, status := range readiness.Tokenizers {
			detail := ""
			if !status.Ready {
				detail = status.Error
			}
			_ = health.SetDetail(status.Name, detail)
		}
	}
}

// registerProfileTokenizerHealth adds one non-gating row per configured text
// profile of a local model service (daemon.ProfileTokenizerDependencyName):
// cortex_dependency_ready reports it, and /readyz prints why while it is not
// ready.
func registerProfileTokenizerHealth(health *observability.Health, cfg config.Config) {
	if health == nil || !cfg.UsesRealDependencies() {
		return
	}
	for _, ref := range daemon.ConfiguredTextProfiles(cfg) {
		health.RegisterDependency(daemon.ProfileTokenizerDependencyName(ref.ModelID, ref.ProfileVersion), false)
	}
}

func workloadRunners(rt *daemon.Runtime, taskRunner *daemon.TaskRunner) []runtimeRunner {
	if rt == nil || taskRunner == nil {
		return nil
	}
	runners := []runtimeRunner{taskRunner.Run}
	if rt.Dispatch != nil {
		if plane := rt.Dispatch.Plane(); plane != nil {
			for _, run := range plane.Runners() {
				runners = append(runners, runtimeRunner(run))
			}
		}
	}
	return runners
}

func runRuntimeRunnerGroupWithStarted(ctx context.Context, runners []runtimeRunner, started func()) error {
	if len(runners) == 0 {
		<-ctx.Done()
		return nil
	}
	errCh := make(chan error, len(runners))
	groupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// exited counts runners that have returned. It is incremented before the
	// error is queued, so "a runner has finished" is observable even in the
	// window before its error reaches errCh.
	var exited atomic.Int64
	for _, runner := range runners {
		runner := runner
		go func() {
			err := runner(groupCtx)
			exited.Add(1)
			errCh <- err
		}()
	}

	var firstErr error
	remaining := len(runners)
	collect := func(err error) {
		remaining--
		if err != nil && firstErr == nil {
			firstErr = err
			cancel()
		}
	}

	// The workload is reported as running unless a runner has already
	// returned: its exit happened first, whether or not its error has been
	// collected yet.
	if started != nil {
		select {
		case err := <-errCh:
			collect(err)
		default:
			if exited.Load() == 0 {
				started()
			}
		}
	}

	for remaining > 0 {
		collect(<-errCh)
	}
	return firstErr
}

func newTaskRunner(cfg config.Config, rt *daemon.Runtime) (*daemon.TaskRunner, error) {
	return newTaskRunnerWithDiffusion(cfg, rt, nil)
}

// newTaskRunnerWithDiffusion is newTaskRunner with the node's diffusion side
// (nil: off), which both the executor and the Dispatcher read.
func newTaskRunnerWithDiffusion(cfg config.Config, rt *daemon.Runtime, diffusion *daemon.DiffusionWorker) (*daemon.TaskRunner, error) {
	// An audit-only node has no model service, and still needs the runner's
	// Builder streams: panel rounds arrive on them. It is never offered or
	// assigned work that needs a model (its handraise offers nothing, every
	// offer is refused, and round 1 OPEN_VERIFY is dropped). A diffusion-only
	// node has none either and runs its image and video tasks through the
	// DiffusionWorker; text profiles are neither offered nor accepted.
	noModel := rt != nil && rt.Dependencies.Model == nil && !cfg.AuditOnly() && !cfg.DiffusionOnly()
	if !cfg.UsesRealDependencies() || rt == nil || rt.Store == nil || noModel || rt.Dependencies.Builder == nil {
		return nil, nil
	}
	identityStatus, ok := rt.Dependencies.Diagnostics.Dependency("keeper_identity")
	if !rt.SupportsDynamicReadiness() && ok && !identityStatus.Ready {
		return nil, nil
	}
	var taskTx txclient.Client
	if rt.SupportsDynamicReadiness() {
		taskTx = rt.WorkloadTxClient()
	} else {
		taskTx = rt.Dependencies.Tx
	}
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil, err
	}
	profileCapabilities := make(map[string]string, len(profiles))
	for _, profile := range profiles {
		profileCapabilities[profile.ModelID+"\x00"+fmt.Sprintf("%d", profile.ProfileVersion)] = profile.Capability
	}
	evidenceStore, err := evidence.NewStore(cfg.Artifacts.Root, &evidence.LayoutStoreIndex{Store: rt.Store})
	if err != nil {
		return nil, fmt.Errorf("task runner evidence store: %w", err)
	}
	if err := daemon.RefuseLegacyState(context.Background(), rt.Store, evidenceStore); err != nil {
		return nil, err
	}
	fakeOutput := strings.EqualFold(strings.TrimSpace(cfg.ModelManagement.Transport), "fake")
	var handraiseEligibility daemon.HandraiseEligibility
	var taskReader daemon.KeeperTaskReader
	taskReader, _ = rt.Dependencies.Keeper.(daemon.KeeperTaskReader)
	var profileReader daemon.KeeperProfileReader
	profileReader, _ = rt.Dependencies.Keeper.(daemon.KeeperProfileReader)
	// The task runner reads only a profile's registered content, which never
	// changes for a (model, version): read it from the chain once.
	profileReader = daemon.NewRegisteredProfileCache(profileReader)
	var verifierMemberReader daemon.VerifierMemberReader
	verifierMemberReader, _ = rt.Dependencies.Keeper.(daemon.VerifierMemberReader)
	if !fakeOutput {
		keeper, ok := rt.Dependencies.Keeper.(daemon.KeeperHandraiseReader)
		if ok {
			handraiseEligibility = daemon.NewKeeperHandraiseEligibility(daemon.KeeperHandraiseEligibilityConfig{
				ChainStatus: rt, Keeper: keeper, Model: rt.Dependencies.Model,
				ChainID: cfg.ChainID, OperatorAddress: cfg.LocalIdentity.OperatorAddress, ModelServiceID: cfg.LocalIdentity.ModelServiceID,
				CapabilityGate: rt.CapabilityGate, ProfileSpecs: rt.ProfileGates, Ready: rt.LastWorkloadReady,
			})
		}
	}
	runnerCfg := daemon.TaskRunnerConfig{
		Store:                rt.Store,
		Evidence:             evidenceStore,
		Model:                rt.Dependencies.Model,
		Builder:              rt.Dependencies.Builder,
		OutputPackages:       rt.Dependencies.OutputPackages,
		OutputConfirmer:      rt.OutputConfirmer,
		EvidenceConfirmer:    rt.EvidenceConfirmer,
		VerifyCommitRelay:    rt.VerifyCommitRelay,
		VerifyResultRelay:    rt.VerifyResultRelay,
		Trace:                rt.TaskTrace(),
		FakeOutput:           fakeOutput,
		HandraiseEligibility: handraiseEligibility,
		Tx:                   taskTx,
		TxGasPayer:           rt.ServiceAddress,
		TxFeeCap:             txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom},
		// taskTx above is read once, here, and on a dynamic-readiness node that
		// is before ActivateWorkload has run -- so it is nil for the whole
		// process on exactly the deployments that need it. The verifier commit
		// exit resolves the live client through this provider instead, the same
		// way ServiceIdentity resolves the live service address.
		TxProvider:           rt.WorkloadTxClient,
		CommitExitFeeCap:     txclient.Coin{Amount: cfg.CommitExitFeeCap(), Denom: cfg.Tx.FeeDenom},
		LocalWorkerAddress:   cfg.LocalIdentity.OperatorAddress,
		LocalVerifierAddress: cfg.LocalIdentity.OperatorAddress,
		ModelServiceID:       cfg.LocalIdentity.ModelServiceID,
		ChainID:              cfg.ChainID,
		SignerAddress:        rt.ServiceAddress,
		SignerKeyRef:         cfg.LocalIdentity.ServiceKeyRef,
		SignerPubkey:         rt.ServicePubkey,
		Signer:               signerForRuntime(rt),
		ServiceIdentity:      rt.WorkloadIdentity,
		MaxConcurrency:       cfg.ModelManagement.MaxConcurrency,
		PollInterval:         intervalFromMillis(cfg.Keeper.PollIntervalMS),
		RetryDelay:           intervalFromMillis(cfg.TaskExecution.RetryDelayMS),
		MaxRetryDelay:        intervalFromMillis(cfg.TaskExecution.MaxRetryDelayMS),
		ChainStatus:          rt,
		MaxRetryAttempts:           cfg.TaskExecution.MaxRetryAttempts,
		MaxOutputBytes:             cfg.TaskExecution.MaxOutputBytes,
		AsyncFramePersistence:      cfg.TaskExecution.AsyncOutputFramePersistence,
		AttachBillingTokenMetadata: cfg.TaskExecution.AttachBillingTokenMetadata,
		InlineOutputMaxBytes:       cfg.Diffusion.InlineOutputMaxBytes,
		InlineUploadMax:            time.Duration(cfg.Diffusion.InlineUploadMaxMS) * time.Millisecond,
		InlineUploadStall:          time.Duration(cfg.Diffusion.InlineUploadStallMS) * time.Millisecond,
		SegmentParsers:             rt.Dependencies.Manifests,
		InputResolver:              rt.TaskInputResolver,
		TaskData:             rt.Dependencies.TaskData,
		TaskDataAuth:         rt.TaskDataAuth,
		ReceivingBuilder:     receivingBuilderProvider(rt),
		TaskFacts:            taskFactsReader(rt),
		VerifierMemberReader: verifierMemberReader,
		ProfileCapabilities:  profileCapabilities,
		ProfileReader:        profileReader,
		TaskReader:           taskReader,
		Diagnostic:           logTaskRunnerDiagnostic,
		OnQuarantinedEffect:  logQuarantinedKeeperEffect,
		Diffusion:            diffusion,
	}
	link := wireDispatchRunnerConfig(&runnerCfg, rt)
	if err := wireReleaseSlotAtDelivery(&runnerCfg, cfg, link); err != nil {
		return nil, err
	}
	runner := daemon.NewTaskRunner(runnerCfg)
	if link != nil {
		plane, err := newDispatchPlane(cfg, rt, runner, evidenceStore, diffusion)
		if err != nil {
			return nil, err
		}
		link.Bind(plane)
	}
	return runner, nil
}

func newKeeperPollerWithTaskRunner(cfg config.Config, rt *daemon.Runtime, taskRunner *daemon.TaskRunner) *daemon.KeeperPoller {
	if !cfg.UsesRealDependencies() || rt == nil || rt.Store == nil || rt.Reconciler == nil || rt.KeeperEvents == nil {
		return nil
	}
	interval := time.Duration(cfg.Keeper.PollIntervalMS) * time.Millisecond
	poller := daemon.NewKeeperPoller(rt.Store, rt.KeeperEvents, rt.Reconciler, daemon.KeeperPollerConfig{
		Interval:             interval,
		MaxChainLag:          cfg.Keeper.MaxLagBlocks,
		ObserveChainProgress: rt.ObserveChainProgress,
		OnRetryableFailure:   logKeeperPollFailure,
		FastJoinLookback:     cfg.Keeper.FastJoinLookbackBlocks,
		ChainHeight:          keeperChainHeight(rt),
		OnFastJoin:           logFastJoin,
		EffectSink: func(ctx context.Context, effects []daemon.ReconcilerEffect) error {
			if len(effects) > 0 {
				if taskRunner == nil {
					return fmt.Errorf("Keeper effects require infer/verify managers")
				}
				if err := taskRunner.ApplyReconcilerEffects(ctx, effects); err != nil {
					return err
				}
			}
			return nil
		},
	})
	return poller
}

func logWorkloadStartFailure(err error) {
	observability.LogAtDepth(slog.LevelError, 1, "workload start failed, retrying on the next readiness tick", slog.Any("error", err))
}

func logTaskRunnerDiagnostic(diagnostic daemon.TaskRunnerDiagnostic) {
	// A wait is not a failure. The chain state this node needs is
	// materialized on a block that has not arrived yet, the frame stays in
	// redelivery, and nothing is wrong -- so it must not be logged with the
	// word an operator greps for when something is.
	attrs := []slog.Attr{
		slog.String("diagnostic_source", diagnostic.Source),
		slog.String("record", diagnostic.Record),
		slog.String("error", diagnostic.Error),
	}
	if diagnostic.Waiting {
		observability.LogAtDepth(slog.LevelInfo, 1, "task runner waiting", attrs...)
		return
	}
	if diagnostic.RetryAt.IsZero() {
		observability.LogAtDepth(slog.LevelError, 1, "task runner failure", attrs...)
		return
	}
	attrs = append(attrs,
		slog.Int64("count", diagnostic.Count),
		slog.String("retry_at", diagnostic.RetryAt.Format(time.RFC3339)))
	observability.LogAtDepth(slog.LevelError, 1, "task runner retry", attrs...)
}

func logQuarantinedKeeperEffect(effect daemon.ReconcilerEffect, err error) {
	observability.LogAtDepth(slog.LevelError, 1, "quarantined Keeper effect",
		slog.String("type", string(effect.Type)),
		slog.String("task", effect.TaskID),
		slog.Any("error", err))
}

// keeperChainHeight reads the committed tip a fast join measures back from.
func keeperChainHeight(rt *daemon.Runtime) func(context.Context) (uint64, error) {
	return func(ctx context.Context) (uint64, error) {
		if rt.Dependencies.Keeper == nil {
			return 0, fmt.Errorf("no Keeper client to read the chain height from")
		}
		return rt.Dependencies.Keeper.ChainHeight(ctx)
	}
}

func logFastJoin(result daemon.FastJoinResult) {
	switch result.Outcome {
	case daemon.FastJoinApplied:
		slog.Info("fast join: the store is empty, so chain events are read from behind the tip instead of from genesis",
			"chain_height", result.ChainHeight, "first_block", result.CursorHeight+1, "skipped_blocks", result.CursorHeight)
	case daemon.FastJoinStoreNotFresh:
		slog.Info("fast join is configured but the store already holds state; its event cursor is kept")
	case daemon.FastJoinChainTooShort:
		slog.Info("fast join: the chain is shorter than the lookback; reading from genesis", "chain_height", result.ChainHeight)
	}
}

func logKeeperPollFailure(attempt int, delay time.Duration, err error) {
	observability.LogAtDepth(slog.LevelError, 1, "keeper poll failed",
		slog.Int("attempt", attempt),
		slog.Duration("retry_in", delay),
		slog.Any("error", err))
}

func intervalFromMillis(ms uint64) time.Duration {
	interval := time.Duration(ms) * time.Millisecond
	if interval <= 0 {
		return time.Second
	}
	return interval
}

// chainHeightLookupTimeout bounds the Keeper height lookup that operator
// registration paths block on.
const chainHeightLookupTimeout = 5 * time.Second

// fakeChainHeightValue keeps fake mode deterministic while still exercising the
// real height comparisons.
const fakeChainHeightValue = 1

func unavailableChainHeight() (uint64, error) {
	return 0, fmt.Errorf("Keeper chain height is unavailable")
}

func fakeChainHeight() (uint64, error) {
	return fakeChainHeightValue, nil
}

func newModelRegistry(cfg config.Config, rt *daemon.Runtime, v1Judge v1JudgeHolder) *modelregistry.Registry {
	registryConfig := modelregistry.RegistryConfig{
		NowHeight:        unavailableChainHeight,
		Treasury:         "trueopen1treasury",
		FeeDenom:         cfg.Tx.FeeDenom,
		SelfTester:       cortexdSelfTestForConfig(cfg),
		FeeGrant:         modelregistry.StaticFeeGrant{Granter: cfg.LocalIdentity.OperatorAddress, Amount: cfg.Tx.MaxFeeAmount, GasLimit: cfg.Tx.GasLimit},
		MinGasGrant:      1,
		SupporterAddress: cfg.LocalIdentity.OperatorAddress,
		// Duty selection is retired: a node declares every profile it supports
		// for both responsibilities, because it can be drawn for either. A
		// diffusion-only node declares inference alone: its profiles are
		// audited by anchor only and draw no logprob Verifier.
		InferenceCapability:        !cfg.AuditOnly(),
		VerificationCapability:     !cfg.AuditOnly() && !cfg.DiffusionOnly(),
		AuditCapability:            cfg.Verifier.Audit.Enabled,
		RequireSupportConfirmation: cfg.UsesRealDependencies(),
	}
	if cfg.Mode == config.ModeFake {
		registryConfig.NowHeight = fakeChainHeight
		registryConfig.Signer = fakeModelRegistrationSigner
		registryConfig.FeeGrant = modelregistry.StaticFeeGrant{Granter: "operator", Amount: 1_000_000, GasLimit: 1_000_000}
		registryConfig.Submitter = fakeRegistrationSubmitter{}
		return modelregistry.NewRegistry(registryConfig)
	}
	if rt == nil || rt.Store == nil {
		return nil
	}
	registryConfig.RegistrationSponsor = cfg.LocalIdentity.OperatorAddress
	registryConfig.ChainID = cfg.ChainID
	registryConfig.ProposerAddress = cfg.LocalIdentity.OperatorAddress
	if reader, ok := rt.Dependencies.Keeper.(modelregistry.RegistrationReader); ok {
		registryConfig.RegistrationReader = reader
	}
	if reader, ok := rt.Dependencies.Keeper.(modelregistry.CurrentRegistrationReader); ok {
		registryConfig.CurrentRegistrationReader = reader
	}
	signingClient := signerForRuntime(rt)
	// Registration is an offline operator action. cortexd deliberately has no
	// operator signer; production registration must use offline chain tooling.
	if rt.Dependencies.Keeper != nil {
		registryConfig.NowHeight = func() (uint64, error) {
			ctx, cancel := context.WithTimeout(context.Background(), chainHeightLookupTimeout)
			defer cancel()
			return rt.Dependencies.Keeper.ChainHeight(ctx)
		}
	}
	// The tx client and service address are resolved per confirmation, not
	// here: this runs at boot, before the first Keeper poll activates the
	// workload, so rt.WorkloadTx is always nil now and gating on it left the
	// SupportRenewer failing "support confirmation client is required" every
	// tick until support freshness lapsed and the node stopped getting work.
	if cfg.Tx.Enabled && rt.TaskDataAuth != nil {
		canSubmit := cosmosTxCapable(rt, signingClient)
		// A node that cannot submit its own transaction renews through a
		// dispatch Builder, which batches the signed confirmation and pays.
		var relay modelregistry.SupportRelay
		if rt.ModelSupportRelay != nil {
			relay = rt.ModelSupportRelay
		}
		registryConfig.SupportConfirmer = modelregistry.NewTxSupportConfirmer(nil, modelregistry.TxSupportConfirmerOptions{
			ChainID: cfg.ChainID, OperatorAddress: cfg.LocalIdentity.OperatorAddress,
			Signer: signingClient, ServiceKeyRef: cfg.LocalIdentity.ServiceKeyRef,
			Workload: rt.WorkloadSubmitter,
			TxUnavailable: func() string {
				if !canSubmit {
					return "the configured signer cannot sign Cosmos transactions; daily model support renewal needs a Cosmos-capable service signer"
				}
				return ""
			},
			ServiceIdentity: func(ctx context.Context) (uint64, uint64, uint64, uint64, error) {
				nonce, height, err := rt.TaskDataAuth.CommittedServiceBinding(ctx)
				if err != nil {
					return 0, 0, 0, 0, err
				}
				reader, ok := rt.Dependencies.Keeper.(interface {
					SupportSigningScopeAt(context.Context, uint64) (uint64, uint64, error)
				})
				if !ok {
					return 0, 0, 0, 0, fmt.Errorf("Keeper support signing scope reader is required")
				}
				epoch, expiry, err := reader.SupportSigningScopeAt(ctx, height)
				return nonce, height, epoch, expiry, err
			},
			EpochExpiry: func(ctx context.Context, epoch uint64) (uint64, error) {
				reader, ok := rt.Dependencies.Keeper.(interface {
					SupportSigningExpiry(context.Context, uint64) (uint64, error)
				})
				if !ok {
					return 0, fmt.Errorf("Keeper support signing scope reader is required")
				}
				return reader.SupportSigningExpiry(ctx, epoch)
			},
			FeeCap:          modelregistryTxFeeCap(cfg),
			SupportedModels: dailySupportModels(cfg),
			Excluded:        v1Judge.excluded(dailySupportModels(cfg)),
			Relay:           relay,
			RelayServiceAddress: func() string {
				address, _ := rt.WorkloadIdentity()
				return address
			},
		})
	}
	registry := modelregistry.NewRegistry(registryConfig)
	if rt.Reconciler != nil {
		rt.Reconciler.SetRegistry(registry)
	}
	return registry
}

// cosmosTxCapable reports whether this runtime can put its own transaction on
// chain at all: an injected tx client, or a signer that assembles Cosmos
// transactions. Both production signers can (signer.Client over
// /v1/sign/cosmos-tx, signer.LocalSigner in process); the check stays for
// injected signers that cannot.
func cosmosTxCapable(rt *daemon.Runtime, signingClient signer.Signer) bool {
	return rt.Dependencies.Tx != nil || (signingClient != nil && signingClient.CanSignCosmosTx())
}

// warnSignerCannotSubmitTx says at startup, once and loudly, what tx.enabled
// does not deliver when the signer cannot sign Cosmos transactions. The node
// still runs -- inference and the verify commit/result travel through the
// Builder relay -- but every path without a relay is silently dead, and an
// operator otherwise learns that from a jailing or a lapsed support row.
func warnSignerCannotSubmitTx(cfg config.Config, rt *daemon.Runtime) {
	if !cfg.UsesRealDependencies() || !cfg.Tx.Enabled || rt == nil || cosmosTxCapable(rt, signerForRuntime(rt)) {
		return
	}
	renewal := "daily model support renewal goes through the dispatch Builders' relay"
	if rt.ModelSupportRelay == nil {
		renewal = "daily model support renewal has no route (no dispatch Builder relay -- support freshness will lapse)"
	}
	slog.Warn("tx.enabled is true but the configured signer cannot sign Cosmos transactions; "+
		"this node cannot submit any transaction of its own; "+renewal+". Disabled: compensation claims, "+
		"receipt self-rescue, omission challenges, data-unavailable reports, settlement, and the self-submit "+
		"fallback of the verify commit/result relay. Configure a Cosmos-capable service signer to enable them.",
		slog.String("signer_scheme", signerURIScheme(cfg.Signer.URI)))
}

// signerURIScheme names the signer kind for a log line without logging the path.
func signerURIScheme(uri string) string {
	scheme, _, _ := strings.Cut(uri, "://")
	return scheme
}

// registrySupportConfirmer renews through the same Registry call
// `cortexctl daily-support` reaches over the admin socket, so the automatic
// path and the manual one cannot diverge in what they submit.
type registrySupportConfirmer struct {
	registry *modelregistry.Registry
}

func (c registrySupportConfirmer) RenewDailySupport(ctx context.Context, modelID string) error {
	_, err := c.registry.DailySupport(ctx, modelregistry.DailySupportRequest{ModelID: modelID, Enabled: true})
	return err
}

// newSupportRenewer wires the automatic renewal of declared model support.
//
// Nil outside real mode, or without a registry or a Keeper that can read
// identity: renewal submits a transaction against chain state, and there is
// nothing meaningful to do with a fake one.
func newSupportRenewer(cfg config.Config, rt *daemon.Runtime, registry *modelregistry.Registry, v1Judge v1JudgeHolder) *daemon.SupportRenewer {
	if !cfg.UsesRealDependencies() || rt == nil || registry == nil {
		return nil
	}
	keeper, ok := rt.Dependencies.Keeper.(daemon.KeeperIdentityReader)
	if !ok {
		return nil
	}
	return daemon.NewSupportRenewer(daemon.SupportRenewerConfig{
		Identity:  cfg.LocalIdentity,
		Keeper:    keeper,
		Confirmer: registrySupportConfirmer{registry: registry},
		Height: func(ctx context.Context) (uint64, error) {
			return rt.Dependencies.Keeper.ChainHeight(ctx)
		},
		// The Keeper poll cadence near a renewal and while one is pending; the
		// longer interval otherwise, since a renewal is hours apart.
		Interval:      intervalFromMillis(cfg.Keeper.PollIntervalMS),
		CheckInterval: cfg.Keeper.SupportCheckInterval(),
		OnRenewal: func(modelID string, remaining uint64) {
			// Submitted, not yet renewed: through the relay this is a Builder's
			// queue, and the renewer keeps reading the chain until it shows.
			slog.Info("submitted daily model support confirmation",
				slog.String("model", modelID), slog.Uint64("remaining_before_renewal", remaining))
		},
		OnOverdue: func(modelID string, remaining uint64) {
			slog.Error("daily model support is not renewed and about to expire; once it has (remaining 0) this node gets no new work until the operator declares the support again",
				slog.String("alert", "model_support_renewal_overdue"), slog.String("model", modelID), slog.Uint64("remaining", remaining))
		},
		OnFailure: func(modelID string, err error) {
			slog.Error("daily model support renewal failed",
				slog.String("model", modelID), slog.Any("error", err))
		},
		// A V1 Verifier neither renews nor keeps support for a model it
		// cannot judge (package C round 3 R1).
		Judge:    v1Judge.model(),
		Withdraw: v1Judge.withdraw(cfg, rt),
		OnWithdraw: func(modelID string, reason error) {
			slog.Warn("withdrew model support: this V1 Verifier cannot judge the model", slog.String("model", modelID), slog.Any("reason", reason))
		},
	})
}

// dailySupportModels lists every model in local_identity.supported_model_profiles
// once. Support is model-scoped, and a daily support confirmation must carry the
// whole set, because Node keeps one record per (epoch, operator). An
// unparseable configuration yields no models, which the confirmer refuses
// rather than confirming a partial set.
func dailySupportModels(cfg config.Config) []string {
	refs, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	models := make([]string, 0, len(refs))
	for _, ref := range refs {
		if _, ok := seen[ref.ModelID]; ok {
			continue
		}
		seen[ref.ModelID] = struct{}{}
		models = append(models, ref.ModelID)
	}
	return models
}

func modelregistryTxFeeCap(cfg config.Config) txclient.Coin {
	return txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom}
}

func cortexdSelfTestForConfig(cfg config.Config) func(context.Context, modelregistry.Manifest) (modelregistry.SelfTestResult, error) {
	return func(ctx context.Context, manifest modelregistry.Manifest) (modelregistry.SelfTestResult, error) {
		if _, _, _, err := daemon.ValidateADR0047ModelStartup(cfg); err != nil {
			return modelregistry.SelfTestResult{}, err
		}
		return cortexdSelfTest(ctx, manifest)
	}
}

func cortexdSelfTest(_ context.Context, manifest modelregistry.Manifest) (modelregistry.SelfTestResult, error) {
	modelName := strings.TrimSpace(manifest.Metadata["model_name"])
	if modelName == "" {
		modelName = strings.TrimSpace(manifest.ModelID)
	}
	if served := strings.TrimSpace(manifest.Metadata["served_model_weights"]); served != "" {
		if err := handraise.ValidateLocalModelAliasConfigSanityCheck(modelName, served); err != nil {
			return modelregistry.SelfTestResult{}, err
		}
		if warn := handraise.ModelAliasConfigWarning(modelName, served); warn != "" {
			slog.Warn("model registry self-test config notice", "warning", warn)
		}
	}
	quantSphere := strings.TrimSpace(manifest.Metadata["quant_sphere"])
	kvDtype := strings.TrimSpace(manifest.Metadata["kv_cache_dtype"])
	if handraise.IsLosslessTier(modelName, quantSphere) && (kvDtype != "" || manifest.Metadata["model_name"] != "" || quantSphere != "") {
		if err := handraise.CheckLocalBF16KVCacheConfig(modelName, quantSphere, nil, kvDtype); err != nil {
			return modelregistry.SelfTestResult{}, err
		}
	}
	return modelregistry.SelfTestResult{
		Passed: true,
		RegistrationMaterial: &modelregistry.RegistrationMaterial{
			ManifestHash: manifest.Hash,
		},
	}, nil
}

func fakeModelRegistrationSigner(_ context.Context, material modelregistry.RegistrationMaterial) (string, error) {
	return strings.Repeat("ab", 64), nil
}

type fakeRegistrationSubmitter struct{}

func (fakeRegistrationSubmitter) SubmitRegistration(_ context.Context, material modelregistry.RegistrationMaterial) (string, error) {
	return "tx-" + material.ManifestHash, nil
}
