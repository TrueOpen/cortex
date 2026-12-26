package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/builderdirectory"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/diagnostics"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/kvmirror"
	"github.com/TrueOpen/cortex/internal/lorahotswap"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodeswitch"
	"github.com/TrueOpen/cortex/internal/observability"
	"github.com/TrueOpen/cortex/internal/openingda"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	"github.com/TrueOpen/cortex/internal/tasktrace"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/worker"
)

// keeperReadCacheMaxAge bounds how long the daemon's Keeper client reuses a
// committed height. It stays below one block so a reused height is at most one
// block behind. See chainclient.KeeperABCIClient.EnableReadCache.
const keeperReadCacheMaxAge = 500 * time.Millisecond

// tuneKeeperClient applies the Keeper read optimizations to the daemon's
// client: a connection pool sized for concurrent reads, the read cache, and
// independent queries at one height issued together.
func tuneKeeperClient(client *chainclient.KeeperABCIClient) *chainclient.KeeperABCIClient {
	return client.EnableConnectionPool().EnableReadCache(keeperReadCacheMaxAge).EnableParallelReads()
}

type Runtime struct {
	Store *store.Store
	// BuilderEndpoints resolves the Nexus endpoint of a Builder operator, so
	// task material goes to the Builder that owns the task.
	BuilderEndpoints BuilderEndpointResolver
	// SelectedTaskBuilders reads the task's frozen Task Builder list, which the
	// Worker streams output frames to in full. Nil when the configured Keeper
	// client cannot serve TaskBuilders, which the frame path refuses on rather
	// than falling back to a single Builder.
	SelectedTaskBuilders chainclient.SelectedTaskBuildersReader
	Dependencies         Dependencies
	KeeperEvents         KeeperEventClient
	TaskInputResolver    TaskInputResolver
	TaskDataAuth         *taskdataauth.Authenticator
	// OutputConfirmer proves a task's output is held by the receiving Builder
	// before the Verifier commits to it. Nil when the task-data plane is not
	// fully configured, which the Verifier paths refuse on.
	OutputConfirmer OutputConfirmer
	// EvidenceConfirmer downloads the WORKER_VALUE_OPENING artifacts the locked
	// Profile requires and binds them to the receipt's on-chain evidence
	// commitment. Nil outside real mode.
	EvidenceConfirmer EvidenceConfirmer
	// VerifyCommitRelay hands a Verifier's signed commit to the receiving Builder
	// for on-chain relay; nil when the node lacks the task-data plane.
	VerifyCommitRelay VerifyCommitRelay
	// VerifyResultRelay is the same relay for the signed result receipt, asked
	// before any self-submission; nil when the node lacks the task-data plane.
	VerifyResultRelay VerifyResultRelay
	// ModelSupportRelay hands the daily support confirmation to a dispatch
	// Builder when the node cannot submit it itself; nil without the task-data
	// plane or without dispatch Builders.
	ModelSupportRelay *NexusModelSupportRelay
	// taskTrace is the per-task protocol trace sink this runtime was built
	// with. It is held so the task runner built afterwards traces into the same
	// sink as the output confirmer built here.
	taskTrace      *tasktrace.Trace
	Reconciler     *Reconciler
	ServiceAddress string
	ServicePubkey  string
	WorkloadTx     txclient.Client
	ProtocolTx     *ProtocolTxAdapters
	workloadMu     sync.RWMutex
	cfg            config.Config
	chainStatus    ChainStatusReader
	// ChainTip follows the chain height for the whole process once its Run is
	// started; nil when the chain clients were injected.
	ChainTip                    *ChainTip
	// NodeSwitch moves between the configured chain nodes while its Run is
	// running; nil without node.backups.
	NodeSwitch                  *nodeswitch.Switch
	signingClient               signer.Signer
	trustInjectedSignerForTests bool
	signerProofMu               sync.Mutex
	// manifestGate keeps model_service red until every configured profile
	// registered by another operator has a verified manifest. Nil outside
	// real mode.
	manifestGate          *manifestGate
	signerProofDigest     codec.Hash
	signerProofValidUntil time.Time
	signerProofValid      bool
	workloadTxFactory     func(string) txclient.Client
	// operatorBroadcaster builds a transaction client for another signer of
	// this node's chain (the reference Verifier's operator key, V1 package C);
	// nil when this node cannot broadcast.
	operatorBroadcaster func(txclient.Signer, string) txclient.Client
	// TxSequences is nil unless tx.shared_sequences is set.
	TxSequences *txclient.AccountSequences
	// v1Readiness is the V1 Verifier's judgeability check (round 2, N3).
	v1Readiness      v1ReadinessHolder
	txProbe          ReadinessProbe
	builderDirectory *builderdirectory.Resolver
	builderMembers   *builderdirectory.Membership
	closers          []interface{ Close() error }
	diagnosticsMu    sync.RWMutex
	diagnostics      diagnostics.Diagnostics
	// chainProgress is the last Keeper poll's view of the durable cursor and
	// the chain tip. It starts unknown so a node that has not polled yet does
	// not look caught up.
	chainProgressMu    sync.RWMutex
	chainProgress      ChainProgress
	chainProgressKnown bool

	// Dispatch is one DispatchStream per configured Builder (S9); nil when
	// dispatch.builders is empty or the mode wires no real dependencies.
	Dispatch *DispatchStreams
	// lastReady is the last CheckWorkloadReadiness verdict.
	lastReady atomic.Bool

	// verifyRoundObserver is the audit duty's view of accepted-commit and
	// reveal-phase events (SetVerifyRoundObserver).
	verifyRoundObserver *verifyRoundObserverSlot

	// anchorAdmission is the ADR-0040 admission gate, built on first use.
	anchorAdmissionOnce sync.Once
	anchorAdmission     *AnchorAdmission

	// intakeGate is the operator's intake gate (dispatch.intake_gate), built
	// on first use.
	intakeGateOnce sync.Once
	intakeGate     *IntakeGate

	// engineGenerations is the diffusion Worker's count of generation
	// requests out to its engine; nil until a diffusion Worker binds it.
	engineGenerations atomic.Pointer[atomic.Int64]

	// auditMaterialRoom is the late-bound V1 audit material room (C4 N5),
	// shared by the dispatch plane, the diffusion worker and the plane.
	auditMaterialRoom AuditMaterialRoom

	// panelCapacity counts the audit capability's open panel duties, shared
	// by the panel hand-raiser, the audit duty Runner and /metrics.
	panelCapacityOnce sync.Once
	panelCapacity     *auditduty.PanelCapacity

	// diffusionProbe is the ivc worker service's health check
	// (SetDiffusionProbe); nil until the DiffusionWorker is built.
	diffusionProbeMu sync.RWMutex
	diffusionProbe   ReadinessProbe

	// ADR-0047 v4.0 live runtime subsystems (0 dead code):
	adr0047Mu           sync.RWMutex
	CapabilityGate      *handraise.NodeCapabilityGate
	ProfileGates        map[string]handraise.ProfileSpec
	KVMirror            *kvmirror.DualHostKVMirror
	SegmentRing         *segmentring.SegmentRingBuffer
	StreamAcceptor      *worker.PreDispatchStreamAcceptor
	RelayCustody        *openingda.RelayCustodyServer
	MediaCAS            *casclient.Client
	LoRAShadow          *lorahotswap.CleanBaseWeightShadow
	openingPanelTarget  openingda.PanelPushTarget
	openingProverTarget openingda.ProverPushTarget
	segmentVRFObserver  *segmentVRFObserverSlot
	// auditMaterialObserver hands the V1 audit sampling and material events
	// to the audit material plane (C4) once it is built; empty, they are
	// ignored.
	auditMaterialObserver *auditMaterialObserverSlot
	// v1VerifyObserver hands the V1 panel events to the V1 Verifier path.
	v1VerifyObserver *auditMaterialObserverSlot
}

// ObserveChainProgress records what the last Keeper poll saw. The poller calls
// it after every page, and after a poll it refused.
func (r *Runtime) ObserveChainProgress(progress ChainProgress) {
	if r == nil {
		return
	}
	r.chainProgressMu.Lock()
	r.chainProgress = progress
	r.chainProgressKnown = true
	r.chainProgressMu.Unlock()

	// Publish the raw heights too. A refusal stops the workload through
	// readiness, but an operator still has to be able to see why without
	// opening the compact store.
	refusal := ""
	if progress.Refusal != nil {
		refusal = progress.Refusal.Error()
	}
	r.diagnosticsMu.Lock()
	r.diagnostics.ChainCursorHeight = progress.CursorHeight
	r.diagnostics.ChainTipHeight = progress.ChainHeight
	r.diagnostics.ChainLagBlocks = progress.Lag()
	r.diagnostics.ChainCursorRefusal = refusal
	r.diagnosticsMu.Unlock()
}

func (r *Runtime) chainProgressSnapshot() (ChainProgress, bool) {
	r.chainProgressMu.RLock()
	defer r.chainProgressMu.RUnlock()
	return r.chainProgress, r.chainProgressKnown
}

// chainSyncStatus reports whether consumed events are close enough to the chain
// tip for the node to take on new work.
func (r *Runtime) chainSyncStatus() diagnostics.DependencyStatus {
	status := diagnostics.DependencyStatus{
		Name:       "chain_sync",
		Endpoint:   diagnostics.RedactEndpoint(r.cfg.Node.RPCEndpoint),
		Configured: true,
	}
	progress, known := r.chainProgressSnapshot()
	// A refused poll is checked before max_lag_blocks. It is not a staleness
	// question at all: the cursor describes a chain this endpoint has never
	// reached, and leaving max_lag_blocks unset must not make that read ready.
	if known && progress.Refusal != nil {
		status.Error = progress.Refusal.Error()
		return status
	}
	maxLag := r.cfg.Keeper.MaxLagBlocks
	if maxLag == 0 {
		// No configured bound: staleness is not gated.
		status.Ready = true
		return status
	}
	if !known {
		status.Error = "Keeper event lag is not known yet"
		return status
	}
	if lag := progress.Lag(); lag > maxLag {
		status.Error = fmt.Sprintf("Keeper event lag %d exceeds max %d; catching up", lag, maxLag)
		return status
	}
	status.Ready = true
	return status
}

type RuntimeOptions struct {
	ModelClient    modelservice.Client
	ModelTransport modelservice.Transport
	TaskDataClient builderclient.TaskDataClient
	TxClient       txclient.Client
	Keeper         KeeperClient
	KeeperEvents   KeeperEventClient
	ChainStatus    ChainStatusReader
	SigningClient  signer.Signer
	// TrustInjectedSignerForTests explicitly bypasses Keeper public-key proof
	// for test doubles. Production callers must leave it false.
	TrustInjectedSignerForTests bool
	TaskInputResolver           TaskInputResolver
	// BuilderDirectory overrides the descriptor resolver built from config so
	// tests can supply their own HTTP client. Production callers leave it nil.
	BuilderDirectory *builderdirectory.Resolver
	TxReadinessProbe ReadinessProbe
	// DiffusionProbe stands in for the ivc worker service's health check in
	// tests; cortexd attaches the real one with SetDiffusionProbe.
	DiffusionProbe ReadinessProbe
	// TaskTraceObserver receives the per-task protocol trace lines, digests
	// included (see TaskTrace). cortexd supplies the one that logs; nil is
	// silent. The runtime hands the same trace to the output confirmer it
	// builds, and exposes it through Runtime.TaskTrace so the task runner
	// cortexd builds afterwards traces into the same sink.
	TaskTraceObserver func(observability.LogRecord)
}

type ChainStatusReader interface {
	ChainStatus(context.Context) (uint64, string, error)
}

// committedHeightRefresher is the Keeper client ChainTip reads through.
type committedHeightRefresher interface {
	RefreshCommittedHeight(context.Context) (uint64, error)
}

type ReadinessProbe interface {
	Probe(context.Context) error
}

type readinessProbeFunc func(context.Context) error

func (f readinessProbeFunc) Probe(ctx context.Context) error { return f(ctx) }

func BuildRuntimeWithOptions(ctx context.Context, cfg config.Config, opts RuntimeOptions) (*Runtime, error) {
	// Run local operator config sanity checks before opening state so accidental YAML omission of
	// --kv-cache-dtype bfloat16 or local 4-bit/smaller-parameter alias typos fail fast on boot (C-S2).
	if _, _, _, err := ValidateADR0047ModelStartup(cfg); err != nil {
		return nil, err
	}

	db, err := store.Open(ctx, cfg.Store.Path)
	if err != nil {
		return nil, err
	}
	// Bind before anything reads a cursor, snapshot or queue row: state from
	// another chain must stop the node, not be mixed with this chain's.
	if err := db.BindChainIdentity(ctx, cfg.ChainID); err != nil {
		_ = db.Close()
		return nil, err
	}

	token, err := loadNexusToken(cfg.Nexus)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	taskDataClient := opts.TaskDataClient
	if taskDataClient == nil && cfg.UsesRealDependencies() {
		// The endpoint policy is the same switch that lets builderdirectory
		// accept a plaintext http:// endpoint from the on-chain descriptor at
		// all, so the transport cannot dial what resolution would have refused.
		taskDataClient = builderclient.NewConnectTaskDataClientWithDefaults(token,
			builderclient.TaskDataTransport{
				AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor,
				DowngradeEndpointTLS:  cfg.Nexus.DowngradeDescriptorTLS,
			})
	}

	var transport modelservice.Transport
	if opts.ModelClient == nil {
		transport, err = modelservice.NewTransport(modelservice.RuntimeTransportConfig{
			Kind:     cfg.ModelManagement.Transport,
			Endpoint: cfg.ModelManagement.Endpoint,
			TLS:      modelservice.GRPCTLS{CAFile: cfg.ModelManagement.TLS.CAFile, PubkeyHash: cfg.ModelManagement.TLS.PubkeyHash},
		})
	}
	if opts.ModelClient != nil {
		err = nil
	} else if opts.ModelTransport != nil {
		transport = opts.ModelTransport
		err = nil
	}
	var transportErr error
	if err != nil {
		if !errors.Is(err, modelservice.ErrRuntimeTransportUnavailable) {
			_ = db.Close()
			return nil, err
		}
		transportErr = err
		transport = nil
	}
	if shouldProbeModelServiceHealth(cfg, opts, transport, transportErr) {
		if err := probeModelServiceHealth(ctx, cfg, transport); err != nil {
			transportErr = err
		}
	}

	// A single cleanup path for every construction failure below. The list grows
	// as construction proceeds, so one closure covers every failure site no
	// matter how much has been built by then.
	constructed := []any{transport}
	failRuntime := func(err error) (*Runtime, error) {
		for _, closer := range runtimeClosers(constructed...) {
			_ = closer.Close()
		}
		_ = db.Close()
		return nil, err
	}

	var nodeTransport http.RoundTripper
	if cfg.UsesRealDependencies() {
		nodeTransport, err = nodeHTTPTransport(cfg)
		if err != nil {
			return failRuntime(err)
		}
	}
	nodeSwitch, _ := nodeTransport.(*nodeswitch.Switch)
	keeperClient := opts.Keeper
	if keeperClient == nil && cfg.UsesRealDependencies() {
		nodeKeeper, err := newNodeKeeperClient(cfg, nodeTransport)
		if err != nil {
			return failRuntime(err)
		}
		constructed = append(constructed, nodeKeeper)
		keeperClient = tuneKeeperClient(nodeKeeper)
	}
	txClient := opts.TxClient
	// Build the signer once. A local key file would otherwise be decrypted on
	// every construction site, and the password read as many times. It is built
	// before anything that signs with it.
	signingClient := opts.SigningClient
	if signingClient == nil && cfg.UsesRealDependencies() {
		signingClient, err = signer.Open(cfg.Signer.URI, signer.OpenOptions{
			PasswordEnv:   cfg.Signer.PasswordEnv,
			PasswordFile:  cfg.Signer.PasswordFile,
			PasswordStdin: cfg.Signer.PasswordStdin,
			HRP:           bech32HRP(cfg.LocalIdentity.OperatorAddress),
			KeyRefs: []signer.KeyRef{
				{Ref: cfg.LocalIdentity.ServiceKeyRef},
			},
		})
		if err != nil {
			return failRuntime(fmt.Errorf("open signer: %w", err))
		}
		if err := checkLocalSignerKeys(signingClient, cfg); err != nil {
			return failRuntime(err)
		}
	}

	var builderMembers *builderdirectory.Membership
	var builderEndpointResolver BuilderEndpointResolver

	deps, err := BuildDependencies(cfg, DependencyOptions{
		ModelClient:    opts.ModelClient,
		ModelTransport: transport,
		TaskDataClient: taskDataClient,
		TxClient:       txClient,
		Keeper:         keeperClient,
	})
	if err != nil {
		return failRuntime(err)
	}
	if transportErr != nil {
		applyDependencyError(&deps, "model_service", transportErr.Error())
	}
	keeperEvents := opts.KeeperEvents
	chainStatus := opts.ChainStatus
	var chainTip *ChainTip
	if keeperEvents == nil && cfg.UsesRealDependencies() {
		comet := chainclient.NewCometEventClient(chainclient.CometEventClientConfig{
			RPCURL:           cfg.Node.RPCEndpoint,
			ChainID:          cfg.ChainID,
			Transport:        nodeTransport,
			MaxBlocksPerPage: cfg.Keeper.EventPageBlocks,
			FetchConcurrency: cfg.Keeper.EventFetchConcurrency,
			FinalityDepth:    cfg.Keeper.ReadBehindBlocks,
		})
		keeperEvents = comet
		if keeper, ok := keeperClient.(committedHeightRefresher); ok && chainStatus == nil {
			chainTip = NewChainTip(ChainTipConfig{
				Interval:  ChainTipInterval(runtimePollInterval(cfg.Keeper.PollIntervalMS)),
				Committed: keeper.RefreshCommittedHeight, Status: comet,
			})
			comet.FollowTip(chainTip)
			chainStatus = chainTip
		}
	}
	if chainStatus == nil {
		chainStatus, _ = keeperEvents.(ChainStatusReader)
	}
	var sequences *txclient.AccountSequences
	var workloadTxFactory func(string) txclient.Client
	var operatorBroadcaster func(txclient.Signer, string) txclient.Client
	if txClient == nil && cfg.UsesRealDependencies() && cfg.Tx.Enabled {
		if confirmationReader, ok := keeperClient.(txclient.KeeperConfirmationReader); ok {
			// The broadcaster reads the chain height before it signs a
			// transaction with a deadline, so one whose window closed is
			// dropped instead of broadcast to be refused (txclient/deadline.go).
			heights, _ := keeperClient.(txclient.HeightReader)
			// One REST client for every broadcaster of this node: it caches the chain's minimum
			// gas price, which every transaction's fee is its gas × (I3 item 2).
			cosmosRPC := txclient.NewCosmosHTTPClient(txclient.CosmosHTTPConfig{Endpoint: cfg.Node.RESTEndpoint, Transport: nodeTransport})
			// One per node: every transaction of an account takes its sequence here, whichever
			// path sends it and however often the workload is activated. nil: not shared.
			if cfg.Tx.SharedSequences {
				sequences = txclient.NewAccountSequences()
			}
			newBroadcaster := func(txSigner txclient.Signer, gasPayer string) txclient.Client {
				// Every submission of this node carries a fee cap: a caller
				// that sets none gets tx.max_fee_amount (round 1, 问题 14).
				return withConfiguredFeeCap(cfg, txclient.NewBroadcaster(txclient.BroadcasterConfig{
					Heights: heights, Sequences: sequences,
					ChainID: cfg.ChainID, GasPayer: gasPayer, MaxFeeAmount: cfg.Tx.MaxFeeAmount, FeeDenom: cfg.Tx.FeeDenom,
					MaxAttempts: cfg.Tx.MaxAttempts, PollAttempts: cfg.Tx.PollAttempts, PollInterval: runtimePollInterval(cfg.Keeper.PollIntervalMS), GasLimit: cfg.Tx.GasLimit, RebroadcastBlocks: cfg.Tx.RebroadcastBlocks, GasPrice: cfg.Tx.GasPriceRat(),
					Signer: txSigner, RPC: cosmosRPC,
					Confirmer: txclient.NewKeeperConfirmer(confirmationReader),
				}))
			}
			operatorBroadcaster = newBroadcaster
			if signingClient != nil && signingClient.CanSignCosmosTx() {
				workloadTxFactory = func(serviceAddress string) txclient.Client {
					serviceSigner := txclient.NewCosmosSigner(txclient.CosmosSignerConfig{Client: signingClient, KeyRef: cfg.LocalIdentity.ServiceKeyRef, SignerAddress: serviceAddress})
					return newBroadcaster(serviceSigner, serviceAddress)
				}
				setDependencyReady(&deps, "tx_broadcaster")
			} else {
				applyDependencyError(&deps, "tx_broadcaster", "signer cannot produce Cosmos transactions")
			}
		}
	} else if txClient != nil && cfg.UsesRealDependencies() && cfg.Tx.Enabled {
		workloadTxFactory = func(string) txclient.Client { return withConfiguredFeeCap(cfg, deps.Tx) }
	}
	// Membership is the chain's own answer to which Builders may address this
	// node on the bus. It is constructed before the reconciler so a BuilderSet
	// update can drop the cached set on the spot.
	if cfg.UsesRealDependencies() {
		if setReader, ok := deps.Keeper.(builderdirectory.MembershipReader); ok {
			builderMembers, err = builderdirectory.NewMembership(setReader, builderdirectory.MembershipOptions{})
			if err != nil {
				return nil, err
			}
		}
	}

	var reconciler *Reconciler
	verifyRoundObserver := &verifyRoundObserverSlot{}
	segmentVRFObserver := &segmentVRFObserverSlot{}
	auditMaterialObserver := &auditMaterialObserverSlot{}
	v1VerifyObserver := &auditMaterialObserverSlot{}
	if cfg.UsesRealDependencies() && deps.Keeper != nil {
		taskReader, _ := deps.Keeper.(KeeperTaskReader)
		modelReader, _ := deps.Keeper.(KeeperModelRegistryReader)
		reconciler = NewReconciler(ReconcilerOptions{
			TaskReader:         taskReader,
			ModelReader:        modelReader,
			OnVerifyRoundEvent: verifyRoundObserver.observe,
			OnSegmentVRFEvent:  segmentVRFObserver.observe,
			// V1 audit sampling and material events (C4); a no-op until the
			// audit material plane registers (audit_material.enabled).
			OnAuditMaterialEvent: auditMaterialObserver.observe,
			// V1 panel events (package C); a no-op until the V1 Verifier
			// path registers (v1_verify.enabled on a Verifier node).
			OnV1VerifyEvent: v1VerifyObserver.observe,
			// Quarantined events are skipped so the cursor can advance past
			// permanent chain history the node cannot parse. Skipping silently
			// would hide a contract mismatch, so log every one.
			OnQuarantinedEvent: func(event chainclient.KeeperEvent) {
				slog.Error("quarantined Keeper event",
					slog.String("type", event.RawType),
					slog.String("position", event.Position.String()),
					slog.String("error", event.QuarantineReason))
			},
			// A new BuilderSet takes effect on the next frame, not at the end of
			// the membership cache window.
			OnBuilderSetUpdated: func() { builderMembers.Invalidate() },
			// The last resort for a terminal event whose task the chain can no
			// longer answer for: the accepted task hash this node already keyed
			// its own documents by. Both lookups are by task_id and return that
			// same hash, so which document survives at the moment the task ends
			// does not matter.
			LocalTaskHash: func(ctx context.Context, taskID string) (codec.Hash, bool) {
				if hash, _, err := layout.FindInferRecordByTaskID(ctx, db, taskID); err == nil {
					return codec.Hash(hash), true
				}
				if hash, _, err := layout.FindVerifyRecordByTaskID(ctx, db, taskID); err == nil {
					return codec.Hash(hash), true
				}
				return codec.Hash{}, false
			},
		})
	}

	builderDirectory := opts.BuilderDirectory
	if builderDirectory == nil && cfg.UsesRealDependencies() {
		descriptorReader, ok := deps.Keeper.(builderdirectory.KeeperReader)
		switch {
		case ok:
			builderDirectory, err = builderdirectory.New(descriptorReader, builderdirectory.Options{
				AllowInsecure: cfg.Nexus.AllowInsecureDescriptor,
			})
			if err != nil {
				return failRuntime(err)
			}
		case cfg.Nexus.VerifiesBuilderDescriptor():
			return failRuntime(fmt.Errorf("nexus.builder_operator_address requires a Keeper client that can read service descriptors"))
		}
	}

	if cfg.UsesRealDependencies() {
		serviceKeys, _ := deps.Keeper.(builderServiceKeyReader)
		// Task data is always resolved from the receiving Builder's verified
		// descriptor. The configured ingress remains a readiness/bootstrap hint
		// for legacy paths and is never substituted for per-task chain authority.
		builderEndpointResolver = newBuilderEndpoints(builderDirectory, serviceKeys, "", "", false)
	}

	var taskDataAuth *taskdataauth.Authenticator
	inputResolver := opts.TaskInputResolver
	inputMode := cfg.TaskExecution.InputResolverMode()
	if inputResolver == nil && cfg.UsesRealDependencies() && inputMode == config.InputResolverFixture {
		inputResolver, err = NewFixtureTaskInputResolver(cfg.TaskExecution.FixtureRoot)
		if err != nil {
			return failRuntime(err)
		}
	}

	// Every real-mode node can be drawn as a Worker, and a Worker needs this
	// authenticator for output even when fake model transport supplies fixture
	// input. An injected resolver is a test-only replacement for the task-data
	// boundary; production leaves it nil.
	//
	// The Verifier's output confirmation runs over the same signed surface and
	// reuses this authenticator rather than requiring one of its own. Since duty
	// selection is retired, the two roles now impose the same requirement and the
	// condition collapses to "real mode with no injected resolver".
	requiresTaskDataAuth := cfg.UsesRealDependencies() && opts.TaskInputResolver == nil
	if requiresTaskDataAuth {
		if deps.TaskData == nil {
			return failRuntime(fmt.Errorf("task-data Worker runtime requires a task-data client"))
		}
		serviceKeys, ok := deps.Keeper.(taskdataauth.CurrentServiceKeyReader)
		if !ok {
			return failRuntime(fmt.Errorf("task-data Worker runtime requires a Keeper client that can read service keys"))
		}
		// Startup reads the binding from the latest committed state rather than
		// pinning a height from /status: a node that has just restarted alongside
		// its peers can see a block store height the application has not committed
		// yet, and pinning it made the chain refuse the query and the node refuse
		// to start.
		binding, _, err := serviceKeys.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode,
			strings.TrimSpace(cfg.LocalIdentity.OperatorAddress))
		if err != nil {
			return failRuntime(fmt.Errorf("resolve current service identity for task-data authentication: %w", err))
		}
		taskDataAuth, err = taskdataauth.New(taskdataauth.Config{
			ServiceKeys: serviceKeys, Signer: signingClient,
			ChainID: cfg.ChainID, OperatorAddress: strings.TrimSpace(cfg.LocalIdentity.OperatorAddress),
			ServiceAddress: binding.ServiceAddress, ServicePubkey: binding.ServicePubkey,
			ServiceKeyRef: strings.TrimSpace(cfg.LocalIdentity.ServiceKeyRef), ExpiryBlocks: inputTaskDataExpiryBlocks,
		})
		if err != nil {
			return failRuntime(err)
		}
	}
	if inputResolver == nil && cfg.UsesRealDependencies() && inputMode == config.InputResolverNexus {
		inputResolver, err = NewNexusTaskInputResolver(NexusTaskInputResolverConfig{
			TaskData:  deps.TaskData,
			Endpoints: builderEndpointResolver,
			Auth:      taskDataAuth,
		})
		if err != nil {
			return failRuntime(err)
		}
	}

	// The Verifier's output confirmation replaces FetchOutputRef. Every input is
	// chain-backed except the output body, which is read from the receiving
	// Builder over the task-data plane (or, when this node has a shared package
	// store, from that store). deps.OutputPackages is deliberately NOT a
	// condition here: it is populated only under the fake model transport, so
	// requiring it left every node running a real model transport without a
	// confirmer, which meant no Verifier could ever raise its hand and the
	// handraise window expired into TASK_FAILURE_CLASS_INSUFFICIENT_VERIFIER.
	// When a condition below is absent the confirmer stays nil and the two call
	// sites refuse to sign, naming what to configure.
	taskTrace := &tasktrace.Trace{Emit: opts.TaskTraceObserver}
	var outputConfirmer OutputConfirmer
	if cfg.UsesRealDependencies() &&
		deps.TaskData != nil && taskDataAuth != nil && builderEndpointResolver != nil {
		outputConfirmer, err = NewNexusOutputConfirmer(NexusOutputConfirmerConfig{
			TaskData:  deps.TaskData,
			Endpoints: builderEndpointResolver,
			Auth:      taskDataAuth,
			// Optional and normally nil: only the fake model transport
			// populates it. See NexusOutputConfirmerConfig.Packages.
			Packages:       deps.OutputPackages,
			ChainID:        cfg.ChainID,
			MaxOutputBytes: cfg.TaskExecution.MaxOutputBytes,
			Trace:          taskTrace,
		})
		if err != nil {
			return failRuntime(err)
		}
	}
	// The evidence half of V7a, built under exactly the conditions the output
	// half is: same plane, same role, same authenticator. A node with no
	// confirmer falls back to addressing the artifacts by model-service ref,
	// which is the fake model transport's path and empty on a real chain -- see
	// verifier.HandleOpenVerifyAccepted.
	var evidenceConfirmer EvidenceConfirmer
	if cfg.UsesRealDependencies() &&
		deps.TaskData != nil && taskDataAuth != nil && builderEndpointResolver != nil {
		evidenceConfirmer, err = NewNexusEvidenceConfirmer(NexusEvidenceConfirmerConfig{
			TaskData: deps.TaskData, Endpoints: builderEndpointResolver, Auth: taskDataAuth,
			ChainID: cfg.ChainID, Trace: taskTrace,
		})
		if err != nil {
			return failRuntime(err)
		}
	}
	var verifyCommitRelay VerifyCommitRelay
	var verifyResultRelay VerifyResultRelay
	if cfg.UsesRealDependencies() &&
		deps.TaskData != nil && taskDataAuth != nil && builderEndpointResolver != nil {
		relayConfig := NexusVerifyCommitRelayConfig{
			TaskData: deps.TaskData, Endpoints: builderEndpointResolver, Auth: taskDataAuth,
			ChainID: cfg.ChainID, Trace: taskTrace,
		}
		verifyCommitRelay, err = NewNexusVerifyCommitRelay(relayConfig)
		if err != nil {
			return nil, err
		}
		verifyResultRelay, err = NewNexusVerifyResultRelay(relayConfig)
		if err != nil {
			return nil, err
		}
	}
	var modelSupportRelay *NexusModelSupportRelay
	if supportClient, ok := deps.TaskData.(builderclient.ModelSupportRelayClient); ok && cfg.UsesRealDependencies() &&
		builderEndpointResolver != nil && len(cfg.Dispatch.Builders) > 0 {
		modelSupportRelay, err = NewNexusModelSupportRelay(supportClient, builderEndpointResolver, cfg.Dispatch.Builders)
		if err != nil {
			return nil, err
		}
	}

	runtime := &Runtime{
		verifyRoundObserver:         verifyRoundObserver,
		segmentVRFObserver:          segmentVRFObserver,
		auditMaterialObserver:       auditMaterialObserver,
		v1VerifyObserver:            v1VerifyObserver,
		Store:                       db,
		Dependencies:                deps,
		KeeperEvents:                keeperEvents,
		TaskInputResolver:           inputResolver,
		TaskDataAuth:                taskDataAuth,
		OutputConfirmer:             outputConfirmer,
		EvidenceConfirmer:           evidenceConfirmer,
		VerifyCommitRelay:           verifyCommitRelay,
		VerifyResultRelay:           verifyResultRelay,
		ModelSupportRelay:           modelSupportRelay,
		taskTrace:                   taskTrace,
		Reconciler:                  reconciler,
		cfg:                         cfg,
		chainStatus:                 chainStatus,
		ChainTip:                    chainTip,
		NodeSwitch:                  nodeSwitch,
		signingClient:               signingClient,
		trustInjectedSignerForTests: opts.TrustInjectedSignerForTests,
		workloadTxFactory:           workloadTxFactory,
		operatorBroadcaster:         operatorBroadcaster,
		TxSequences:                 sequences,
		txProbe:                     firstReadinessProbe(opts.TxReadinessProbe, cosmosTxCapableProbe(signingClient, readinessProbeFrom(deps.Tx))),
		diffusionProbe:              opts.DiffusionProbe,
		closers:                     runtimeClosers(constructed...),
		builderDirectory:            builderDirectory,
		builderMembers:              builderMembers,
		BuilderEndpoints:            builderEndpointResolver,
		SelectedTaskBuilders:        selectedTaskBuildersReader(keeperClient),
	}
	if err := initADR0047Subsystems(cfg, runtime); err != nil {
		_ = runtime.Close()
		return nil, err
	}
	if cfg.UsesRealDependencies() {
		gate, err := newManifestGate(cfg, keeperClient)
		if err != nil {
			return nil, err
		}
		runtime.manifestGate = gate
	}
	if cfg.UsesRealDependencies() && cfg.Dispatch.Enabled() {
		streams, err := newRuntimeDispatchStreams(cfg, runtime)
		if err != nil {
			_ = runtime.Close()
			return nil, err
		}
		runtime.Dispatch = streams
	}
	runtime.setDiagnosticsSnapshot(deps.Diagnostics)
	runtime.setDiagnosticsSnapshot(runtime.Dependencies.Diagnostics)
	if cfg.UsesRealDependencies() {
		readiness := runtime.CheckWorkloadReadiness(ctx)
		setDependencyStatus(&runtime.Dependencies, readiness.Identity)
		setDependencyStatus(&runtime.Dependencies, readiness.ModelSupport)
		setDependencyStatus(&runtime.Dependencies, readiness.BuilderDescriptor)
		if readiness.Ready() {
			if err := runtime.ActivateWorkload(readiness.ServiceAddress, readiness.ServicePubkey); err != nil {
				_ = runtime.Close()
				return nil, err
			}
		}
	}
	return runtime, nil
}

// verifyRoundObserverSlot lets a consumer built after the Runtime (the audit
// duty) receive the reconciler's accepted-commit and reveal-phase events.
type verifyRoundObserverSlot struct {
	fn atomic.Pointer[func(context.Context, chainclient.KeeperEvent) error]
}

func (s *verifyRoundObserverSlot) observe(ctx context.Context, event chainclient.KeeperEvent) error {
	if s == nil {
		return nil
	}
	if fn := s.fn.Load(); fn != nil {
		return (*fn)(ctx, event)
	}
	return nil
}

// SetVerifyRoundObserver registers the consumer of the chain's accepted-commit
// and reveal-phase events. An error it returns stops the event page, so the
// event is delivered again.
func (r *Runtime) SetVerifyRoundObserver(fn func(context.Context, chainclient.KeeperEvent) error) {
	if r == nil || r.verifyRoundObserver == nil || fn == nil {
		return
	}
	r.verifyRoundObserver.fn.Store(&fn)
}

// withConfiguredFeeCap fills a missing fee cap with tx.max_fee_amount in
// tx.fee_denom.
func withConfiguredFeeCap(cfg config.Config, c txclient.Client) txclient.Client {
	return txclient.DefaultFeeCap(c, txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom})
}
