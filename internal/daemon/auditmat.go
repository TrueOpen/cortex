package daemon

// The daemon side of the V1 audit material plane (C4): adapters that give
// internal/auditmat the chain, the Worker's kept material, the Task Builders
// and the transaction client, and the loop that drives the sampled tasks from
// the chain's audit events (auditmat_events.go). None of it is built unless
// audit_material.enabled is set.

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// AuditMaterialKeeper is the Keeper surface the plane reads.
type AuditMaterialKeeper interface {
	CommittedHeight(ctx context.Context) (uint64, error)
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	CommittedCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (chainclient.ServiceKeySnapshot, uint64, error)
	SelectedTaskBuilders(ctx context.Context, taskID string) ([]string, error)
}

// auditMaterialChain adapts the Keeper client to auditmat.Chain.
type auditMaterialChain struct{ keeper AuditMaterialKeeper }

func (c auditMaterialChain) Height(ctx context.Context) (uint64, error) {
	return c.keeper.CommittedHeight(ctx)
}

func (c auditMaterialChain) AuditMaterial(ctx context.Context, taskID [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	view, err := c.keeper.V1AuditMaterial(ctx, taskID[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return nil, auditmat.ErrNotFound
	}
	return view, err
}

func (c auditMaterialChain) ServiceKey(ctx context.Context, role, operator string) (auditmat.ServiceKey, error) {
	participant := chainclient.ParticipantTypeBuilder
	if role == "CORTEX" {
		participant = chainclient.ParticipantTypeCortexNode
	}
	snap, _, err := c.keeper.CommittedCurrentServiceKey(ctx, participant, operator)
	if err != nil {
		return auditmat.ServiceKey{}, err
	}
	if snap.OperatorAddress != operator {
		return auditmat.ServiceKey{}, fmt.Errorf("service key answered for %s, asked %s", snap.OperatorAddress, operator)
	}
	cur, err := hex.DecodeString(snap.ServicePubkey)
	if err != nil || len(cur) != 33 {
		return auditmat.ServiceKey{}, fmt.Errorf("service pubkey of %s is not a compressed secp256k1 key", operator)
	}
	key := auditmat.ServiceKey{Current: cur, CurrentNonce: snap.AuthorizationNonce.Uint64(), CurrentActive: snap.Status == "ACTIVE"}
	if snap.HasPrevious {
		prev, err := hex.DecodeString(snap.Previous.ServicePubkey)
		if err == nil && len(prev) == 33 {
			key.Previous, key.PreviousNonce, key.PreviousRetiredHeight = prev, snap.Previous.AuthorizationNonce, snap.Previous.RetiredHeight
		}
	}
	return key, nil
}

func (c auditMaterialChain) TaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error) {
	return c.keeper.SelectedTaskBuilders(ctx, hex.EncodeToString(taskID[:]))
}

// auditMaterialSource builds the bundle of a task from what the Worker kept.
// A text task: the order input (task-input), the delivered output
// (worker-output) and the published Worker token and value evidence bundles.
// An image, video or speech generation task (diffusion set, a record of the
// DiffusionWorker): the order input, the delivered file and the opening
// (AuditMaterialOpeningName). A text profile that requires
// WORKER_ANCHOR_OPENING, and the ADR-0047 (MM7) diffusion entries, are
// refused with ErrUnsupportedProfile: their material is not sourced here yet,
// and their models are not registered as V1-audit capable.
type auditMaterialSource struct {
	evidence  *evidence.Store
	store     *store.Store
	diffusion *DiffusionWorker
}

// OnMaterialSealed implements auditmat.SealedMaterialSource: once the encrypted
// bundle is sealed in the RAM-only KeyStore (where re-uploads read directly from
// RetainedMaterial), explicitly confirm and DELETE the staged MM7 commitment and
// .pin lock on the local llm-multimodal-worker (R2 A7 two-phase stage IPC).
func (s auditMaterialSource) OnMaterialSealed(ctx context.Context, task auditmat.TaskRef) {
	if s.diffusion != nil {
		s.diffusion.OnV1AuditMaterialSealed(ctx, hex.EncodeToString(task.TaskID[:]))
	}
}

// Evidence file names inside the bundle: per Worker bundle kind (token,
// value), "evidence-<kind>.manifest" holds the canonical manifest bytes and
// "evidence-<kind>-<artifact_id>" each artifact, in manifest order. The
// Builder's item-4 check and the Verifiers read the same names.
func evidenceFileName(kind, artifactID string) string { return "evidence-" + kind + "-" + artifactID }

func (s auditMaterialSource) Bundle(ctx context.Context, task auditmat.TaskRef) (auditmaterial.Bundle, error) {
	taskHash, rec, haveRecord, err := findInferRecord(ctx, s.store, task.TaskID)
	if err != nil {
		return auditmaterial.Bundle{}, err
	}
	if s.diffusion != nil {
		input, file, opening, found, err := s.diffusion.auditMaterialFiles(ctx, hex.EncodeToString(task.TaskID[:]))
		if err != nil {
			return auditmaterial.Bundle{}, err
		}
		if found {
			if haveRecord {
				// The local records the receipt was built from must agree.
				if tr, err := layout.GetTaskRecord(ctx, s.store, taskHash); err == nil && !tr.AcceptedInputHash.IsZero() &&
					codec.HashBytes(input) != codec.Hash(tr.AcceptedInputHash) {
					return auditmaterial.Bundle{}, fmt.Errorf("kept task input does not hash to the accepted input hash")
				}
				if !rec.OutputDigest.IsZero() && codec.HashBytes(file) != codec.Hash(rec.OutputDigest) {
					return auditmaterial.Bundle{}, fmt.Errorf("kept file does not hash to the recorded output digest")
				}
			}
			return auditmaterial.Bundle{Files: []auditmaterial.File{
				{Name: auditmaterial.InputName, Data: input},
				{Name: auditmaterial.OutputName, Data: file},
				{Name: AuditMaterialOpeningName, Data: opening},
			}}, nil
		}
	}
	if !haveRecord {
		return auditmaterial.Bundle{}, fmt.Errorf("no local infer record for task %x", task.TaskID)
	}
	tr, err := layout.GetTaskRecord(ctx, s.store, taskHash)
	if err != nil {
		return auditmaterial.Bundle{}, err
	}
	scope := codec.Hash(layout.DispatchEvidenceScope(taskHash, rec.DispatchTicketHash))
	if rec.DispatchTicketHash.IsZero() {
		scope = codec.Hash(taskHash)
	}
	if _, _, err := s.evidence.ReadBundleManifest(evidence.WorkerAnchorBundle(scope)); err == nil {
		return auditmaterial.Bundle{}, fmt.Errorf("%w: text profile with the anchor opening", auditmat.ErrUnsupportedProfile)
	}
	input, err := s.evidence.ReadTaskKind(ctx, codec.Hash(taskHash), string(layout.ArtifactTaskInput))
	if err != nil {
		return auditmaterial.Bundle{}, fmt.Errorf("task input: %w", err)
	}
	if codec.HashBytes(input) != codec.Hash(tr.AcceptedInputHash) {
		return auditmaterial.Bundle{}, fmt.Errorf("kept task input does not hash to the accepted input hash")
	}
	output, err := s.evidence.ReadTaskKind(ctx, scope, "worker-output")
	if err != nil {
		return auditmaterial.Bundle{}, fmt.Errorf("worker output: %w", err)
	}
	// A text task's recorded output digest is the output stream's MMR root,
	// not the SHA-256 of the delivered bytes, so the two are never compared
	// here: refusing on it left every sampled text task without material
	// (found in the C4 real-process integration). The text output is bound by
	// the token evidence the Task Builder recomputes (check 4).
	files := []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: input},
		{Name: auditmaterial.OutputName, Data: output},
	}
	for _, b := range []struct {
		name string
		id   evidence.BundleID
	}{{"token", evidence.WorkerTokenBundle(scope)}, {"value", evidence.WorkerValueBundle(scope)}} {
		manifestBytes, _, err := s.evidence.ReadBundleManifest(b.id)
		if err != nil {
			return auditmaterial.Bundle{}, fmt.Errorf("%s evidence bundle: %w", b.name, err)
		}
		manifest, err := decodeWorkerManifest(manifestBytes)
		if err != nil {
			return auditmaterial.Bundle{}, err
		}
		files = append(files, auditmaterial.File{Name: "evidence-" + b.name + ".manifest", Data: manifestBytes})
		for _, a := range manifest {
			data, err := s.evidence.ReadBundleArtifact(b.id, a.digest, a.size)
			if err != nil {
				return auditmaterial.Bundle{}, err
			}
			files = append(files, auditmaterial.File{Name: evidenceFileName(b.name, a.id), Data: data})
		}
	}
	return auditmaterial.Bundle{Files: files}, nil
}

type manifestArtifact struct {
	id     string
	digest codec.Hash
	size   int64
}

// findInferRecord finds the local infer record of a task through the task-id
// index, falling back to a scan of the records (read once per task and phase,
// when its material is prepared, never per poll).
func findInferRecord(ctx context.Context, st *store.Store, taskID [32]byte) (layout.StoredHash, layout.InferRecord, bool, error) {
	want := hex.EncodeToString(taskID[:])
	if h, rec, err := layout.FindInferRecordByTaskID(ctx, st, want); err == nil && !h.IsZero() && strings.EqualFold(rec.TaskID, want) {
		return h, rec, true, nil
	}
	hashes, records, err := layout.ListInferRecords(ctx, st)
	if err != nil {
		return layout.StoredHash{}, layout.InferRecord{}, false, err
	}
	for i, rec := range records {
		if strings.EqualFold(rec.TaskID, want) && !hashes[i].IsZero() {
			return hashes[i], rec, true, nil
		}
	}
	return layout.StoredHash{}, layout.InferRecord{}, false, nil
}

// auditMaterialBuilders dials a Task Builder's AuditMaterialService at its
// published Nexus endpoint, over the same pinned TLS as task data.
type auditMaterialBuilders struct {
	endpoints BuilderEndpointResolver
	transport builderclient.TaskDataTransport
	http      *http.Client
}

func (b auditMaterialBuilders) AuditMaterialClient(ctx context.Context, builder string) (nexusv1connect.AuditMaterialServiceClient, error) {
	endpoint, err := b.endpoints.ResolveBuilderEndpoint(ctx, builder)
	if err != nil {
		return nil, err
	}
	origin, err := builderclient.TaskDataDialOrigin(endpoint.Endpoint, b.transport)
	if err != nil {
		return nil, err
	}
	pin := endpoint.TLSPubkeyHash
	return nexusv1connect.NewAuditMaterialServiceClient(b.http, origin, connect.WithInterceptors(pinInterceptor(pin))), nil
}

// pinInterceptor carries the Builder's tls_pubkey_hash into every call, as the
// task-data client does.
func pinInterceptor(pin string) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return next(builderclient.WithTLSPubkeyHash(ctx, pin), req)
		}
	}
}

// auditMaterialRescuer submits MsgSubmitSignedMaterialReceipt under this
// Worker's current service address.
type auditMaterialRescuer struct {
	submitter func() (txclient.Client, string)
	// feeCap is tx.max_fee_amount: the broadcaster refuses a request without
	// a fee cap (the self-rescue never carried one before package C).
	feeCap txclient.Coin
}

func (r auditMaterialRescuer) SubmitSignedMaterialReceipt(ctx context.Context, taskID [32]byte, msg *taskv1.MsgSubmitSignedMaterialReceipt) error {
	tx, addr := r.submitter()
	if tx == nil || addr == "" {
		return builderclient.Retryable(errors.New("workload is not active: no service address to submit the self-rescue"))
	}
	m := proto.Clone(msg).(*taskv1.MsgSubmitSignedMaterialReceipt)
	m.SubmitterAddress = addr
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgSubmitSignedMaterialReceipt, m)
	if err != nil {
		return err
	}
	digest := codec.HashWithDomain("TRUEOPEN_C4_MATERIAL_SELF_RESCUE_V1", append(append([]byte(nil), taskID[:]...), m.GetReceipt().GetAuditKeyFingerprint()...))
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(taskID[:]), Kind: txclient.MsgSubmitSignedMaterialReceipt, Payload: payload, FeeCap: r.feeCap, MaterialDigest: digest})
	if err != nil {
		return err
	}
	if obs.Rejected {
		return fmt.Errorf("self-rescue rejected: %s", obs.RejectReason)
	}
	return nil
}

// AuditMaterialPlaneConfig assembles the plane.
type AuditMaterialPlaneConfig struct {
	ChainID      string
	Operator     string
	KeyDir       string
	AllowNoRAMFS bool
	// PollEvery spaces the advances of the sampled tasks with work of their
	// own; ReconcileEvery the pass over the whole key directory; WatchLimit
	// bounds the in-memory set of sampled tasks.
	PollEvery      time.Duration
	ReconcileEvery time.Duration
	WatchLimit     int
	RescueMargin   uint64
	LifecycleCap   uint64
	// KeyListen serves the AuditKeyService over TLS; KeyEndpoint is its
	// externally reachable https URL. TLSCertFile/TLSKeyFile name the
	// operator's certificate; both empty keep a self-signed one in KeyDir.
	KeyListen   string
	KeyEndpoint string
	TLSCertFile string
	TLSKeyFile  string
	// Limits bound the key directory (ramfs).
	Limits      auditmat.Limits
	Keeper      AuditMaterialKeeper
	Store       *store.Store
	Evidence    *evidence.Store
	Endpoints   BuilderEndpointResolver
	Transport   builderclient.TaskDataTransport
	BuilderHTTP *http.Client
	UploadHTTP  *http.Client
	Runtime     *Runtime
	Logger      *slog.Logger
	// Diffusion, when this node works image, video or speech generation
	// orders, sources their material.
	Diffusion *DiffusionWorker
}

// AuditMaterialPlane runs the Worker side of C4.
type AuditMaterialPlane struct {
	cfg  AuditMaterialPlaneConfig
	svc  *auditmat.Service
	keys *auditmat.KeyStore
	tls  auditmat.KeyServiceTLS
	log  *slog.Logger

	watch *auditWatch
	wake  chan struct{}

	keyAddrMu sync.Mutex
	keyAddr   string
}

// NewAuditMaterialPlane opens the key store (refusing a non-ramfs directory)
// and builds the service. It starts nothing.
func NewAuditMaterialPlane(cfg AuditMaterialPlaneConfig) (*AuditMaterialPlane, error) {
	if cfg.Keeper == nil || cfg.Store == nil || cfg.Evidence == nil || cfg.Endpoints == nil || cfg.Runtime == nil {
		return nil, fmt.Errorf("audit material plane needs the Keeper, store, evidence store, Builder endpoints and runtime")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	keys, err := auditmat.OpenKeyStoreWithLimits(cfg.KeyDir, cfg.AllowNoRAMFS, cfg.Limits)
	if err != nil {
		return nil, err
	}
	identity, err := auditmat.LoadKeyServiceTLS(cfg.KeyDir, cfg.KeyEndpoint, cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("audit key service TLS: %w", err)
	}
	log := cfg.Logger
	keys.SetBrakeObserver(func(active bool, u auditmat.Usage) {
		if active {
			log.Error("audit material key directory is nearly full: this node takes no new orders until sampled audits conclude or reserved room is released",
				"key_dir", cfg.KeyDir, "bytes", u.Bytes, "max_bytes", cfg.Limits.MaxBytes, "tasks", u.Tasks, "max_tasks", cfg.Limits.MaxTasks,
				"reserved_bytes", u.Reserved, "reservations", u.Reservations)
			return
		}
		log.Info("audit material key directory has room again: new orders are taken",
			"bytes", u.Bytes, "tasks", u.Tasks, "reserved_bytes", u.Reserved, "reservations", u.Reservations)
	})
	if keys.AdmissionBrakeActive() {
		u := keys.Usage()
		log.Error("audit material key directory is nearly full at start: this node takes no new orders until sampled audits conclude or reserved room is released",
			"key_dir", cfg.KeyDir, "bytes", u.Bytes, "max_bytes", cfg.Limits.MaxBytes, "tasks", u.Tasks, "max_tasks", cfg.Limits.MaxTasks,
			"reserved_bytes", u.Reserved, "reservations", u.Reservations)
	}
	serviceAddress, _ := cfg.Runtime.WorkloadIdentity()
	svc, err := auditmat.New(auditmat.Config{
		ChainID: cfg.ChainID, WorkerOperator: cfg.Operator, WorkerServiceAddress: nonEmpty(serviceAddress, cfg.Operator),
		Sign: cfg.Runtime.DispatchSigner(), Keys: keys, HTTP: cfg.UploadHTTP,
		RescueMarginBlocks: cfg.RescueMargin, LifecycleCapBlocks: cfg.LifecycleCap, Log: cfg.Logger,
		KeyServiceEndpoint: cfg.KeyEndpoint, KeyServiceCertSHA256: identity.LeafSHA256,
	}, auditMaterialChain{keeper: cfg.Keeper}, auditMaterialSource{evidence: cfg.Evidence, store: cfg.Store, diffusion: cfg.Diffusion},
		auditMaterialBuilders{endpoints: cfg.Endpoints, transport: cfg.Transport, http: cfg.BuilderHTTP},
		auditMaterialRescuer{submitter: cfg.Runtime.WorkloadSubmitter, feeCap: cfg.Runtime.TxFeeCap()})
	if err != nil {
		return nil, err
	}
	limit := cfg.WatchLimit
	if limit <= 0 {
		limit = defaultAuditMaterialWatch
	}
	p := &AuditMaterialPlane{cfg: cfg, svc: svc, keys: keys, tls: identity, log: cfg.Logger,
		watch: &auditWatch{limit: limit, tasks: map[[32]byte]*watchedTask{}}, wake: make(chan struct{}, 1)}
	// Accepted orders hold room for their material in this key directory
	// from now on (N5); the diffusion worker narrows it at delivery.
	room := cfg.Runtime.AuditMaterialRoom()
	room.Bind(keys)
	cfg.Diffusion.setMaterialRoom(room)
	// The sampling and material events of the Keeper poller drive the plane.
	cfg.Runtime.SetAuditMaterialObserver(p.ObserveEvent)
	return p, nil
}

// AdmissionBrake reports a key directory at its admission threshold; the
// handraise capability gate reads it so the node takes no new orders.
func (p *AuditMaterialPlane) AdmissionBrake() interface{ AdmissionBrakeActive() bool } { return p.keys }

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (p *AuditMaterialPlane) advance(ctx context.Context, task auditmat.TaskRef) auditmat.Status {
	status, err := p.svc.Advance(ctx, task)
	if err != nil {
		p.log.Warn("audit material step", "task", hex.EncodeToString(task.TaskID[:]), "error", err)
	}
	return status
}

// ServeKeys serves cortex.v1.AuditKeyService over TLS on cfg.KeyListen until
// ctx ends. The leaf certificate's SHA-256 is what every upload confirmation
// signs, so a Task Builder pins exactly this certificate.
func (p *AuditMaterialPlane) ServeKeys(ctx context.Context) error {
	if strings.TrimSpace(p.cfg.KeyListen) == "" {
		<-ctx.Done()
		return nil
	}
	server := &auditmat.KeyServer{ChainID: p.cfg.ChainID, WorkerOperator: p.cfg.Operator, Keys: p.keys, Chain: auditMaterialChain{keeper: p.cfg.Keeper}}
	mux := http.NewServeMux()
	path, handler := cortexv1connect.NewAuditKeyServiceHandler(server)
	mux.Handle(path, handler)
	listener, err := net.Listen("tcp", p.cfg.KeyListen)
	if err != nil {
		return fmt.Errorf("audit key service: %w", err)
	}
	p.keyAddrMu.Lock()
	p.keyAddr = listener.Addr().String()
	p.keyAddrMu.Unlock()
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{p.tls.Certificate}, MinVersion: tls.VersionTLS12}}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	p.log.Info("audit key service listening (TLS)", "listen", listener.Addr().String(), "endpoint", p.cfg.KeyEndpoint,
		"tls_leaf_sha256", hex.EncodeToString(p.tls.LeafSHA256[:]))
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		<-done
		return nil
	case err := <-done:
		return fmt.Errorf("audit key service stopped: %w", err)
	}
}

// keyServiceAddr is the address the key service listens on (tests).
func (p *AuditMaterialPlane) keyServiceAddr() string {
	p.keyAddrMu.Lock()
	defer p.keyAddrMu.Unlock()
	return p.keyAddr
}

func decodeWorkerManifest(raw []byte) ([]manifestArtifact, error) {
	manifest, err := evidencebundle.Decode(raw)
	if err != nil {
		return nil, err
	}
	out := make([]manifestArtifact, 0, len(manifest.Artifacts))
	for _, a := range manifest.Artifacts {
		digest, err := decodeCanonicalHash(a.ContentHash, "content_hash")
		if err != nil {
			return nil, err
		}
		size, err := a.SizeBytes()
		if err != nil || size > 1<<40 {
			return nil, fmt.Errorf("Worker artifact %s size is invalid", a.ID)
		}
		out = append(out, manifestArtifact{id: a.ID, digest: digest, size: int64(size)})
	}
	return out, nil
}
