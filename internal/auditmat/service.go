package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	// DefaultRescueMarginBlocks: the Worker submits its own receipt when the
	// Worker-side window has at most this many blocks left and the chain still
	// shows no lock (C4 §2.1 第 1 条).
	DefaultRescueMarginBlocks = 60
	// DefaultLifecycleCapBlocks is max_audit_lifecycle_blocks' recommended
	// value; past draw_height + cap everything is destroyed regardless.
	DefaultLifecycleCapBlocks = 195_000
	// DefaultRetryInterval spaces upload attempts of one task.
	DefaultRetryInterval = 15 * time.Second
	// MaxBundlePlainBytes bounds the bundle a Worker builds (256 MiB).
	MaxBundlePlainBytes = 256 << 20
)

// ErrNotFound is what a Chain returns for an unknown task.
var ErrNotFound = errors.New("auditmat: not found")

// ErrUnsupportedProfile is what a MaterialSource returns when it cannot build
// a bundle for the task's profile safely.
var ErrUnsupportedProfile = errors.New("auditmat: no bundle source for this profile")

// ServiceKey is a service key binding as the chain reports it.
type ServiceKey struct {
	Current               []byte
	CurrentNonce          uint64
	CurrentActive         bool
	Previous              []byte
	PreviousNonce         uint64
	PreviousRetiredHeight uint64
}

// Chain is the read-only chain view the Worker side needs.
type Chain interface {
	Height(ctx context.Context) (uint64, error)
	AuditMaterial(ctx context.Context, taskID [32]byte) (*taskv1.V1AuditMaterialViewV1, error)
	// ServiceKey returns the service key binding of an operator in a role
	// ("BUILDER" or "CORTEX").
	ServiceKey(ctx context.Context, role, operator string) (ServiceKey, error)
	// TaskBuilders returns the task's selected Task Builders.
	TaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error)
}

// TaskRef names one task this Worker executed.
type TaskRef struct {
	TaskID [32]byte
	// Builder is the Task Builder that dispatched the task; its Nexus takes the
	// upload.
	Builder string
}

// MaterialSource builds the plaintext bundle of a task from what the Worker
// kept (input.bin, output.bin and the evidence files).
type MaterialSource interface {
	Bundle(ctx context.Context, task TaskRef) (auditmaterial.Bundle, error)
}

// Builders dials a Task Builder's AuditMaterialService.
type Builders interface {
	AuditMaterialClient(ctx context.Context, builder string) (nexusv1connect.AuditMaterialServiceClient, error)
}

// Rescuer broadcasts MsgSubmitSignedMaterialReceipt.
type Rescuer interface {
	SubmitSignedMaterialReceipt(ctx context.Context, taskID [32]byte, msg *taskv1.MsgSubmitSignedMaterialReceipt) error
}

// Config configures the Worker side.
type Config struct {
	ChainID string
	// WorkerOperator is this Worker's operator address; WorkerServiceAddress
	// its current Cortex service account (the self-rescue signer).
	WorkerOperator       string
	WorkerServiceAddress string
	Sign                 dispatchwire.DigestSigner
	Keys                 *KeyStore
	HTTP                 *http.Client
	RescueMarginBlocks   uint64
	LifecycleCapBlocks   uint64
	RetryInterval        time.Duration
	// KeyServiceEndpoint is the https URL of this Worker's AuditKeyService and
	// KeyServiceCertSHA256 the SHA-256 of its TLS leaf certificate (DER); both
	// are signed into every ConfirmAuditMaterialUpload.
	KeyServiceEndpoint   string
	KeyServiceCertSHA256 [32]byte
	Now                  func() time.Time
	Log                  *slog.Logger
}

// Service runs the Worker side of the material plane for the tasks it is
// given. It keeps no state that matters across restarts beyond the KeyStore:
// every decision is re-derived from the chain view.
type Service struct {
	cfg      Config
	chain    Chain
	source   MaterialSource
	builders Builders
	rescuer  Rescuer

	mu    sync.Mutex
	tasks map[[32]byte]*taskState
}

type taskState struct {
	lastAttempt time.Time
	// badBundle remembers a phase the Builder refused as the Worker's own
	// invalid bundle; the identical bundle is not uploaded again.
	badBundle      bool
	badPhaseKey    string
	rescued        map[[32]byte]bool
	done           bool
	unsupportedErr string
}

// New builds a Service.
func New(cfg Config, chain Chain, source MaterialSource, builders Builders, rescuer Rescuer) (*Service, error) {
	if cfg.ChainID == "" || cfg.WorkerOperator == "" || cfg.WorkerServiceAddress == "" || cfg.Sign == nil || cfg.Keys == nil {
		return nil, fmt.Errorf("auditmat: chain_id, worker operator, worker service address, signer and key store are required")
	}
	if chain == nil || source == nil || builders == nil || rescuer == nil {
		return nil, fmt.Errorf("auditmat: chain, material source, builders and rescuer are required")
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.RescueMarginBlocks == 0 {
		cfg.RescueMarginBlocks = DefaultRescueMarginBlocks
	}
	if cfg.LifecycleCapBlocks == 0 {
		cfg.LifecycleCapBlocks = DefaultLifecycleCapBlocks
	}
	if cfg.RetryInterval == 0 {
		cfg.RetryInterval = DefaultRetryInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Service{cfg: cfg, chain: chain, source: source, builders: builders, rescuer: rescuer, tasks: map[[32]byte]*taskState{}}, nil
}

func (s *Service) state(id [32]byte) *taskState {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tasks[id]
	if st == nil {
		st = &taskState{rescued: map[[32]byte]bool{}}
		s.tasks[id] = st
	}
	return st
}

// Done reports whether a task needs no more work (concluded, not sampled, or
// past the lifecycle cap); the caller may stop offering it.
func (s *Service) Done(id [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tasks[id]
	return st != nil && st.done
}

// Forget drops the in-memory state of a task.
func (s *Service) Forget(id [32]byte) {
	s.mu.Lock()
	delete(s.tasks, id)
	s.mu.Unlock()
}

// expectedPhase reads the material row: whether the chain awaits a receipt
// from this Worker, and whether that receipt is a re-upload.
func awaiting(m *taskv1.MaterialLockState) (await bool, reupload bool) {
	switch m.GetPhase() {
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD:
		return true, false
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD:
		return true, true
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE:
		// A late window after an unusable or missing re-upload awaits a
		// re-upload receipt; after a missed first upload, a first receipt
		// (the chain's own phase rule, C2 §6.2).
		return true, m.GetReuploadUsed() && m.GetAwaitingReuploadReceipt()
	default:
		return false, false
	}
}

// Step advances one task once. It is idempotent and safe to call on every
// poll; errors are for logging, the next call retries.
func (s *Service) Step(ctx context.Context, task TaskRef) error {
	st := s.state(task.TaskID)
	if st.done {
		return nil
	}
	view, err := s.chain.AuditMaterial(ctx, task.TaskID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	head, err := s.chain.Height(ctx)
	if err != nil {
		return err
	}
	if !view.GetAuditKnown() {
		return nil // not drawn yet
	}
	if view.GetWorker() != "" && view.GetWorker() != s.cfg.WorkerOperator {
		st.done = true
		return fmt.Errorf("auditmat: task %x is another Worker's", task.TaskID)
	}
	concluded := view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED
	capped := view.GetDrawHeight() != 0 && head > view.GetDrawHeight()+s.cfg.LifecycleCapBlocks
	if concluded || capped || (view.GetDrawHeight() != 0 && !view.GetSampled()) {
		// Concluded, past the hard cap, or drawn and not sampled: nothing of
		// this task is retained any longer (C4 §3.2).
		if err := s.cfg.Keys.Destroy(task.TaskID); err != nil {
			return err
		}
		st.done = true
		return nil
	}
	if !view.GetSampled() || !view.GetMaterialKnown() {
		return nil
	}
	m := view.GetMaterial()
	await, reupload := awaiting(m)
	if !await {
		return nil // LOCKED: the Verifiers work; keep the key for FetchAuditKey
	}
	// A receipt already held for this phase is not uploaded again; it is
	// rescued on chain when the window is about to close.
	if held, fp, ok, err := s.heldReceipt(task.TaskID, m, reupload); err != nil {
		return err
	} else if ok {
		return s.maybeRescue(ctx, st, task, m, head, held, fp)
	}
	phaseKey := fmt.Sprintf("%d/%v/%d", m.GetPhase(), reupload, m.GetReuploadRequestedHeight())
	if st.badBundle && st.badPhaseKey == phaseKey {
		return nil
	}
	if now := s.cfg.Now(); !st.lastAttempt.IsZero() && now.Sub(st.lastAttempt) < s.cfg.RetryInterval {
		return nil
	}
	st.lastAttempt = s.cfg.Now()
	item, err := s.upload(ctx, task, m, reupload)
	if item != 0 {
		st.badBundle, st.badPhaseKey = true, phaseKey
		s.cfg.Log.Error("audit material bundle refused by the Task Builder as invalid; not retrying the same bundle",
			"task", fmt.Sprintf("%x", task.TaskID), "failed_check_item", item)
	}
	return err
}

// heldReceipt returns an accepted receipt this Worker holds that the chain
// would take in the current phase.
func (s *Service) heldReceipt(taskID [32]byte, m *taskv1.MaterialLockState, reupload bool) (*taskv1.SignedMaterialReceiptV1, [32]byte, bool, error) {
	fps, err := s.cfg.Keys.Fingerprints(taskID)
	if err != nil {
		return nil, [32]byte{}, false, err
	}
	for _, fp := range fps {
		raw, ok, err := s.cfg.Keys.Receipt(taskID, fp)
		if err != nil {
			return nil, [32]byte{}, false, err
		}
		if !ok {
			continue
		}
		r := &taskv1.SignedMaterialReceiptV1{}
		if err := proto.Unmarshal(raw, r); err != nil {
			continue
		}
		if r.GetIsReupload() != reupload || !bytes.Equal(r.GetAuditKeyFingerprint(), fp[:]) {
			continue
		}
		if reupload && r.GetReceivedHeightHint() <= m.GetReuploadRequestedHeight() {
			continue // signed before this re-upload was requested
		}
		return r, fp, true, nil
	}
	return nil, [32]byte{}, false, nil
}

// maybeRescue broadcasts the held receipt once when the Worker-side window
// has at most RescueMarginBlocks left and the chain shows no lock yet.
func (s *Service) maybeRescue(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState, head uint64, r *taskv1.SignedMaterialReceiptV1, fp [32]byte) error {
	due := m.GetDueHeight()
	// In the late window the Worker is already paused: a receipt it holds is
	// submitted at once rather than at the margin of the 24-hour window, so an
	// honest Worker does not stay paused for a day behind a Task Builder fault.
	late := m.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE
	if !late && (due == 0 || due > head+s.cfg.RescueMarginBlocks) {
		return nil
	}
	if st.rescued[fp] {
		return nil
	}
	msg := &taskv1.MsgSubmitSignedMaterialReceipt{Receipt: proto.Clone(r).(*taskv1.SignedMaterialReceiptV1), SubmitterAddress: s.cfg.WorkerServiceAddress}
	if err := s.rescuer.SubmitSignedMaterialReceipt(ctx, task.TaskID, msg); err != nil {
		return fmt.Errorf("auditmat: self-rescue of task %x: %w", task.TaskID, err)
	}
	st.rescued[fp] = true
	s.cfg.Log.Warn("audit material self-rescue submitted: the Task Builder did not lock a receipt it signed",
		"task", fmt.Sprintf("%x", task.TaskID), "due_height", due, "head", head, "is_reupload", r.GetIsReupload())
	return nil
}

func (s *Service) ownNonce(ctx context.Context) (uint64, error) {
	k, err := s.chain.ServiceKey(ctx, "CORTEX", s.cfg.WorkerOperator)
	if err != nil {
		return 0, err
	}
	if !k.CurrentActive || k.CurrentNonce == 0 {
		return 0, fmt.Errorf("auditmat: this Worker's service key is not active")
	}
	return k.CurrentNonce, nil
}

func (s *Service) signed(ctx context.Context, msg proto.Message, set func([]byte)) error {
	set(nil)
	d, err := dispatchwire.Digest(msg)
	if err != nil {
		return err
	}
	sig, err := s.cfg.Sign(ctx, d)
	if err != nil {
		return err
	}
	if len(sig) != dispatch.SignatureSize {
		return fmt.Errorf("auditmat: signature is %d bytes", len(sig))
	}
	set(sig)
	return nil
}

// upload runs ticket → PUT → confirm → receipt check for one phase. It
// returns the failed check item when the Builder refused the bundle.
func (s *Service) upload(ctx context.Context, task TaskRef, m *taskv1.MaterialLockState, reupload bool) (uint32, error) {
	bundle, err := s.source.Bundle(ctx, task)
	if err != nil {
		return 0, fmt.Errorf("auditmat: build bundle: %w", err)
	}
	packed, err := auditmaterial.Pack(bundle)
	bundle.Zero()
	if err != nil {
		return 0, err
	}
	if uint64(len(packed)) > MaxBundlePlainBytes {
		auditmaterial.ZeroBytes(packed)
		return 0, fmt.Errorf("auditmat: bundle exceeds %d bytes", MaxBundlePlainBytes)
	}
	key, err := auditmaterial.NewKey()
	if err != nil {
		return 0, err
	}
	defer key.Zero()
	envelope, err := auditmaterial.Seal(s.cfg.ChainID, task.TaskID, key, packed)
	auditmaterial.ZeroBytes(packed)
	if err != nil {
		return 0, err
	}
	// Retain the key (and the envelope) before anything leaves this node:
	// once a Builder may hold the envelope, the key must survive a restart.
	fp, err := s.cfg.Keys.PutKey(s.cfg.ChainID, task.TaskID, key)
	if err != nil {
		return 0, err
	}
	if err := s.cfg.Keys.PutEnvelope(task.TaskID, fp, envelope); err != nil {
		return 0, err
	}
	sum := sha256.Sum256(envelope)
	nonce, err := s.ownNonce(ctx)
	if err != nil {
		return 0, err
	}
	client, err := s.builders.AuditMaterialClient(ctx, task.Builder)
	if err != nil {
		return 0, err
	}
	ticketReq := &nexusv1.AuditUploadTicketRequestV1{
		SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: task.TaskID[:], WorkerOperatorAddress: s.cfg.WorkerOperator,
		BundleCipherSha256: sum[:], BundleSizeBytes: uint64(len(envelope)), IsReupload: reupload,
		IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: nonce,
	}
	if err := s.signed(ctx, ticketReq, func(b []byte) { ticketReq.ServiceSignature = b }); err != nil {
		return 0, err
	}
	ticket, err := client.IssueAuditUploadTicket(ctx, connect.NewRequest(ticketReq))
	if err != nil {
		return 0, fmt.Errorf("auditmat: upload ticket: %w", err)
	}
	if err := s.put(ctx, ticket.Msg, envelope); err != nil {
		return 0, err
	}
	keyBytes := key.Bytes()
	defer auditmaterial.ZeroBytes(keyBytes)
	confirmReq := &nexusv1.AuditUploadConfirmRequestV1{
		SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: task.TaskID[:], WorkerOperatorAddress: s.cfg.WorkerOperator,
		UploadNonce: ticket.Msg.GetUploadNonce(), AuditKey: keyBytes,
		IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: nonce,
		KeyServiceEndpoint: s.cfg.KeyServiceEndpoint, KeyServiceTlsCertSha256: append([]byte(nil), s.cfg.KeyServiceCertSHA256[:]...),
	}
	if err := s.signed(ctx, confirmReq, func(b []byte) { confirmReq.ServiceSignature = b }); err != nil {
		return 0, err
	}
	confirmed, err := client.ConfirmAuditMaterialUpload(ctx, connect.NewRequest(confirmReq))
	auditmaterial.ZeroBytes(confirmReq.AuditKey)
	if err != nil {
		return 0, fmt.Errorf("auditmat: confirm: %w", err)
	}
	if item := confirmed.Msg.GetFailedCheckItem(); item != 0 {
		return item, fmt.Errorf("auditmat: the Task Builder found check %d failed", item)
	}
	receipt := confirmed.Msg.GetReceipt()
	if err := s.checkReceipt(ctx, receipt, task, sum, uint64(len(envelope)), reupload, fp, m); err != nil {
		// Not accepted: the next step uploads again under a fresh key.
		return 0, fmt.Errorf("auditmat: receipt refused: %w", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(receipt)
	if err != nil {
		return 0, err
	}
	return 0, s.cfg.Keys.PutReceipt(task.TaskID, fp, raw)
}

func (s *Service) put(ctx context.Context, ticket *nexusv1.AuditUploadTicketResponseV1, envelope []byte) error {
	if ticket.GetPutUrl() == "" {
		return fmt.Errorf("auditmat: ticket has no upload address")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, ticket.GetPutUrl(), bytes.NewReader(envelope))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(envelope))
	for _, h := range ticket.GetRequiredHeaders() {
		if http.CanonicalHeaderKey(h.GetName()) == "Content-Length" {
			if h.GetValue() != fmt.Sprint(len(envelope)) {
				return fmt.Errorf("auditmat: ticket Content-Length %q differs from the envelope", h.GetValue())
			}
			continue
		}
		req.Header.Set(h.GetName(), h.GetValue())
	}
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("auditmat: upload: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("auditmat: upload answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// checkReceipt accepts a receipt only when it names exactly what this Worker
// uploaded under its own key and verifies under the Builder's service key.
func (s *Service) checkReceipt(ctx context.Context, r *taskv1.SignedMaterialReceiptV1, task TaskRef, sum [32]byte, size uint64, reupload bool, fp [32]byte, m *taskv1.MaterialLockState) error {
	switch {
	case r == nil:
		return fmt.Errorf("no receipt")
	case r.GetSchemaVersion() != auditmaterial.ReceiptSchemaVersion:
		return fmt.Errorf("schema_version %d", r.GetSchemaVersion())
	case r.GetChainId() != s.cfg.ChainID:
		return fmt.Errorf("chain_id %q", r.GetChainId())
	case !bytes.Equal(r.GetTaskId(), task.TaskID[:]):
		return fmt.Errorf("task_id differs")
	case !bytes.Equal(r.GetMaterialBundleHash(), sum[:]):
		return fmt.Errorf("material_bundle_hash differs from the uploaded envelope")
	case r.GetMaterialSizeBytes() != size:
		return fmt.Errorf("material_size_bytes differs from the uploaded envelope")
	case r.GetIsReupload() != reupload:
		return fmt.Errorf("is_reupload differs from the chain phase")
	case !bytes.Equal(r.GetAuditKeyFingerprint(), fp[:]):
		return fmt.Errorf("audit_key_fingerprint is not the fingerprint of this Worker's key")
	case r.GetLockedVersionId() == "":
		return fmt.Errorf("locked_version_id is empty")
	case r.GetBuilderOperatorAddress() != task.Builder:
		return fmt.Errorf("receipt is signed by %s, not the Builder that took the upload", r.GetBuilderOperatorAddress())
	case reupload && r.GetReceivedHeightHint() <= m.GetReuploadRequestedHeight():
		return fmt.Errorf("re-upload receipt height %d is not after the request at %d", r.GetReceivedHeightHint(), m.GetReuploadRequestedHeight())
	}
	return s.verifyBuilderSignature(ctx, r)
}

func (s *Service) verifyBuilderSignature(ctx context.Context, r *taskv1.SignedMaterialReceiptV1) error {
	key, err := s.chain.ServiceKey(ctx, "BUILDER", r.GetBuilderOperatorAddress())
	if err != nil {
		return err
	}
	var pub []byte
	switch nonce := r.GetServiceAuthorizationNonce(); {
	case nonce != 0 && nonce == key.CurrentNonce && key.CurrentActive:
		pub = key.Current
	case nonce != 0 && nonce == key.PreviousNonce && key.PreviousRetiredHeight != 0 && r.GetReceivedHeightHint() < key.PreviousRetiredHeight:
		pub = key.Previous
	default:
		return fmt.Errorf("no ACTIVE or retained Builder key matches nonce %d", nonce)
	}
	digest, err := dispatchwire.Digest(r)
	if err != nil {
		return err
	}
	return dispatch.VerifyDigestSignature(pub, digest[:], r.GetBuilderServiceSignature())
}

// ReceiptDigest exposes the receipt signing digest (tests and tools).
func ReceiptDigest(r *taskv1.SignedMaterialReceiptV1) ([32]byte, error) {
	return dispatchwire.Digest(r)
}
