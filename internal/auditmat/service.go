package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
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
	// upload first, and the task's other selected Task Builders take it when
	// that one fails. Empty means the chain's order of selected Builders.
	Builder string
}

// Status is what a task needs after one Advance.
type Status int

const (
	// StatusPending: the task has work this node drives on its own (an upload
	// to make or retry, a held receipt to rescue at the window's margin), so
	// it is advanced again on the next poll.
	StatusPending Status = iota
	// StatusIdle: nothing to do until the chain moves (the material is locked
	// and the Verifiers work, the coin is not drawn yet, or the bundle was
	// refused); the task is advanced again on a chain event or at the slow
	// reconcile.
	StatusIdle
	// StatusDone: nothing of the task is retained any longer; forget it.
	StatusDone
)

// MaterialSource builds the plaintext bundle of a task from what the Worker
// kept (input.bin, output.bin and the evidence files).
type MaterialSource interface {
	Bundle(ctx context.Context, task TaskRef) (auditmaterial.Bundle, error)
}

// SealedMaterialSource is optionally implemented by a MaterialSource that
// releases external staged material (such as MM7 two-phase /dev/shm commitments
// on a local worker) once the bundle has been durably encrypted and sealed into
// the RAM-only KeyStore. If PreparePhase fails before sealing, OnMaterialSealed
// is not called so subsequent retries can still read the unconsumed stage.
type SealedMaterialSource interface {
	MaterialSource
	OnMaterialSealed(ctx context.Context, task TaskRef)
}

// destroy drops every key, envelope and receipt of a task.
func (s *Service) destroy(taskID [32]byte) error { return s.cfg.Keys.Destroy(taskID) }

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
	// OfferCopiesAfter: how long after the lock the envelope is offered to the
	// task's Task Builders as a copy (copies.go); negative never offers.
	OfferCopiesAfter time.Duration
	// KeyServiceEndpoint is the https URL of this Worker's AuditKeyService and
	// KeyServiceCertSHA256 the SHA-256 of its TLS leaf certificate (DER); both
	// are signed into every ConfirmAuditMaterialUpload so the Task Builder can
	// fetch the key back over a pinned TLS connection.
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

	// offerMu lets one round of copy offers run at a time; offers tracks it.
	offerMu sync.Mutex
	offers  sync.WaitGroup
}

type taskState struct {
	lastAttempt time.Time
	// refused holds the Task Builders that answered the bundle of refusedPhase
	// with a failed check; refusals counts the rounds all of them did. A
	// refusal is one Task Builder's word: the others are still asked.
	refused      map[string]bool
	refusals     int
	refusedPhase string
	rescued      map[[32]byte]bool
	done         bool
	// unsupported is set when no bundle can be built for the task's profile;
	// it is reported once.
	unsupported bool
	// drawSaved avoids rewriting the task state every poll.
	drawSaved uint64
	// offerLock and offerNext (written under Service.mu) pace the copy offers
	// of the material locked at offerLock (copies.go).
	offerLock uint64
	offerNext time.Time
}

// New builds a Service.
func New(cfg Config, chain Chain, source MaterialSource, builders Builders, rescuer Rescuer) (*Service, error) {
	if cfg.ChainID == "" || cfg.WorkerOperator == "" || cfg.WorkerServiceAddress == "" || cfg.Sign == nil || cfg.Keys == nil {
		return nil, fmt.Errorf("auditmat: chain_id, worker operator, worker service address, signer and key store are required")
	}
	if cfg.KeyServiceEndpoint == "" || cfg.KeyServiceCertSHA256 == ([32]byte{}) {
		return nil, fmt.Errorf("auditmat: the key service endpoint and its TLS certificate hash are required")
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
	if cfg.OfferCopiesAfter == 0 {
		cfg.OfferCopiesAfter = DefaultOfferCopiesAfter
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

// Tracked is the number of tasks with in-memory state.
func (s *Service) Tracked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tasks)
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

// PhaseKey names a material phase: the first upload (also when it is late)
// or the re-upload requested at a given height. A new phase gets a new key
// and bundle; every attempt within a phase reuses the same ones.
func PhaseKey(reupload bool, reuploadRequestedHeight uint64) string {
	if !reupload {
		return "upload"
	}
	return fmt.Sprintf("reupload-%d", reuploadRequestedHeight)
}

// Step advances one task once (Advance without the status).
func (s *Service) Step(ctx context.Context, task TaskRef) error {
	_, err := s.Advance(ctx, task)
	return err
}

// Advance advances one task once and says what it needs next. It is
// idempotent; errors are for logging, the next call retries.
func (s *Service) Advance(ctx context.Context, task TaskRef) (Status, error) {
	st := s.state(task.TaskID)
	if st.done {
		return StatusDone, nil
	}
	view, err := s.chain.AuditMaterial(ctx, task.TaskID)
	if errors.Is(err, ErrNotFound) {
		return s.notFound(ctx, st, task)
	}
	if err != nil {
		return StatusPending, err
	}
	head, err := s.chain.Height(ctx)
	if err != nil {
		return StatusPending, err
	}
	if !view.GetAuditKnown() {
		return StatusIdle, nil // not drawn yet
	}
	if view.GetWorker() != "" && view.GetWorker() != s.cfg.WorkerOperator {
		st.done = true
		return StatusDone, fmt.Errorf("auditmat: task %x is another Worker's", task.TaskID)
	}
	concluded := view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED
	capped := view.GetDrawHeight() != 0 && head > view.GetDrawHeight()+s.cfg.LifecycleCapBlocks
	if concluded || capped || (view.GetDrawHeight() != 0 && !view.GetSampled()) {
		// Concluded, past the hard cap, or drawn and not sampled: nothing of
		// this task is retained any longer (C4 §3.2).
		if err := s.destroy(task.TaskID); err != nil {
			return StatusPending, err
		}
		st.done = true
		return StatusDone, nil
	}
	if !view.GetSampled() || !view.GetMaterialKnown() {
		return StatusIdle, nil
	}
	if d := view.GetDrawHeight(); d != 0 && st.drawSaved != d {
		// Kept so the task is destroyed at the cap even if the chain forgets it.
		if err := s.cfg.Keys.UpdateTaskState(task.TaskID, func(t *TaskState) bool {
			changed := t.DrawHeight != d || (t.Builder == "" && task.Builder != "")
			t.DrawHeight = d
			if t.Builder == "" {
				t.Builder = task.Builder
			}
			return changed
		}); err != nil {
			return StatusPending, err
		}
		st.drawSaved = d
	}
	m := view.GetMaterial()
	await, reupload := awaiting(m)
	if !await {
		// LOCKED: the Verifiers work; keep the key for FetchAuditKey and offer
		// the envelope to the task's other Task Builders.
		return s.offerCopies(ctx, st, task, m), nil
	}
	s.setOfferNext(st, time.Time{})
	// A receipt already held for this phase is not uploaded again; it is
	// rescued on chain when the window is about to close.
	if held, fp, ok, err := s.heldReceipt(task.TaskID, m, reupload); err != nil {
		return StatusPending, err
	} else if ok {
		return StatusPending, s.maybeRescue(ctx, st, task, m, head, held, fp)
	}
	phaseKey := PhaseKey(reupload, m.GetReuploadRequestedHeight())
	if st.unsupported {
		return StatusIdle, nil
	}
	if st.refusedPhase != phaseKey {
		st.refusedPhase, st.refused, st.refusals = phaseKey, map[string]bool{}, 0
	}
	if now := s.cfg.Now(); !st.lastAttempt.IsZero() && now.Sub(st.lastAttempt) < s.retryWait(st.refusals) {
		return StatusPending, nil
	}
	st.lastAttempt = s.cfg.Now()
	err = s.upload(ctx, st, task, m, reupload, phaseKey)
	switch {
	case errors.Is(err, ErrUnsupportedProfile):
		st.unsupported = true
		s.cfg.Log.Error("audit material cannot be built for this task's profile; the task is sampled and its material will not be uploaded",
			"task", fmt.Sprintf("%x", task.TaskID), "error", err)
		return StatusIdle, nil
	case errors.Is(err, errAllRefused):
		st.refusals++
		s.cfg.Log.Error("every selected Task Builder refused the audit material as invalid; trying them again while the chain awaits it",
			"task", fmt.Sprintf("%x", task.TaskID), "rounds", st.refusals, "due_height", m.GetDueHeight(), "error", err)
	}
	return StatusPending, err
}

// maxRefusedRetry bounds the doubling wait after rounds in which every Task
// Builder refused the bundle: should the bundle really be bad, resending it
// stays cheap.
const maxRefusedRetry = 5 * time.Minute

func (s *Service) retryWait(refusals int) time.Duration {
	wait := s.cfg.RetryInterval
	for range refusals {
		if wait >= maxRefusedRetry {
			break
		}
		wait = min(2*wait, maxRefusedRetry)
	}
	return wait
}

// notFound handles a task the chain does not answer for: one never drawn
// (nothing retained, or a sampling event ahead of the query), or one already
// cleaned up. Material retained past the lifecycle cap, counted from the draw
// (or sampling) height kept locally, is destroyed.
func (s *Service) notFound(ctx context.Context, st *taskState, task TaskRef) (Status, error) {
	state, ok, err := s.cfg.Keys.TaskState(task.TaskID)
	if err != nil {
		return StatusPending, err
	}
	if !ok || state.LifecycleBase() == 0 {
		if !s.cfg.Keys.Has(task.TaskID) {
			st.done = true
			return StatusDone, nil
		}
		return StatusIdle, nil
	}
	head, err := s.chain.Height(ctx)
	if err != nil {
		return StatusPending, err
	}
	if head <= state.LifecycleBase()+s.cfg.LifecycleCapBlocks {
		return StatusIdle, nil
	}
	if err := s.destroy(task.TaskID); err != nil {
		return StatusPending, err
	}
	st.done = true
	s.cfg.Log.Info("audit material destroyed: the chain no longer knows the task and its lifecycle cap passed",
		"task", fmt.Sprintf("%x", task.TaskID), "lifecycle_base_height", state.LifecycleBase(), "head", head)
	return StatusDone, nil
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

// material returns the key and envelope of the task's phase, building,
// sealing and retaining them the first time. Every attempt of the phase, to
// any Task Builder, sends these same bytes.
func (s *Service) material(ctx context.Context, task TaskRef, phaseKey string) ([32]byte, auditmaterial.Key, []byte, error) {
	if fp, key, envelope, ok, err := s.cfg.Keys.PhaseMaterial(s.cfg.ChainID, task.TaskID, phaseKey); err != nil {
		return fp, key, nil, err
	} else if ok {
		return fp, key, envelope, nil
	}
	packed, err := s.plaintext(ctx, task)
	if err != nil {
		return [32]byte{}, auditmaterial.Key{}, nil, err
	}
	if uint64(len(packed)) > MaxBundlePlainBytes {
		auditmaterial.ZeroBytes(packed)
		return [32]byte{}, auditmaterial.Key{}, nil, fmt.Errorf("auditmat: bundle exceeds %d bytes", MaxBundlePlainBytes)
	}
	key, err := auditmaterial.NewKey()
	if err != nil {
		return [32]byte{}, auditmaterial.Key{}, nil, err
	}
	envelope, err := auditmaterial.Seal(s.cfg.ChainID, task.TaskID, key, packed)
	auditmaterial.ZeroBytes(packed)
	if err != nil {
		key.Zero()
		return [32]byte{}, auditmaterial.Key{}, nil, err
	}
	// Retain the key and the envelope before anything leaves this node: once
	// a Builder may hold the envelope, the key must survive a restart.
	fp, err := s.cfg.Keys.PreparePhase(s.cfg.ChainID, task.TaskID, phaseKey, key, envelope)
	if err != nil {
		key.Zero()
		if errors.Is(err, ErrCapacity) {
			s.cfg.Log.Error("audit material not prepared: the key directory is full; retained material is released as audits conclude",
				"task", fmt.Sprintf("%x", task.TaskID), "error", err)
		}
		return fp, auditmaterial.Key{}, nil, err
	}
	if sealed, ok := s.source.(SealedMaterialSource); ok {
		sealed.OnMaterialSealed(ctx, task)
	}
	return fp, key, envelope, nil
}

// plaintext is the packed bundle of a task's new phase. A task that already
// has material retained (a re-upload, or a late phase after one) re-seals
// that plaintext, opened from its envelope in the RAM-only key directory:
// it is the bundle the Task Builder checked when it signed, and the sources
// it was built from (the step checker service's files, the local records)
// may be gone by then (C4 code audit round 3 R1). Otherwise the bundle is
// built from the sources. The caller zeroes the result.
func (s *Service) plaintext(ctx context.Context, task TaskRef) ([]byte, error) {
	if _, key, envelope, ok, err := s.cfg.Keys.RetainedMaterial(s.cfg.ChainID, task.TaskID); err != nil {
		return nil, err
	} else if ok {
		packed, err := auditmaterial.Open(s.cfg.ChainID, task.TaskID, key, envelope)
		key.Zero()
		if err == nil {
			return packed, nil
		}
		s.cfg.Log.Warn("retained audit material does not open; building the bundle again",
			"task", fmt.Sprintf("%x", task.TaskID), "error", err)
	}
	bundle, err := s.source.Bundle(ctx, task)
	if err != nil {
		if errors.Is(err, ErrUnsupportedProfile) {
			return nil, err
		}
		return nil, fmt.Errorf("auditmat: build bundle: %w", err)
	}
	packed, err := auditmaterial.Pack(bundle)
	bundle.Zero()
	return packed, err
}

// builderOrder is the deterministic order the task's Task Builders are tried
// in: the dispatching Builder first, then the chain's selected Task Builders
// in the chain's order.
func (s *Service) builderOrder(ctx context.Context, task TaskRef) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(b string) {
		if b != "" && !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	add(task.Builder)
	if task.Builder == "" {
		if st, ok, err := s.cfg.Keys.TaskState(task.TaskID); err == nil && ok {
			add(st.Builder)
		}
	}
	selected, err := s.chain.TaskBuilders(ctx, task.TaskID)
	for _, b := range selected {
		add(b)
	}
	if len(out) == 0 {
		if err == nil {
			err = errors.New("the chain lists no selected Task Builder")
		}
		return nil, fmt.Errorf("auditmat: no Task Builder to upload to: %w", err)
	}
	return out, nil
}

// errBuilder marks a failure of one Task Builder's service (unreachable,
// 5xx, a refused upload, a receipt this node does not accept); the next
// selected Task Builder is tried.
type errBuilder struct {
	builder string
	err     error
	// refused: it answered with a failed check of the bundle.
	refused bool
}

// errAllRefused: every Task Builder of the task answered with a failed check.
var errAllRefused = errors.New("auditmat: every selected Task Builder refused the bundle")

func (e *errBuilder) Error() string { return fmt.Sprintf("Task Builder %s: %v", e.builder, e.err) }
func (e *errBuilder) Unwrap() error { return e.err }

// upload sends the phase's material to the task's Task Builders in order
// until one signs a receipt this node accepts. A Task Builder that says the
// bundle fails a check is only one voice (it may lie, or its storage may have
// changed the bytes): the next one is asked, and it goes last from then on. The
// error is errAllRefused when every one of them said so.
func (s *Service) upload(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState, reupload bool, phaseKey string) error {
	fp, key, envelope, err := s.material(ctx, task, phaseKey)
	if err != nil {
		return err
	}
	defer key.Zero()
	nonce, err := s.ownNonce(ctx)
	if err != nil {
		return err
	}
	builders, err := s.builderOrder(ctx, task)
	if err != nil {
		return err
	}
	last := maps.Clone(st.refused)
	if reupload {
		// The holder ruled the last bundle bad. The ruling is its word alone,
		// so the new bundle goes to a Task Builder that has not ruled yet: the
		// holder of the new lock is the only one who can rule on it.
		if err := s.addPastHolders(task.TaskID, m, last); err != nil {
			return err
		}
	}
	slices.SortStableFunc(builders, func(a, b string) int {
		switch {
		case last[a] == last[b]:
			return 0
		case last[b]:
			return -1
		}
		return 1
	})
	var errs []error
	refused := 0
	for i, builder := range builders {
		err := s.uploadTo(ctx, builder, task, m, reupload, fp, key, envelope, nonce)
		if err == nil {
			if i > 0 {
				s.cfg.Log.Warn("audit material uploaded to another selected Task Builder after the earlier ones failed",
					"task", fmt.Sprintf("%x", task.TaskID), "builder", builder, "failed", errors.Join(errs...).Error())
			}
			return nil
		}
		var be *errBuilder
		if !errors.As(err, &be) {
			return err // a local failure: another Builder cannot help
		}
		errs = append(errs, err)
		if be.refused {
			refused++
			st.refused[builder] = true
			s.cfg.Log.Warn("a Task Builder refused the audit material; trying the next one",
				"task", fmt.Sprintf("%x", task.TaskID), "builder", builder, "error", err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	if refused == len(builders) {
		errs = append([]error{errAllRefused}, errs...)
	}
	return errors.Join(errs...)
}

// addPastHolders adds the holder the chain names and every Task Builder whose
// receipt this Worker still keeps: during a re-upload those are the holders of
// the earlier bundles.
func (s *Service) addPastHolders(taskID [32]byte, m *taskv1.MaterialLockState, set map[string]bool) error {
	set[m.GetHolderBuilder()] = true
	fps, err := s.cfg.Keys.Fingerprints(taskID)
	if err != nil {
		return err
	}
	for _, fp := range fps {
		raw, ok, err := s.cfg.Keys.Receipt(taskID, fp)
		if err != nil {
			return err
		}
		r := &taskv1.SignedMaterialReceiptV1{}
		if ok && proto.Unmarshal(raw, r) == nil {
			set[r.GetBuilderOperatorAddress()] = true
		}
	}
	return nil
}

// uploadTo runs ticket → PUT → confirm → receipt check with one Task Builder.
func (s *Service) uploadTo(ctx context.Context, builder string, task TaskRef, m *taskv1.MaterialLockState, reupload bool,
	fp [32]byte, key auditmaterial.Key, envelope []byte, nonce uint64) error {
	fail := func(format string, args ...any) error {
		return &errBuilder{builder: builder, err: fmt.Errorf(format, args...)}
	}
	sum := sha256.Sum256(envelope)
	client, err := s.builders.AuditMaterialClient(ctx, builder)
	if err != nil {
		return fail("audit material service: %w", err)
	}
	ticketReq := &nexusv1.AuditUploadTicketRequestV1{
		SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: task.TaskID[:], WorkerOperatorAddress: s.cfg.WorkerOperator,
		BundleCipherSha256: sum[:], BundleSizeBytes: uint64(len(envelope)), IsReupload: reupload,
		IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: nonce,
	}
	if err := s.signed(ctx, ticketReq, func(b []byte) { ticketReq.ServiceSignature = b }); err != nil {
		return err
	}
	ticket, err := client.IssueAuditUploadTicket(ctx, connect.NewRequest(ticketReq))
	if err != nil {
		return fail("upload ticket: %w", err)
	}
	if err := s.put(ctx, ticket.Msg, envelope); err != nil {
		return fail("%w", err)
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
		return err
	}
	confirmed, err := client.ConfirmAuditMaterialUpload(ctx, connect.NewRequest(confirmReq))
	auditmaterial.ZeroBytes(confirmReq.AuditKey)
	if err != nil {
		return fail("confirm: %w", err)
	}
	if item := confirmed.Msg.GetFailedCheckItem(); item != 0 {
		return &errBuilder{builder: builder, refused: true, err: fmt.Errorf("found check %d of the bundle failed", item)}
	}
	receipt := confirmed.Msg.GetReceipt()
	if err := s.checkReceipt(ctx, receipt, builder, task, sum, uint64(len(envelope)), reupload, fp, m); err != nil {
		// Not accepted: the next attempt sends the same envelope again.
		return fail("receipt refused: %w", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(receipt)
	if err != nil {
		return err
	}
	return s.cfg.Keys.PutReceipt(task.TaskID, fp, raw)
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
func (s *Service) checkReceipt(ctx context.Context, r *taskv1.SignedMaterialReceiptV1, builder string, task TaskRef, sum [32]byte, size uint64, reupload bool, fp [32]byte, m *taskv1.MaterialLockState) error {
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
	case r.GetBuilderOperatorAddress() != builder:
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
