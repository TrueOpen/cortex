package daemon

import (
	"context"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// The chain events that drive the Worker side of the V1 audit material plane
// (typed events, so the ABCI type is the message's full name). They are not
// in the released event table, so they reach the reconciler unrecognised and
// are matched by their raw type.
const (
	eventTaskSampledForAudit      = "task.v1.EventTaskSampledForAudit"
	eventTaskAuditConcluded       = "task.v1.EventTaskAuditConcluded"
	eventV1MaterialLocked         = "task.v1.EventV1MaterialLocked"
	eventV1MaterialWindowExpired  = "task.v1.EventV1MaterialWindowExpired"
	eventV1MaterialDisputeResolve = "task.v1.EventV1MaterialDisputeResolved"
)

func isAuditMaterialEvent(rawType string) bool {
	switch rawType {
	case eventTaskSampledForAudit, eventTaskAuditConcluded, eventV1MaterialLocked,
		eventV1MaterialWindowExpired, eventV1MaterialDisputeResolve:
		return true
	}
	return false
}

// auditMaterialObserverSlot holds the plane's event handler; the plane is
// built after the runtime and registers itself (SetAuditMaterialObserver).
type auditMaterialObserverSlot struct {
	fn atomic.Pointer[func(context.Context, chainclient.KeeperEvent) error]
}

func (s *auditMaterialObserverSlot) observe(ctx context.Context, event chainclient.KeeperEvent) error {
	if s == nil {
		return nil
	}
	if fn := s.fn.Load(); fn != nil {
		return (*fn)(ctx, event)
	}
	return nil
}

// SetAuditMaterialObserver registers the audit material plane's handler of
// the V1 audit sampling and material events.
func (r *Runtime) SetAuditMaterialObserver(fn func(context.Context, chainclient.KeeperEvent) error) {
	if r == nil || r.auditMaterialObserver == nil || fn == nil {
		return
	}
	r.auditMaterialObserver.fn.Store(&fn)
}

// Defaults of the event-driven loop.
const (
	defaultAuditMaterialPoll      = 2 * time.Second
	defaultAuditMaterialReconcile = 5 * time.Minute
	defaultAuditMaterialWatch     = 4096
)

// auditWatch is the bounded in-memory set of sampled tasks the plane drives.
// A task enters on its sampling event (or a later material event, or the
// reconcile pass over the key directory), is advanced every poll while it has
// work of its own (StatusPending), waits for the next event while it does not
// (StatusIdle), and leaves when nothing of it is retained (StatusDone).
type auditWatch struct {
	mu    sync.Mutex
	limit int
	tasks map[[32]byte]*watchedTask
}

type watchedTask struct {
	builder string
	idle    bool
	// wakeAt ends an idle task's rest without a chain event; zero never does.
	wakeAt time.Time
}

// add puts a task in the set (or wakes it); false when the set is full.
func (w *auditWatch) add(id [32]byte, builder string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.tasks[id]; ok {
		t.idle = false
		if t.builder == "" {
			t.builder = builder
		}
		return true
	}
	if len(w.tasks) >= w.limit {
		return false
	}
	w.tasks[id] = &watchedTask{builder: builder}
	return true
}

func (w *auditWatch) has(id [32]byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.tasks[id]
	return ok
}

// rest lets an idle task be advanced again at a given time (zero: only on an
// event or a reconcile).
func (w *auditWatch) rest(id [32]byte, until time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.tasks[id]; ok {
		t.wakeAt = until
	}
}

// active lists the tasks to advance on this poll.
func (w *auditWatch) active() []auditmat.TaskRef {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]auditmat.TaskRef, 0, len(w.tasks))
	for id, t := range w.tasks {
		if !t.idle || (!t.wakeAt.IsZero() && !time.Now().Before(t.wakeAt)) {
			out = append(out, auditmat.TaskRef{TaskID: id, Builder: t.builder})
		}
	}
	return out
}

func (w *auditWatch) settle(id [32]byte, status auditmat.Status) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.tasks[id]
	if !ok {
		return
	}
	switch status {
	case auditmat.StatusDone:
		delete(w.tasks, id)
	case auditmat.StatusIdle:
		t.idle = true
	}
}

func (w *auditWatch) size() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.tasks)
}

// ObserveEvent takes the V1 audit sampling and material events off the
// Keeper poller. It only records which task to drive and wakes the loop; it
// never fails the poller's page. A sampled task of this Worker is written to
// the key directory first (TaskState), so a restart finds it.
func (p *AuditMaterialPlane) ObserveEvent(ctx context.Context, event chainclient.KeeperEvent) error {
	if !isAuditMaterialEvent(event.RawType) || event.Worker != p.cfg.Operator {
		return nil
	}
	id, ok := eventTaskID(event)
	if !ok {
		p.log.Warn("audit material event without a task id", "type", event.RawType, "position", event.Position.String())
		return nil
	}
	if event.RawType == eventTaskSampledForAudit {
		builder := p.dispatchBuilder(ctx, id)
		if err := p.keys.UpdateTaskState(id, func(s *auditmat.TaskState) bool {
			changed := false
			if s.SampledHeight == 0 {
				s.SampledHeight, changed = event.Height, true
			}
			if s.Builder == "" && builder != "" {
				s.Builder, changed = builder, true
			}
			return changed
		}); err != nil {
			p.log.Error("audit material: keep the sampled task", "task", hex.EncodeToString(id[:]), "error", err)
		}
		// R3-13 M-5: Never make synchronous loopback HTTP calls on the Keeper
		// chain-event poller path; generation already sends x-trueopen-ivc-pin: 1,
		// and p.drive ensures any fallback pin asynchronously on the plane's loop.
		p.enqueue(id, builder)
		return nil
	}
	// Concluded, locked, window expired, dispute resolved: a task this node
	// drives or holds material for is advanced now.
	if p.watch.has(id) || p.keys.Has(id) {
		p.enqueue(id, "")
	}
	return nil
}

func eventTaskID(event chainclient.KeeperEvent) ([32]byte, bool) {
	var id [32]byte
	text := event.TaskID
	if text == "" {
		text = chainclient.CanonicalEventHash32(event.Attributes["task_id"])
	}
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return id, false
	}
	copy(id[:], raw)
	return id, true
}

func (p *AuditMaterialPlane) enqueue(id [32]byte, builder string) {
	if !p.watch.add(id, builder) {
		p.log.Warn("audit material watch set is full; the task is driven by the reconcile pass over the key directory",
			"task", hex.EncodeToString(id[:]), "watch_limit", p.watch.limit)
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// dispatchBuilder is the dispatching Task Builder of a task this node
// executed, from the local record (task-id index); empty when unknown.
func (p *AuditMaterialPlane) dispatchBuilder(ctx context.Context, id [32]byte) string {
	h, _, err := layout.FindInferRecordByTaskID(ctx, p.cfg.Store, hex.EncodeToString(id[:]))
	if err != nil || h.IsZero() {
		return ""
	}
	tr, err := layout.GetTaskRecord(ctx, p.cfg.Store, h)
	if err != nil {
		return ""
	}
	return tr.BuilderOperatorAddress
}

// Run drives the sampled tasks until ctx ends: every poll the tasks with work
// of their own, at once the tasks a chain event names, and every reconcile
// interval every task the key directory holds (which is also how a restart
// resumes: sampled tasks are written there on their event).
func (p *AuditMaterialPlane) Run(ctx context.Context) error {
	poll := p.cfg.PollEvery
	if poll <= 0 {
		poll = defaultAuditMaterialPoll
	}
	reconcile := p.cfg.ReconcileEvery
	if reconcile <= 0 {
		reconcile = defaultAuditMaterialReconcile
	}
	pollTicker, reconcileTicker := time.NewTicker(poll), time.NewTicker(reconcile)
	defer pollTicker.Stop()
	defer reconcileTicker.Stop()
	p.reconcile(ctx)
	for {
		p.drive(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-pollTicker.C:
		case <-p.wake:
		case <-reconcileTicker.C:
			p.reconcile(ctx)
		}
	}
}

// drive advances every watched task that has work.
func (p *AuditMaterialPlane) drive(ctx context.Context) {
	for _, task := range p.watch.active() {
		if ctx.Err() != nil {
			return
		}
		if p.cfg.Diffusion != nil {
			p.cfg.Diffusion.EnsureSampledMM7Pinned(ctx, hex.EncodeToString(task.TaskID[:]))
		}
		status := p.advance(ctx, task)
		p.watch.settle(task.TaskID, status)
		p.watch.rest(task.TaskID, p.svc.NextWork(task.TaskID))
		if status == auditmat.StatusDone {
			p.svc.Forget(task.TaskID)
			if p.cfg.Diffusion != nil {
				p.cfg.Diffusion.OnV1AuditMaterialDone(ctx, hex.EncodeToString(task.TaskID[:]))
			}
		}
	}
}

// reconcile wakes every task the key directory holds; one that does not fit
// the watch set is advanced here directly.
func (p *AuditMaterialPlane) reconcile(ctx context.Context) {
	// Room held for orders whose draw has passed unsampled goes back (N5).
	if head, err := p.cfg.Keeper.CommittedHeight(ctx); err == nil {
		if n, err := p.keys.ExpireReservations(head); err != nil {
			p.log.Warn("audit material: expire reservations", "error", err)
		} else if n > 0 {
			p.log.Debug("audit material: reservations expired", "count", n, "head", head)
		}
	}
	tasks, err := p.keys.Tasks()
	if err != nil {
		p.log.Warn("audit material: list the key directory", "error", err)
		return
	}
	for _, id := range tasks {
		if ctx.Err() != nil {
			return
		}
		if p.watch.add(id, "") {
			continue
		}
		status := p.advance(ctx, auditmat.TaskRef{TaskID: id})
		p.svc.Forget(id)
		if status == auditmat.StatusDone && p.cfg.Diffusion != nil {
			p.cfg.Diffusion.OnV1AuditMaterialDone(ctx, hex.EncodeToString(id[:]))
		}
	}
}
