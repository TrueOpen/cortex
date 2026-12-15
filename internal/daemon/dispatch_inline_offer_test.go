package daemon

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// inlineOn turns inline offer input on at the recommended bound.
func inlineOn(c *DispatcherConfig) { c.InlineInputMaxBytes = dispatch.RecommendedInlineInputMaxBytes }

func inlineOffer(x *dispatchHarness) *nexusv1.DispatchOfferV1 {
	offer := x.fx.offer()
	offer.InlineInput = bytes.Clone(x.fx.input)
	return offer
}

// An inline offer is accepted, the accept goes onto the stream, and only then
// is the input committed and the inference started; no input request is sent.
func TestInlineOfferFlushesTheAcceptBeforeItCommitsAndStarts(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOn)
	var startsAtFlush, flushes int
	var committedAtFlush bool
	x.a.onFlush = func() {
		flushes++
		if flushes > 1 {
			return
		}
		startsAtFlush = len(x.infer.starts())
		_, err := x.ev.ReadTaskKind(ctx, codec.Hash(x.fx.taskHash()), string(layout.ArtifactTaskInput))
		committedAtFlush = err == nil
	}
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	if flushes == 0 {
		t.Fatal("the accept of an inline offer was never flushed to the stream")
	}
	if startsAtFlush != 0 || committedAtFlush {
		t.Fatalf("when the accept was flushed the inference had started %d times and the input was committed=%v; both must follow the flush",
			startsAtFlush, committedAtFlush)
	}
	// The flush follows the accept's enqueue and precedes everything else.
	events := x.log.all()
	enq, flush := slices.Index(events, "enqueue:task.v1.DispatchAcceptV1"), slices.Index(events, "flush")
	if enq < 0 || flush != enq+1 {
		t.Fatalf("events = %v, want the flush right after the accept's enqueue", events)
	}

	// Only the accept goes out: no input request.
	msgs := x.a.messages()
	if len(msgs) != 1 {
		t.Fatalf("enqueued %d messages, want the accept only", len(msgs))
	}
	acc, ok := msgs[0].(*taskv1.DispatchAcceptV1)
	if !ok {
		t.Fatalf("first message is %T, want *taskv1.DispatchAcceptV1", msgs[0])
	}
	cortexSigned(t, acc, acc.GetServiceSignature())
	rec := x.record(t)
	if rec.State != layout.DispatchAccepted || !rec.InputCommitted || rec.InputRequestSeq != 0 || rec.AcceptSeq != 1 {
		t.Fatalf("record = %+v, want accepted, input committed, no input request", rec)
	}
	gotInput, err := x.ev.ReadTaskKind(ctx, codec.Hash(x.fx.taskHash()), string(layout.ArtifactTaskInput))
	if err != nil || !bytes.Equal(gotInput, x.fx.input) {
		t.Fatalf("committed input = %q, err = %v; want %q", gotInput, err, x.fx.input)
	}
	if starts := x.infer.starts(); len(starts) != 1 || starts[0].TicketHash != layout.StoredHash(x.fx.ticketHash()) {
		t.Fatalf("infer starts = %+v, want one start for the ticket", starts)
	}
	// The sweep asks for no input once the inline input is committed.
	x.now = x.now.Add(10 * time.Second)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(x.a.messages()) != 1 {
		t.Fatalf("the sweep enqueued %d more message(s)", len(x.a.messages())-1)
	}
}

// When the accept is not on the stream (no binding, or it expired before it
// could be written), or the accept deadline passed while it was being written,
// the node starts no inference from the inline input and commits none of it:
// it asks for the input like an offer without inline input, which the Builder
// serves only if it took the accept.
func TestInlineOfferStartsNothingWhenTheAcceptIsNotOnTheStreamInTime(t *testing.T) {
	for name, setup := range map[string]func(x *dispatchHarness){
		"the accept was not written": func(x *dispatchHarness) { x.a.noFlush = true },
		"the accept deadline passed while the accept was being written": func(x *dispatchHarness) {
			x.a.onFlush = func() { x.now = time.UnixMilli(int64(x.fx.ticket.GetAcceptDeadlineMs())) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			x := newDispatchHarness(t, 2, inlineOn)
			setup(x)
			if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
				t.Fatalf("HandleOffer inline: %v", err)
			}
			if n := len(x.infer.starts()); n != 0 {
				t.Fatalf("the inference started %d times although the accept was not on the stream in time", n)
			}
			if _, err := x.ev.ReadTaskKind(ctx, codec.Hash(x.fx.taskHash()), string(layout.ArtifactTaskInput)); err == nil {
				t.Fatal("the inline input was committed although the accept was not on the stream in time")
			}
			rec := x.record(t)
			if rec.State != layout.DispatchAccepted || rec.InputCommitted {
				t.Fatalf("record = %+v, want accepted with no committed input", rec)
			}
			// The accept and, behind it, the input request of the path without inline input.
			msgs := x.a.messages()
			if len(msgs) != 2 {
				t.Fatalf("enqueued %d messages, want the accept and an input request", len(msgs))
			}
			if _, ok := msgs[1].(*nexusv1.DispatchInputRequestV1); !ok {
				t.Fatalf("second message is %T, want *nexusv1.DispatchInputRequestV1", msgs[1])
			}
		})
	}
}

// Inline input the node did not ask for is not used: with inline input off
// (the default), above the node's bound, or for an order that is not a text
// order, the offer is handled as one without it. Nothing is flushed early and
// the input is requested after the accept.
func TestInlineInputIsUsedOnlyWithinTheLocalPolicy(t *testing.T) {
	for name, tweak := range map[string]func(*DispatcherConfig){
		"inline input off (default)": nil,
		"above the local bound":      func(c *DispatcherConfig) { c.InlineInputMaxBytes = 8 },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			x := newDispatchHarness(t, 2, tweak)
			if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
				t.Fatalf("HandleOffer: %v", err)
			}
			if len(x.a.flushes) != 0 || len(x.infer.starts()) != 0 {
				t.Fatalf("flushes %v, starts %d: inline input outside the local policy was used", x.a.flushes, len(x.infer.starts()))
			}
			msgs := x.a.messages()
			if len(msgs) != 2 {
				t.Fatalf("enqueued %d messages, want the accept and an input request", len(msgs))
			}
			if _, ok := msgs[1].(*nexusv1.DispatchInputRequestV1); !ok {
				t.Fatalf("second message is %T, want an input request", msgs[1])
			}
			if rec := x.record(t); rec.State != layout.DispatchAccepted || rec.InputCommitted {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
	// Text orders only.
	x := newDispatchHarness(t, 2, inlineOn)
	offer := inlineOffer(x)
	for taskType, want := range map[sharedv1.TaskType]bool{
		sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION:  true,
		sharedv1.TaskType_TASK_TYPE_CHAT:             true,
		sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION: false,
		sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION: false,
		sharedv1.TaskType(8):                         false, // SPEECH_GENERATION, not in the pinned bindings
		sharedv1.TaskType(10):                        false, // SPEECH_TRANSCRIPTION, likewise
		sharedv1.TaskType_TASK_TYPE_MULTIMODAL:       false,
		sharedv1.TaskType_TASK_TYPE_UNSPECIFIED:      false,
	} {
		if got := x.d.usableInlineInput(offer, &taskv1.TaskOrderV3{TaskType: taskType}) != nil; got != want {
			t.Errorf("inline input used for task type %v = %v, want %v", taskType, got, want)
		}
	}
}

// A Builder that took the accept too late answers it with a DispatchRevokeV1
// of the ticket. The node stops the inference it started from the inline
// input and returns the slot at once, instead of holding both until the
// ticket's claim height.
func TestRevokeOfALateInlineAcceptStopsTheInferenceAndReturnsTheSlot(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOn)
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	ticket := layout.StoredHash(x.fx.ticketHash())
	if len(x.infer.starts()) != 1 || x.infer.stopped(ticket) {
		t.Fatalf("before the revoke: starts %d, stopped %v", len(x.infer.starts()), x.infer.stopped(ticket))
	}
	if free, _ := x.leases.FreeSlots(); free != 1 {
		t.Fatalf("free slots before the revoke = %d, want 1 of 2", free)
	}
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
		t.Fatalf("HandleRevoke: %v", err)
	}
	if !x.infer.stopped(ticket) {
		t.Fatal("the revoke did not stop the inference started from the inline input")
	}
	if free, _ := x.leases.FreeSlots(); free != 2 {
		t.Fatalf("free slots after the revoke = %d, want 2: the slot is returned", free)
	}
	if rec := x.record(t); rec.State != layout.DispatchRevoked || len(rec.Revoke) == 0 {
		t.Fatalf("record = %+v, want revoked with the revoke kept", rec)
	}
	// Nothing more is asked of the Builder for the revoked ticket.
	sent := len(x.a.messages())
	x.now = x.now.Add(10 * time.Second)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(x.a.messages()) != sent {
		t.Fatalf("the sweep enqueued %d message(s) for a revoked ticket", len(x.a.messages())-sent)
	}
}

func TestDispatchOfferInlineInputTamperedHashRejectsImmediatelyWithoutEngine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "tampered byte hash mismatch",
			mutate: func(in []byte) []byte {
				bad := bytes.Clone(in)
				bad[0] ^= 0xff
				return bad
			},
		},
		{
			name: "truncated size mismatch",
			mutate: func(in []byte) []byte {
				return bytes.Clone(in[:len(in)-1])
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			x := newDispatchHarness(t, 2, inlineOn)
			offer := x.fx.offer()
			offer.InlineInput = tc.mutate(x.fx.input)

			if err := x.d.HandleOffer(ctx, hrBuilderA, offer); err != nil {
				t.Fatalf("HandleOffer tampered: %v", err)
			}

			msgs := x.a.messages()
			if len(msgs) != 1 {
				t.Fatalf("enqueued %d messages, want 1 signed DispatchRejectV1", len(msgs))
			}
			rej, ok := msgs[0].(*taskv1.DispatchRejectV1)
			if !ok {
				t.Fatalf("first message is %T, want *taskv1.DispatchRejectV1", msgs[0])
			}
			cortexSigned(t, rej, rej.GetServiceSignature())
			if rej.GetRejectReason() != taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INVALID_TICKET {
				t.Fatalf("reject reason = %v, want INVALID_TICKET", rej.GetRejectReason())
			}

			rec := x.record(t)
			if rec.State != layout.DispatchRejected || rec.RejectClass != classInlineInputMismatch || !rec.RejectBuilderSide || rec.InputCommitted {
				t.Fatalf("record = %+v, want DispatchRejected class=%s builder_side=true InputCommitted=false", rec, classInlineInputMismatch)
			}
			if len(x.infer.starts()) != 0 {
				t.Fatalf("engine started %d times on tampered inline input, want 0", len(x.infer.starts()))
			}
			if _, err := x.ev.ReadTaskKind(ctx, codec.Hash(x.fx.taskHash()), string(layout.ArtifactTaskInput)); err == nil {
				t.Fatal("tampered inline input must never be persisted to evidence store")
			}
			if free, _ := x.leases.FreeSlots(); free != 2 {
				t.Fatalf("free slots = %d, want 2 (no lease retained)", free)
			}
		})
	}
}

type slowPrefillInfer struct {
	*e2eInfer
	started chan struct{}
	release <-chan struct{}
	// cancelled, when set, is signalled when the running inference is stopped.
	cancelled chan struct{}
}

func (s *slowPrefillInfer) RunInfer(ctx context.Context, taskHash codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	select {
	case s.started <- struct{}{}:
	default:
	}
	// Simulate a slow 4K/8K cold-prompt prefill (>300ms failover budget) before
	// emitting the first token.
	select {
	case <-s.release:
	case <-ctx.Done():
		if s.cancelled != nil {
			select {
			case s.cancelled <- struct{}{}:
			default:
			}
		}
		return task, false, ctx.Err()
	}
	return s.e2eInfer.RunInfer(ctx, taskHash, task)
}

func TestDispatchPlaneE2EInlineOffer1RTTDoesNotWaitForEngineFirstToken(t *testing.T) {
	x := newPlaneE2E(t)
	engineStarted := make(chan struct{}, 1)
	engineGate := make(chan struct{})
	defer close(engineGate)
	x.runner.cfg.InferExecutor = &slowPrefillInfer{e2eInfer: x.infer, started: engineStarted, release: engineGate}

	// Block the simulated engine indefinitely until DispatchAcceptV1 is received by Builder,
	// proving DispatchAcceptV1 is emitted immediately after ticket + input_hash verification and
	// never waits for prefill / first token (V1.6 §3 step 3).
	conn := x.srv.Next(t, hrBuilderA)
	n := x.rootFor(x.handraise(conn))
	conn.WaitAcked(t, conn.Push(t, n))
	hrEventually(t, "root admitted", func() bool { r, ok := x.plane.handraiser.lastAdmission(hrBuilderA); return ok && r.Admitted })

	d, err := dispatchwire.Digest(n.Root)
	if err != nil {
		t.Fatal(err)
	}
	x.fx.ticket.HandraiseRootDigest = d[:]
	x.fx.ticket.AcceptDeadlineMs = uint64(time.Now().Add(time.Minute).UnixMilli())
	x.fx.signTicket(hrBuilderKey)
	th := x.fx.ticketHash()

	offer := x.fx.offer()
	offer.InlineInput = bytes.Clone(x.fx.input)

	start := time.Now()
	conn.Push(t, offer)
	acc := conn.RecvUntil(t, "inline accept", func(f *nexusv1.DispatchStreamFrameV1) bool { return f.GetAccept() != nil })
	acceptElapsed := time.Since(start)
	if !bytes.Equal(acc.GetAccept().GetDispatchTicketHash(), th[:]) {
		t.Fatalf("accept ticket = %x, want %x", acc.GetAccept().GetDispatchTicketHash(), th[:])
	}
	if acceptElapsed >= 300*time.Millisecond {
		t.Fatalf("DispatchAcceptV1 took %v (>= 300ms failover budget)", acceptElapsed)
	}

	// Confirm zero DispatchInputRequestV1 frames are sent on the stream.
	if f, ok := conn.TryRecv(60 * time.Millisecond); ok && f.GetInputRequest() != nil {
		raw, _ := proto.Marshal(f)
		t.Fatalf("unexpected DispatchInputRequestV1 sent on inline offer path (%d bytes)", len(raw))
	}

	select {
	case <-engineStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("engine RunInfer did not start immediately from inline input")
	}
}

// End to end over a real stream and the real task runner: the Worker accepts
// an inline offer and its engine is computing when the Builder's revoke of
// the ticket arrives (the answer to an accept it took too late). The running
// inference is cancelled, the ticket is revoked and its slot is free again.
func TestDispatchPlaneE2ERevokeOfAnInlineAcceptCancelsTheRunningInference(t *testing.T) {
	x := newPlaneE2E(t)
	engineStarted, cancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	engineGate := make(chan struct{})
	defer close(engineGate)
	x.runner.cfg.InferExecutor = &slowPrefillInfer{e2eInfer: x.infer, started: engineStarted, release: engineGate, cancelled: cancelled}

	conn := x.srv.Next(t, hrBuilderA)
	n := x.rootFor(x.handraise(conn))
	conn.WaitAcked(t, conn.Push(t, n))
	hrEventually(t, "root admitted", func() bool { r, ok := x.plane.handraiser.lastAdmission(hrBuilderA); return ok && r.Admitted })
	d, err := dispatchwire.Digest(n.Root)
	if err != nil {
		t.Fatal(err)
	}
	x.fx.ticket.HandraiseRootDigest = d[:]
	x.fx.ticket.AcceptDeadlineMs = uint64(time.Now().Add(time.Minute).UnixMilli())
	x.fx.signTicket(hrBuilderKey)
	th := x.fx.ticketHash()

	offer := x.fx.offer()
	offer.InlineInput = bytes.Clone(x.fx.input)
	conn.Push(t, offer)
	conn.RecvUntil(t, "inline accept", func(f *nexusv1.DispatchStreamFrameV1) bool { return f.GetAccept() != nil })
	select {
	case <-engineStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine did not start from the inline input")
	}
	held, err := layout.WorkerTicketLeases(context.Background(), x.st)
	if err != nil || len(held) != 1 {
		t.Fatalf("leases while computing = %v, err %v, want the ticket's", held, err)
	}

	revoke := &nexusv1.DispatchRevokeV1{TaskId: bytes.Clone(x.fx.ticket.TaskId), DispatchTicketHash: th[:], RevokedHeight: 151,
		Reason: nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF, ServiceAuthorizationNonce: 1}
	rd, err := dispatchwire.Digest(revoke)
	if err != nil {
		t.Fatal(err)
	}
	if revoke.BuilderServiceSignature, err = signer.SignDigestWithPrivateKeyHex(hrBuilderKey, codec.Hash(rd)); err != nil {
		t.Fatal(err)
	}
	conn.WaitAcked(t, conn.Push(t, revoke))
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the revoke did not cancel the running inference")
	}
	rec, err := layout.GetDispatchRecord(context.Background(), x.st, layout.StoredHash(th))
	if err != nil || rec.State != layout.DispatchRevoked {
		t.Fatalf("record = %+v, err %v, want revoked", rec, err)
	}
	hrEventually(t, "the slot returned", func() bool {
		held, err := layout.WorkerTicketLeases(context.Background(), x.st)
		return err == nil && len(held) == 0
	})
}

// D8: the answer's writes are committed without a WAL sync each and synced
// once before the accept leaves the process: at the flush nothing deferred is
// pending, and after the Handler returns (offer with or without inline input,
// accept or reject) nothing is pending either.
func TestOfferAnswerWritesAreDurableBeforeTheAcceptIsSent(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOn)
	var pendingAtFlush []bool
	x.a.onFlush = func() { pendingAtFlush = append(pendingAtFlush, x.st.SyncPending()) }
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	if len(pendingAtFlush) == 0 {
		t.Fatal("the accept was never flushed")
	}
	for i, pending := range pendingAtFlush {
		if pending {
			t.Fatalf("flush %d ran with deferred dispatch writes not yet synced", i)
		}
	}
	if x.st.SyncPending() {
		t.Fatal("deferred dispatch writes still unsynced after HandleOffer returned")
	}
	if rec := x.record(t); rec.State != layout.DispatchAccepted || rec.AcceptSeq == 0 {
		t.Fatalf("record = %+v, want an accepted, enqueued answer", rec)
	}
}

func inlineOnAsync(c *DispatcherConfig) {
	inlineOn(c)
	c.AsyncInlineInputCommit = true
}

// D8: with the input commit off the stream loop, HandleOffer returns once the
// accept is on the stream; the input is committed and the inference started
// right after, exactly once, and the sweep asks for no input meanwhile or
// after.
func TestAsyncInlineInputCommitStartsTheInferenceOnceAfterTheAccept(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOnAsync)
	release := make(chan struct{})
	x.d.beforeInputCommitLock = func() { <-release }
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	if rec := x.record(t); rec.State != layout.DispatchAccepted || rec.AcceptSeq == 0 || rec.InputCommitted {
		t.Fatalf("record when HandleOffer returned = %+v, want accepted and on the stream, input not yet committed", rec)
	}
	if len(x.infer.starts()) != 0 {
		t.Fatal("the inference started before the off-loop commit ran")
	}
	// The sweep, while the commit is in flight, asks for nothing.
	x.now = x.now.Add(10 * time.Second)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	close(release)
	x.d.waitInputCommits()
	rec := x.record(t)
	if !rec.InputCommitted || rec.InputRequestSeq != 0 {
		t.Fatalf("record = %+v, want input committed without an input request", rec)
	}
	if starts := x.infer.starts(); len(starts) != 1 || starts[0].TicketHash != layout.StoredHash(x.fx.ticketHash()) {
		t.Fatalf("infer starts = %+v, want one start for the ticket", starts)
	}
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if msgs := x.a.messages(); len(msgs) != 1 {
		t.Fatalf("enqueued %d messages, want the accept only", len(msgs))
	}
}

// A revoke that lands while the input is still being committed off the loop
// wins: nothing starts.
func TestAsyncInlineInputCommitDoesNotStartARevokedTicket(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOnAsync)
	release := make(chan struct{})
	x.d.beforeInputCommitLock = func() { <-release }
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	if err := x.d.HandleRevoke(ctx, hrBuilderA, dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)); err != nil {
		t.Fatalf("HandleRevoke: %v", err)
	}
	close(release)
	x.d.waitInputCommits()
	if n := len(x.infer.starts()); n != 0 {
		t.Fatalf("a revoked ticket started %d inference(s)", n)
	}
	if rec := x.record(t); rec.State != layout.DispatchRevoked || rec.InputCommitted {
		t.Fatalf("record = %+v, want revoked, input not committed", rec)
	}
}

// A redelivery of the offer while its input is being committed off the loop
// answers from the record and commits nothing a second time.
func TestAsyncInlineInputCommitIgnoresARedeliveryInFlight(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOnAsync)
	release := make(chan struct{})
	x.d.beforeInputCommitLock = func() { <-release }
	offer := inlineOffer(x)
	if err := x.d.HandleOffer(ctx, hrBuilderA, offer); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	if err := x.d.HandleOffer(ctx, hrBuilderA, offer); err != nil {
		t.Fatalf("redelivered HandleOffer: %v", err)
	}
	close(release)
	x.d.waitInputCommits()
	if n := len(x.infer.starts()); n != 1 {
		t.Fatalf("infer starts = %d, want 1", n)
	}
	if msgs := x.a.messages(); len(msgs) != 1 {
		t.Fatalf("enqueued %d messages, want the accept only", len(msgs))
	}
}

// D8 audit item 6: stopping the dispatcher waits for an off-loop inline input
// commit still in flight, so it never runs into a closed store.
func TestDispatcherRunWaitsForInFlightInputCommitsOnStop(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, inlineOnAsync)
	release := make(chan struct{})
	x.d.beforeInputCommitLock = func() { <-release }
	if err := x.d.HandleOffer(ctx, hrBuilderA, inlineOffer(x)); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		_ = x.d.Run(runCtx)
		close(stopped)
	}()
	cancel()
	select {
	case <-stopped:
		t.Fatal("Run returned while an inline input commit was still in flight")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the commit finished")
	}
	if rec := x.record(t); !rec.InputCommitted {
		t.Fatalf("record = %+v, want the in-flight commit completed", rec)
	}
}
