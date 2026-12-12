package daemon

import (
	"bytes"
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func TestDispatchOfferInlineInput1RTTAcceptAndStart(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	offer := x.fx.offer()
	offer.InlineInput = bytes.Clone(x.fx.input)
	offer.InlineInputMediaType = "application/json"

	if err := x.d.HandleOffer(ctx, hrBuilderA, offer); err != nil {
		t.Fatalf("HandleOffer inline: %v", err)
	}

	// Only DispatchAcceptV1 goes out; DispatchInputRequestV1 is completely skipped (1-RTT).
	msgs := x.a.messages()
	if len(msgs) != 1 {
		t.Fatalf("enqueued %d messages (%T), want 1 (DispatchAcceptV1 only)", len(msgs), msgs)
	}
	acc, ok := msgs[0].(*taskv1.DispatchAcceptV1)
	if !ok {
		t.Fatalf("first message is %T, want *taskv1.DispatchAcceptV1", msgs[0])
	}
	cortexSigned(t, acc, acc.GetServiceSignature())

	rec := x.record(t)
	if rec.State != layout.DispatchAccepted || !rec.InputCommitted || rec.InputRequestSeq != 0 || rec.AcceptSeq != 1 {
		t.Fatalf("record = %+v, want DispatchAccepted with InputCommitted=true and InputRequestSeq=0", rec)
	}

	// Verified inline input is persisted under ArtifactTaskInput and inference started immediately.
	gotInput, err := x.ev.ReadTaskKind(ctx, codec.Hash(x.fx.taskHash()), string(layout.ArtifactTaskInput))
	if err != nil || !bytes.Equal(gotInput, x.fx.input) {
		t.Fatalf("committed input = %q, err = %v; want %q", gotInput, err, x.fx.input)
	}
	if starts := x.infer.starts(); len(starts) != 1 || starts[0].TicketHash != layout.StoredHash(x.fx.ticketHash()) {
		t.Fatalf("infer starts = %+v, want 1 start for ticket", starts)
	}

	// Sweep never issues a retroactive DispatchInputRequestV1 once inline input is committed.
	x.now = x.now.Add(10 * time.Second)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(x.a.messages()) != 1 {
		t.Fatalf("Sweep enqueued unexpected message(s): %d", len(x.a.messages()))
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
			x := newDispatchHarness(t, 2, nil)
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
	offer.InlineInputMediaType = "application/json"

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
