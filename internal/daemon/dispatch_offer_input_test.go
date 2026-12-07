package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// offerInputHarness is a dispatch harness whose offer carries an image
// order's input (wire's diffusion vectors) and whose node serves diffusion
// through the fake ivc service. The timer of the offer-stage check is held, so
// a test fires it.
type offerInputHarness struct {
	*dispatchHarness
	diff *diffusionDaemonHarness

	mu    sync.Mutex
	timer func()
}

func newOfferInputHarness(t *testing.T, input []byte) *offerInputHarness {
	t.Helper()
	diff := newDiffusionDaemonHarness(t)
	x := newDispatchHarness(t, 2, func(cfg *DispatcherConfig) { cfg.Diffusion = diff.worker })
	if input == nil {
		input = diff.f.input
	}
	x.fx.input = input
	sum := sha256.Sum256(input)
	x.fx.order.Order.InputHash, x.fx.order.Order.InputSizeBytes = sum[:], uint64(len(input))
	x.fx.seal()
	h := &offerInputHarness{dispatchHarness: x, diff: diff}
	x.d.afterFunc = func(_ time.Duration, f func()) func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.timer = f
		return func() bool { return true }
	}
	return h
}

// offered persists the offer and takes its lease, as HandleOffer does once
// every check passed, then starts the offer-stage check for the image order
// of W 420.
func (h *offerInputHarness) offered(t *testing.T) layout.DispatchRecord {
	t.Helper()
	ctx := context.Background()
	traw, err := dispatchwire.Raw(h.fx.ticket)
	if err != nil {
		t.Fatal(err)
	}
	oraw, err := dispatchwire.Raw(h.fx.order)
	if err != nil {
		t.Fatal(err)
	}
	ticket := layout.StoredHash(h.fx.ticketHash())
	deadline := h.d.noteReceipt(ticket, h.fx.ticket.GetAcceptDeadlineMs(), layout.DispatchRecord{}, false)
	if err := h.d.lock(ctx); err != nil {
		t.Fatal(err)
	}
	defer h.d.unlock()
	rec, err := h.d.persistOffer(ctx, hrBuilderA, ticket, h.fx.ticket, h.fx.order.Order,
		offerEval{traw: traw, oraw: oraw, params: chainclient.DispatchParamsSnapshot{RecordDeadlineBlocks: dpRecordDeadline}}, deadline)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.leases.Acquire(ctx, layout.WorkerLease{TicketHash: ticket, TaskID: rec.TaskID, ModelID: rec.ModelID,
		ProfileVersion: rec.ProfileVersion, Builder: hrBuilderA, ExpiryHeight: rec.ClaimFromHeight}); err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	image := &taskv1.TaskOrderV3{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, GenerationParams: &taskv1.GenerationParamsV1{MaxOutputTokens: 420}}
	started, err := h.d.startOfferInputCheck(ctx, h.a, rec, h.fx.ticket, image, 3, h.diff.f.registration)
	if err != nil || !started {
		t.Fatalf("check started %v: %v", started, err)
	}
	return rec
}

// sent returns the messages enqueued to the Builder, by wire name.
func (h *offerInputHarness) sent() []string {
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	var names []string
	for _, p := range h.a.sent {
		names = append(names, dispatchwire.Name(p.Message))
	}
	return names
}

func (h *offerInputHarness) message(i int) any {
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	return h.a.sent[i].Message
}

// deliver hands the Builder's signed chunks of input to the Worker.
func (h *offerInputHarness) deliver(t *testing.T, input []byte) {
	t.Helper()
	half := len(input) / 2
	for i, part := range [][]byte{input[:half], input[half:]} {
		if err := h.d.HandleInputResponse(context.Background(), hrBuilderA, h.fx.inputResponse(uint32(i), 2, part)); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
}

// answered waits for the check to finish its answer and returns the record.
func (h *offerInputHarness) answered(t *testing.T) layout.DispatchRecord {
	t.Helper()
	ticket := layout.StoredHash(h.fx.ticketHash())
	for i := 0; i < 400; i++ {
		h.d.offerMu.Lock()
		_, pending := h.d.offerChecks[ticket]
		h.d.offerMu.Unlock()
		if !pending {
			return h.record(t)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the offer was not answered")
	return layout.DispatchRecord{}
}

func (h *offerInputHarness) leaseHeld(t *testing.T) bool {
	t.Helper()
	free, ok := h.leases.FreeSlots()
	if !ok {
		t.Fatal("free slots unknown")
	}
	return free != h.capacity
}

// The Worker asks for the input before it answers: the request is the signed
// DispatchInputRequestV1 of the ticket with 32 zero bytes for the accept
// digest. An input this node's rules and its step checker accept is accepted,
// and the bytes read are the input the inference starts with: no second read.
func TestOfferStageCheckAcceptsAGoodInputAndKeepsIt(t *testing.T) {
	h := newOfferInputHarness(t, nil)
	h.offered(t)
	if got := h.sent(); len(got) != 1 || got[0] != "nexus.v1.DispatchInputRequestV1" {
		t.Fatalf("sent = %v, want one input request", got)
	}
	request := h.message(0).(*nexusv1.DispatchInputRequestV1)
	th := h.fx.ticketHash()
	if !bytes.Equal(request.GetDispatchAcceptDigest(), make([]byte, 32)) || !bytes.Equal(request.GetDispatchTicketHash(), th[:]) ||
		request.GetMember().GetOperatorAddress() != hrCortex {
		t.Fatalf("request = %v", request)
	}
	sig := request.GetServiceSignature()
	request.ServiceSignature = nil
	cortexSigned(t, request, sig)

	h.deliver(t, h.fx.input)
	rec := h.answered(t)
	if rec.State != layout.DispatchAccepted || !rec.InputCommitted {
		t.Fatalf("record = %s committed %v, want accepted with the input committed", rec.State, rec.InputCommitted)
	}
	if got := h.sent(); strings.Join(got, ",") != "nexus.v1.DispatchInputRequestV1,task.v1.DispatchAcceptV1" {
		t.Fatalf("sent = %v, want the read then the accept, and no second input request", got)
	}
	if n := len(h.infer.starts()); n != 1 {
		t.Fatalf("inference starts = %d", n)
	}
	if h.diff.service.assembled != 1 {
		t.Fatalf("the step checker was asked %d times", h.diff.service.assembled)
	}
}

// The Builder's input rules and this node's disagree: the input passes the
// Go rules the Builder runs, but this node's step checker refuses it. The
// node refuses INVALID_TICKET before it accepts anything, the lease goes back
// and nothing runs: no timeout can be charged to it.
func TestOfferStageCheckRefusesWhatTheStepCheckerRefuses(t *testing.T) {
	h := newOfferInputHarness(t, nil)
	h.diff.service.assembleReason = "reference_png: Pillow cannot load the image"
	h.offered(t)
	h.deliver(t, h.fx.input)
	rec := h.answered(t)
	if rec.State != layout.DispatchRejected || rec.RejectReason != int32(reasonInvalid) || rec.RejectClass != classDiffusionInputRefused ||
		!strings.Contains(rec.StateReason, "reference_png") {
		t.Fatalf("record = %s reason %d class %q (%s)", rec.State, rec.RejectReason, rec.RejectClass, rec.StateReason)
	}
	if got := h.sent(); strings.Join(got, ",") != "nexus.v1.DispatchInputRequestV1,task.v1.DispatchRejectV1" {
		t.Fatalf("sent = %v", got)
	}
	reject := h.message(1).(*taskv1.DispatchRejectV1)
	if reject.GetRejectReason() != taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INVALID_TICKET {
		t.Fatalf("reject reason = %s", reject.GetRejectReason())
	}
	if h.leaseHeld(t) || len(h.infer.starts()) != 0 {
		t.Fatal("a refused offer kept its lease or started")
	}
}

// An input this node's own rules refuse is refused without asking the
// service; bytes the Builder serves that are not the order's input are
// refused too.
func TestOfferStageCheckRefusesBadInputAndWrongBytes(t *testing.T) {
	h := newOfferInputHarness(t, []byte(`{"prompt":"a cat"}`))
	h.offered(t)
	h.deliver(t, h.fx.input)
	if rec := h.answered(t); rec.State != layout.DispatchRejected || rec.RejectClass != classDiffusionInputRefused {
		t.Fatalf("record = %s class %q", rec.State, rec.RejectClass)
	}
	if h.diff.service.assembled != 0 {
		t.Fatal("the service was asked about an input this node refuses itself")
	}

	h = newOfferInputHarness(t, nil)
	h.offered(t)
	wrong := bytes.Repeat([]byte{'x'}, len(h.fx.input))
	h.deliver(t, wrong)
	if rec := h.answered(t); rec.State != layout.DispatchRejected || !strings.Contains(rec.StateReason, "does not match") {
		t.Fatalf("record = %s (%s)", rec.State, rec.StateReason)
	}
}

// The check never costs the order its answer: when the service cannot answer,
// or the input is not in before the timer, the offer is accepted as before
// and the input is requested after the accept.
func TestOfferStageCheckFallsBackToAccepting(t *testing.T) {
	h := newOfferInputHarness(t, nil)
	h.diff.service.assembleDown = true
	h.offered(t)
	h.deliver(t, h.fx.input)
	if rec := h.answered(t); rec.State != layout.DispatchAccepted || !rec.InputCommitted {
		t.Fatalf("service down: record = %s committed %v", rec.State, rec.InputCommitted)
	}

	h = newOfferInputHarness(t, nil)
	h.offered(t)
	h.mu.Lock()
	fire := h.timer
	h.mu.Unlock()
	fire()
	rec := h.answered(t)
	if rec.State != layout.DispatchAccepted || rec.InputCommitted {
		t.Fatalf("no input: record = %s committed %v", rec.State, rec.InputCommitted)
	}
	if got := h.sent(); strings.Join(got, ",") != "nexus.v1.DispatchInputRequestV1,task.v1.DispatchAcceptV1,nexus.v1.DispatchInputRequestV1" {
		t.Fatalf("sent = %v, want the read, the accept and the accepted path's input request", got)
	}
	// A chunk of the abandoned read that comes late changes nothing.
	h.deliver(t, h.fx.input)
	if n := len(h.infer.starts()); n != 1 {
		t.Fatalf("inference starts = %d", n)
	}
}

// The check is not run when the operator turned it off or the window is too
// short: the offer is accepted at once.
func TestOfferStageCheckSkipped(t *testing.T) {
	h := newOfferInputHarness(t, nil)
	h.d.cfg.OfferInputCheckOff = true
	image := &taskv1.TaskOrderV3{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, GenerationParams: &taskv1.GenerationParamsV1{MaxOutputTokens: 420}}
	if started, err := h.d.startOfferInputCheck(context.Background(), h.a, h.record0(t), h.fx.ticket, image, 3, h.diff.f.registration); started || err != nil {
		t.Fatalf("check off: started %v %v", started, err)
	}
	h = newOfferInputHarness(t, nil)
	h.now = time.UnixMilli(int64(h.fx.ticket.GetAcceptDeadlineMs()) - 400)
	if started, err := h.d.startOfferInputCheck(context.Background(), h.a, h.record0(t), h.fx.ticket, image, 3, h.diff.f.registration); started || err != nil {
		t.Fatalf("short window: started %v %v", started, err)
	}
	if n := len(h.sent()); n != 0 {
		t.Fatalf("%d messages sent", n)
	}
}

// record0 is the record the offer would have, unsaved.
func (h *offerInputHarness) record0(t *testing.T) layout.DispatchRecord {
	t.Helper()
	rec := layout.DispatchRecord{TicketHash: layout.StoredHash(h.fx.ticketHash()), Builder: hrBuilderA,
		AcceptDeadlineUnixMs: int64(h.fx.ticket.GetAcceptDeadlineMs()), InputSizeBytes: uint64(len(h.fx.input))}
	copy(rec.TaskID[:], h.fx.ticket.GetTaskId())
	copy(rec.InputHash[:], h.fx.ticket.GetInputHash())
	return rec
}

// The offer-stage request this node signs projects and digests as wire's
// published vector (task/dispatch_offer_input_read_v1.json, request
// offer_stage_input_request): the accepted-path input request with a ZERO32
// accept digest.
func TestOfferStageRequestMatchesTheWireVector(t *testing.T) {
	const (
		protobufHex = "0a2014bc7aeea995cfb037517220d0e981df255def7318b07ac0cba6ad82e3ac7ccf12206c0361e96e048f4d3c0658781abd9c82f4d1f8acd1490940f5896469daebefa61a570a2068f89adb3e96f536e4f34e8d2145381c18ffe6841d5c7a90fe372a194bed070a10011801222f747275656f70656e3172666a7a3772337538743635746561766835757471756a336b7776736a39383370336a636c7a20012a404110fba3d7d6ec22bd7494ee0b0c937f2d83ce020939ed39b9a8c7e642389f8301a92175aa4ba4b486537479be05cf75b10b62876d0c4864695902fcf7033b3932200000000000000000000000000000000000000000000000000000000000000000"
		digestHex   = "bcb31f61e637563e6cc020be7d69dd3e888c8efdf1d0738fe1c3255a3895e102"
	)
	m := &nexusv1.DispatchInputRequestV1{}
	if err := proto.Unmarshal(dpHex(t, protobufHex), m); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.GetDispatchAcceptDigest(), offerStageAcceptDigest[:]) {
		t.Fatal("the vector's accept digest is not ZERO32")
	}
	d, err := dispatchwire.Digest(m)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(d[:]) != digestHex {
		t.Fatalf("digest = %x, want %s", d, digestHex)
	}
}
