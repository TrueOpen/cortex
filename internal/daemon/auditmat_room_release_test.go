package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/TrueOpen/wire/auditmaterial"
	"google.golang.org/protobuf/proto"
)

// hookedRoom is the room of a real key directory; reserved, when set, runs
// after each reservation (a test uses it to let the accept window pass).
type hookedRoom struct {
	*AuditMaterialRoom
	reserved func()
}

func (r *hookedRoom) Reserve(taskID layout.StoredHash, n int64, expires uint64) error {
	err := r.AuditMaterialRoom.Reserve(taskID, n, expires)
	if err == nil && r.reserved != nil {
		r.reserved()
	}
	return err
}

func openRoomKeys(t *testing.T, dir string, maxBytes int64) *auditmat.KeyStore {
	t.Helper()
	keys, err := auditmat.OpenKeyStoreWithLimits(dir, true, auditmat.Limits{MaxBytes: maxBytes, MaxTasks: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// attachRoom gives the harness's Dispatcher a key directory to hold room in.
func attachRoom(t *testing.T, x *dispatchHarness, maxBytes int64) (*auditmat.KeyStore, *hookedRoom) {
	t.Helper()
	keys := openRoomKeys(t, t.TempDir(), maxBytes)
	room := &hookedRoom{AuditMaterialRoom: &AuditMaterialRoom{}}
	room.Bind(keys)
	x.d.cfg.AuditMaterial, x.d.cfg.MaterialRoom, x.d.cfg.MaterialReservationGraceBlocks = true, room, 1000
	return keys, room
}

func wantRoom(t *testing.T, keys *auditmat.KeyStore, reservations int, when string) {
	t.Helper()
	u := keys.Usage()
	if u.Reservations != reservations || (reservations == 0 && u.Reserved != 0) {
		t.Fatalf("%s: %d reservations of %d bytes, want %d", when, u.Reservations, u.Reserved, reservations)
	}
}

// takenOrder brings the n-th of a run of orders, each its own task, to the
// point where HandleOffer answers it: persisted, leased, its room reserved.
// Every order needs its own Builder VRF proof to pass check 1, so the checks
// before that are left out here.
func (x *dispatchHarness) takenOrder(t *testing.T, n byte, bytes int64) (layout.DispatchRecord, *taskv1.DispatchTicketV1) {
	t.Helper()
	ctx := context.Background()
	tk := proto.Clone(x.fx.ticket).(*taskv1.DispatchTicketV1)
	tk.TaskId, tk.TaskHash = repeated(0xa0, n), repeated(0xb0, n)
	tk.OrderSequence += uint64(n)
	tk.AcceptDeadlineMs = uint64(x.now.Add(2 * time.Second).UnixMilli())
	digest, err := dispatchwire.Digest(tk)
	if err != nil {
		t.Fatal(err)
	}
	ticket := layout.StoredHash(digest)
	traw, err := dispatchwire.Raw(tk)
	if err != nil {
		t.Fatal(err)
	}
	oraw, err := dispatchwire.Raw(x.fx.order)
	if err != nil {
		t.Fatal(err)
	}
	deadline := x.d.noteReceipt(ticket, tk.AcceptDeadlineMs, layout.DispatchRecord{}, false)
	rec, err := x.d.persistOffer(ctx, hrBuilderA, ticket, tk, x.fx.order.Order,
		offerEval{traw: traw, oraw: oraw, params: chainclient.DispatchParamsSnapshot{RecordDeadlineBlocks: dpRecordDeadline}}, deadline)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := x.leases.Acquire(ctx, layout.WorkerLease{TicketHash: ticket, TaskID: rec.TaskID, ModelID: rec.ModelID,
		ProfileVersion: rec.ProfileVersion, Builder: hrBuilderA, ExpiryHeight: rec.ClaimFromHeight}); err != nil || !ok {
		t.Fatalf("lease of order %d: %v %v", n, ok, err)
	}
	if x.d.cfg.MaterialRoom != nil {
		if err := x.d.cfg.MaterialRoom.Reserve(rec.TaskID, bytes, 9000); err != nil {
			t.Fatalf("room of order %d: %v", n, err)
		}
	}
	return rec, tk
}

func repeated(kind, n byte) []byte { return append([]byte{kind}, bytes.Repeat([]byte{n}, 31)...) }

// The accept window passes between the reservation and the signature: nothing
// is answered, the Builder gives the order to another node, and the room goes
// back with the lease.
func TestRoomGoesBackWhenTheAcceptIsTooLate(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	keys, room := attachRoom(t, x, 1<<30)
	room.reserved = func() {
		wantRoom(t, keys, 1, "at the reservation")
		x.now = x.now.Add(3 * time.Second)
	}
	if err := x.handle(context.Background()); !errors.Is(err, ErrOfferDropped) {
		t.Fatalf("err = %v, want dropped", err)
	}
	wantRoom(t, keys, 0, "after the drop")
	if x.leaseCount(t) != 0 {
		t.Fatal("the lease of a dropped offer is kept")
	}
}

// Image orders abandoned one after another never add up to the admission
// brake: with the default 4 GiB directory the thirteenth used to stop the
// node. It still takes the next order.
func TestAbandonedOrdersInARowDoNotStopTheNode(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	keys, _ := attachRoom(t, x, 4<<30)
	for n := byte(1); n <= 40; n++ {
		rec, tk := x.takenOrder(t, n, auditMaterialEnvelopeCap)
		wantRoom(t, keys, 1, "taken")
		x.now = x.now.Add(3 * time.Second)
		if err := x.d.accept(ctx, x.a, rec, tk, 3); !errors.Is(err, ErrOfferDropped) {
			t.Fatalf("order %d: err = %v, want dropped", n, err)
		}
		wantRoom(t, keys, 0, "abandoned")
		if keys.AdmissionBrakeActive() {
			t.Fatalf("the node stopped taking orders after %d abandoned ones", n)
		}
	}
	x.now = time.UnixMilli(10_000_000)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := x.record(t); rec.State != layout.DispatchAccepted {
		t.Fatalf("the order after them is %s (%s)", rec.State, rec.StateReason)
	}
	wantRoom(t, keys, 1, "with one order accepted")
}

// The offer-stage input check refuses the order after its room was reserved.
func TestRoomGoesBackWithARejectAfterTheReservation(t *testing.T) {
	h := newOfferInputHarness(t, []byte(`{"prompt":"a cat"}`))
	keys, room := attachRoom(t, h.dispatchHarness, 4<<30)
	rec := h.offered(t)
	if err := room.Reserve(rec.TaskID, auditMaterialEnvelopeCap, 9000); err != nil {
		t.Fatal(err)
	}
	h.deliver(t, h.fx.input)
	if rec := h.answered(t); rec.State != layout.DispatchRejected {
		t.Fatalf("record = %s", rec.State)
	}
	wantRoom(t, keys, 0, "after the reject")
}

func TestRoomGoesBackWithARevoke(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	keys, _ := attachRoom(t, x, 1<<30)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "accepted")
	rv := dpRevoke(t, x, nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF)
	for i := 0; i < 2; i++ { // a redelivered revoke changes nothing
		if err := x.d.HandleRevoke(ctx, hrBuilderA, rv); err != nil {
			t.Fatal(err)
		}
		wantRoom(t, keys, 0, "revoked")
	}
}

func TestRoomGoesBackWhenTheAcceptWasNeverSent(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	keys, _ := attachRoom(t, x, 1<<30)
	x.a.markUnsent(1)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "before the accept deadline")
	x.now = x.now.Add(2500 * time.Millisecond)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := x.record(t); rec.State != layout.DispatchAcceptUnsent {
		t.Fatalf("record = %s", rec.State)
	}
	wantRoom(t, keys, 0, "accept never sent")
}

// An attempt that failed after the reservation (the signer is down) keeps the
// lease and the room for the redelivery, until the accept deadline passes.
func TestRoomGoesBackWithTheLeaseOfAnUnansweredOffer(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	keys, _ := attachRoom(t, x, 1<<30)
	x.setSignErr(errors.New("signer down"))
	if err := x.handle(ctx); !builderclient.IsRetryable(err) {
		t.Fatalf("err = %v, want retryable", err)
	}
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "the redelivery may still be answered")
	x.now = x.now.Add(3 * time.Second)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 0, "past the deadline")
}

// A new round of the order replaces the old ticket. Both name one task: the
// old ticket's end must not take the room the new one holds.
func TestANewRoundKeepsTheTasksRoom(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 1, nil)
	keys, _ := attachRoom(t, x, 1<<30)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	old := x.record(t)
	x.nextOffer(2)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "the new round accepted")
	x.d.releaseMaterialRoom(ctx, old.TaskID, false)
	wantRoom(t, keys, 1, "the old round's release repeated")
}

func TestRoomGoesBackWhenTheOrderIsNotRecorded(t *testing.T) {
	x, _ := claimHarness(t)
	keys, _ := attachRoom(t, x, 1<<30)
	rec := x.committed(t)
	x.atHeight(t, rec.ClaimFromHeight-1)
	wantRoom(t, keys, 1, "before D_ticket")
	x.atHeight(t, rec.ClaimFromHeight)
	wantRoom(t, keys, 0, "not recorded by D_ticket")
}

// The inference fails for good, before and after the chain recorded the
// ticket; a failure with retries left keeps the room.
func TestRoomGoesBackWhenTheInferenceFails(t *testing.T) {
	for _, recorded := range []bool{false, true} {
		t.Run(fmt.Sprintf("recorded=%v", recorded), func(t *testing.T) {
			ctx := context.Background()
			x, r, rec, hash, task := acceptedInfer(t, 1)
			keys, room := attachRoom(t, x, 1<<30)
			if err := room.Reserve(rec.TaskID, 1<<20, 9000); err != nil {
				t.Fatal(err)
			}
			if recorded {
				x.recordLands(t)
			}
			x.d.releaseMaterialRoom(ctx, rec.TaskID, false)
			wantRoom(t, keys, 1, "while the inference runs")
			engineRefuses(t, r, hash, task)
			wantRoom(t, keys, 0, "after the failure")
			if !recorded {
				x.recordLands(t)
				wantRoom(t, keys, 0, "the late record")
			}
		})
	}
}

// The output was made (the room is already narrowed to its size) and its
// upload fails until the retries run out: no receipt is signed.
func TestRoomGoesBackWhenTheUploadFails(t *testing.T) {
	ctx := context.Background()
	x, r, hash, task := leasedInfer(t, 1, TaskRunnerConfig{MaxRetryAttempts: 2})
	keys, room := attachRoom(t, x, 4<<30)
	rec := x.record(t)
	if err := room.Reserve(rec.TaskID, auditMaterialEnvelopeCap, 9000); err != nil {
		t.Fatal(err)
	}
	room.Resize([32]byte(rec.TaskID), 5<<20)
	fail := taskOutcome{role: "infer", hash: hash, ticket: task.DispatchTicketHash, infer: task, err: errors.New("deliver output: connection reset"), finishedAt: time.Now().UTC()}
	if err := r.applyOutcome(ctx, fail); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "with a retry left")
	if err := r.applyOutcome(ctx, fail); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 0, "out of retries")
}

// The infer deadline passes on chain with nothing signed: the task ends.
func TestRoomGoesBackWhenTheTaskEndsWithoutAReceipt(t *testing.T) {
	ctx := context.Background()
	x, _, _, _ := leasedInfer(t, 1, TaskRunnerConfig{})
	keys, room := attachRoom(t, x, 1<<30)
	rec := x.record(t)
	if err := room.Reserve(rec.TaskID, 1<<20, 9000); err != nil {
		t.Fatal(err)
	}
	if err := x.d.ReleaseTaskLease(ctx, rec.TaskID); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 0, "ended")
}

// An order whose receipt is signed may be sampled until its reservation
// expires: no release and no sweep gives its room back before that.
func TestRoomOfASignedReceiptStaysUntilItExpires(t *testing.T) {
	ctx := context.Background()
	x, _, _, _ := leasedInfer(t, 1, TaskRunnerConfig{})
	keys, room := attachRoom(t, x, 1<<30)
	rec := x.record(t)
	if err := room.Reserve(rec.TaskID, 8<<20, 9000); err != nil {
		t.Fatal(err)
	}
	receipt, _ := json.Marshal(builderclient.SignedInferReceipt{GeneratedTokenCount: 3})
	if _, err := layout.UpdateDispatch(ctx, x.st, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.Receipt = receipt
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := x.d.ReleaseTaskLease(ctx, rec.TaskID); err != nil {
		t.Fatal(err)
	}
	x.d.releaseMaterialRoom(ctx, rec.TaskID, true)
	x.now = x.now.Add(time.Hour)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 1, "receipt signed")
	if n, err := keys.ExpireReservations(9001); err != nil || n != 1 {
		t.Fatalf("expired %d, %v", n, err)
	}
}

// Room once taken by written material is accounted as material: releasing the
// task, however often, frees none of it.
func TestReleasingRoomNeverFreesWrittenMaterial(t *testing.T) {
	keys := openRoomKeys(t, t.TempDir(), 1<<20)
	room := &AuditMaterialRoom{}
	room.Bind(keys)
	task, other := [32]byte{1}, [32]byte{2}
	for _, id := range [][32]byte{task, other} {
		if err := keys.Reserve(id, 400<<10, 9000); err != nil {
			t.Fatal(err)
		}
	}
	k, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.PreparePhase("c", task, "upload", k, bytes.Repeat([]byte{7}, 300<<10)); err != nil {
		t.Fatal(err)
	}
	before := keys.Usage()
	if before.Bytes < 300<<10 || before.Reservations != 1 {
		t.Fatalf("setup: %+v", before)
	}
	for range 3 {
		if released, err := room.Release(layout.StoredHash(task)); err != nil || released {
			t.Fatalf("released %v, %v: the material took this reservation", released, err)
		}
	}
	if after := keys.Usage(); after != before {
		t.Fatalf("usage %+v, want %+v", after, before)
	}
	for i, want := range []bool{true, false} { // the second release is a no-op
		if released, err := room.Release(layout.StoredHash(other)); err != nil || released != want {
			t.Fatalf("release %d: %v, %v", i, released, err)
		}
	}
	if after := keys.Usage(); after.Bytes != before.Bytes || after.Reserved != 0 || after.Reservations != 0 {
		t.Fatalf("usage %+v", after)
	}
}

// Reservations are kept across a restart. The first sweep of the new process
// returns those no ticket needs, whether a stop came between a ticket's end
// and its release or an earlier build never released them; it keeps those of
// tickets in progress and of tasks it knows nothing about.
func TestRoomLeftBeforeARestartGoesBackOnTheFirstSweep(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 4, nil) // no key directory yet: nothing is released
	dir := t.TempDir()
	var left []layout.StoredHash
	for n := byte(1); n <= 3; n++ { // three orders dropped, their room never returned
		rec, tk := x.takenOrder(t, n, 0)
		x.now = x.now.Add(3 * time.Second)
		if err := x.d.accept(ctx, x.a, rec, tk, 3); !errors.Is(err, ErrOfferDropped) {
			t.Fatal(err)
		}
		left = append(left, rec.TaskID)
	}
	x.now = time.UnixMilli(10_000_000)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	working, unknown := x.record(t).TaskID, layout.StoredHash{0xee}
	before := openRoomKeys(t, dir, 4<<30)
	for _, id := range append(left, working, unknown) {
		if err := before.Reserve([32]byte(id), auditMaterialEnvelopeCap, 9000); err != nil {
			t.Fatal(err)
		}
	}

	x.open()
	room := &AuditMaterialRoom{}
	x.d.cfg.AuditMaterial, x.d.cfg.MaterialRoom = true, room
	if err := x.d.Sweep(ctx); err != nil { // the key directory opens after the dispatch plane
		t.Fatal(err)
	}
	keys := openRoomKeys(t, dir, 4<<30)
	wantRoom(t, keys, 5, "read back at the start")
	room.Bind(keys)
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	wantRoom(t, keys, 2, "after the first sweep")
	for _, id := range keys.Reserved() {
		if id != [32]byte(working) && id != [32]byte(unknown) {
			t.Fatalf("reservation of %x kept", id)
		}
	}
}

// ReleaseTaskLease runs without the work lock: while an offer of the same task
// is being taken, a release must never remove the room just reserved for it.
func TestAReleaseNeverTakesTheRoomOfAnOfferBeingTaken(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 1, nil)
	keys, _ := attachRoom(t, x, 1<<30)
	var task layout.StoredHash
	copy(task[:], x.fx.ticket.TaskId)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					x.d.releaseMaterialRoom(ctx, task, true)
				}
			}
		}()
	}
	for round := uint32(2); round < 40; round++ {
		err := x.handle(ctx)
		reservations := keys.Usage().Reservations
		if err != nil || reservations != 1 {
			close(stop)
			wg.Wait()
			t.Fatalf("round %d: %d reservations, err %v", round, reservations, err)
		}
		x.nextOffer(round)
	}
	close(stop)
	wg.Wait()
}
