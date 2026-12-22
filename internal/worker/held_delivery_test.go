package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
)

func heldTestDelivery(size int) DiffusionDelivery {
	return DiffusionDelivery{File: bytes.Repeat([]byte{0x42}, size), MediaType: "image/png",
		FilePath: [][32]byte{{1}, {2}}, OpeningSizeBytes: 64}
}

// The bound is in bytes; a delivery that does not fit is not held; a new
// ticket replaces the task's old delivery; Drop and Retain give the bytes
// back; the held copy does not alias the caller's buffer.
func TestHeldDeliveriesBoundAndLifecycle(t *testing.T) {
	one := heldDeliverySize(heldTestDelivery(1000))
	h := NewHeldDeliveries(2 * one)
	t1, t2 := codec.Hash{1}, codec.Hash{2}

	d := heldTestDelivery(1000)
	if !h.Hold("a", t1, d) || !h.Hold("b", t1, heldTestDelivery(1000)) {
		t.Fatal("two deliveries within the bound were not held")
	}
	if h.Hold("c", t1, heldTestDelivery(1000)) {
		t.Fatal("a delivery over the bound was held")
	}
	if !h.Hold("a", t1, d) {
		t.Fatal("holding the same ticket again must report held")
	}
	d.File[0] = 0x00
	got, ok := h.Load("a", t1)
	if !ok || got.File[0] != 0x42 {
		t.Fatal("the held delivery aliases the caller's buffer")
	}
	if _, ok := h.Load("a", t2); ok {
		t.Fatal("a delivery was loaded under another ticket")
	}
	// A new round of the task replaces the old delivery.
	if !h.Hold("a", t2, heldTestDelivery(1000)) || h.Holds("a", t1) || !h.Holds("a", t2) {
		t.Fatal("a new ticket did not replace the task's delivery")
	}
	h.Drop("b")
	if !h.Hold("c", t1, heldTestDelivery(1000)) {
		t.Fatal("Drop did not give the bytes back")
	}
	if n := h.Retain(func(taskID string, _ codec.Hash) bool { return taskID == "c" }); n != 1 {
		t.Fatalf("Retain dropped %d, want 1", n)
	}
	count, used, limit := h.Usage()
	if count != 1 || used != one || limit != 2*one {
		t.Fatalf("usage = %d, %d, %d", count, used, limit)
	}
	var nilHeld *HeldDeliveries
	if nilHeld.Hold("x", t1, d) || nilHeld.Holds("x", t1) {
		t.Fatal("a nil HeldDeliveries holds something")
	}
	nilHeld.Drop("x")
	if NewHeldDeliveries(0).Hold("x", t1, d) {
		t.Fatal("a zero bound held a delivery")
	}
}

// The attempt that waits for the record holds the delivery; the re-entry
// after the record uses it and never asks the step checker again.
func TestHeldDeliveryReentryDoesNotAskTheStepChecker(t *testing.T) {
	h := newDiffusionHarness(t)
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	h.worker.cfg.Dispatch = gate
	h.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("first attempt: %v", err)
	}
	if !h.worker.cfg.HeldDeliveries.Holds(finalizedTask().TaskID, h.worker.cfg.DispatchTicketHash) {
		t.Fatal("the generated delivery is not held")
	}
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}
	gate.mu.Unlock()
	// The re-entry runs without a model slot: it must find the delivery.
	h.worker.cfg.RequireHeldDelivery = true
	res, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if err != nil {
		t.Fatalf("re-entry: %v", err)
	}
	if n := len(h.generator.tasks); n != 1 {
		t.Fatalf("the step checker was asked %d times, want 1", n)
	}
	if res.TaskDataReceipt.ExpiryHeight != 360 || len(h.taskData.uploads) == 0 {
		t.Fatalf("receipt expiry %d, uploads %d", res.TaskDataReceipt.ExpiryHeight, len(h.taskData.uploads))
	}
}

// An attempt without a model slot that finds no held delivery stops before
// the step checker.
func TestRequireHeldDeliveryNeverCallsTheStepChecker(t *testing.T) {
	h := newDiffusionHarness(t)
	h.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
	h.worker.cfg.RequireHeldDelivery = true
	_, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if !errors.Is(err, ErrHeldDeliveryGone) {
		t.Fatalf("err = %v, want ErrHeldDeliveryGone", err)
	}
	if n := len(h.generator.tasks); n != 0 {
		t.Fatalf("the step checker was asked %d times", n)
	}
	// The same without HeldDeliveries at all.
	h.worker.cfg.HeldDeliveries = nil
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); !errors.Is(err, ErrHeldDeliveryGone) {
		t.Fatalf("err = %v, want ErrHeldDeliveryGone", err)
	}
	if n := len(h.generator.tasks); n != 0 {
		t.Fatalf("the step checker was asked %d times", n)
	}
}

// Without the inline relay, the order is delivered once the dispatch Builder
// confirmed the upload; a group that reaches its floor without the dispatch
// Builder does not count as delivered.
func TestOnDeliveredFollowsTheDispatchBuilderUpload(t *testing.T) {
	h := newDiffusionHarness(t)
	var delivered atomic.Int32
	h.worker.cfg.OnDelivered = func() { delivered.Add(1) }
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); err != nil {
		t.Fatal(err)
	}
	if delivered.Load() == 0 {
		t.Fatal("a confirmed upload to the dispatch Builder was not reported")
	}

	h = newDiffusionHarness(t)
	delivered.Store(0)
	h.worker.cfg.OnDelivered = func() { delivered.Add(1) }
	h.taskData.failing[h.builders[1].Endpoint] = errors.New("dispatch Builder down")
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); err != nil {
		t.Fatalf("two of three Builders confirmed, the floor is reached: %v", err)
	}
	if delivered.Load() != 0 {
		t.Fatal("the order was reported delivered while the dispatch Builder refused the upload")
	}
}

// With the inline relay, the order is delivered when the relay accepts it,
// before the record; a refused relay reports nothing.
func TestOnDeliveredFollowsTheInlineRelay(t *testing.T) {
	file := bytes.Repeat([]byte{0x61}, 2048)
	for _, tc := range []struct {
		name   string
		relay  error
		expect int32
	}{{"accepted", nil, 1}, {"refused", errors.New("HTTP 401 invalid worker inline media service signature"), 0}} {
		t.Run(tc.name, func(t *testing.T) {
			dh, rec := inlineHarness(t, file, "image/png", 5)
			rec.inlineErr = tc.relay
			dh.worker.cfg.Dispatch = &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
			dh.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
			var delivered atomic.Int32
			dh.worker.cfg.OnDelivered = func() {
				if !dh.worker.cfg.HeldDeliveries.Holds(finalizedTask().TaskID, dh.worker.cfg.DispatchTicketHash) {
					t.Error("delivered reported before the delivery was held")
				}
				delivered.Add(1)
			}
			if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
				t.Fatalf("first attempt: %v", err)
			}
			dh.worker.inlineDeliveries.Wait()
			if got := delivered.Load(); got != tc.expect {
				t.Fatalf("delivered reported %d times, want %d", got, tc.expect)
			}
		})
	}
}

// A released delivery leaves a note on disk without its file; another
// HeldDeliveries over the same directory (a restart) finds it, restores the
// delivery only from the file the note names, and drops the note with the
// task. Torn notes and leftovers are removed when the directory is opened.
func TestReleaseNotesSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	taskID := strings.Repeat("ab", 32)
	t1, t2 := codec.Hash{1}, codec.Hash{2}
	d := heldTestDelivery(1000)
	d.AnchorRoot, d.OpeningHash, d.MeasuredAudioDurationMS = [32]byte{7}, [32]byte{8}, 4321

	h, err := OpenHeldDeliveries(1<<20, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.MarkReleased(taskID, t1); err == nil {
		t.Fatal("a delivery that is not held was noted released")
	}
	if !h.Hold(taskID, t1, d) {
		t.Fatal("not held")
	}
	if err := h.MarkReleased(taskID, t1); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("%d files in the note directory, want 1", len(entries))
	}
	raw, _ := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if bytes.Contains(raw, d.File) || len(raw) > 2048 {
		t.Fatalf("the release note carries the file (%d bytes)", len(raw))
	}
	// Leftovers of a crash: a temporary file and a torn note.
	_ = os.WriteFile(filepath.Join(dir, "."+taskID+".123.tmp"), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, strings.Repeat("cd", 32)+releaseNoteSuffix), []byte("{\"task_id\":"), 0o600)

	restarted, err := OpenHeldDeliveries(1<<20, dir)
	if err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d files after the restart, want only the note", len(entries))
	}
	if restarted.Holds(taskID, t1) || !restarted.Released(taskID, t1) || restarted.Released(taskID, t2) {
		t.Fatal("after a restart the delivery must be released and not held, under its own ticket only")
	}
	if _, err := restarted.Restore(taskID, t2, d.File); !errors.Is(err, ErrHeldDeliveryGone) {
		t.Fatalf("restore under another ticket: %v", err)
	}
	other := append([]byte(nil), d.File...)
	other[0] ^= 1
	if _, err := restarted.Restore(taskID, t1, other); err == nil {
		t.Fatal("a file that is not the released one was restored")
	}
	if restarted.Released(taskID, t1) {
		t.Fatal("a note whose file did not match is still there")
	}

	// Noted again (by a fresh process), restored with the right file: the
	// same delivery, held again.
	h, _ = OpenHeldDeliveries(1<<20, dir)
	if !h.Hold(taskID, t1, d) || h.MarkReleased(taskID, t1) != nil {
		t.Fatal("hold and note again")
	}
	restarted, _ = OpenHeldDeliveries(1<<20, dir)
	got, err := restarted.Restore(taskID, t1, append([]byte(nil), d.File...))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, d) {
		t.Fatalf("restored %+v, want %+v", got, d)
	}
	if !restarted.Holds(taskID, t1) {
		t.Fatal("the restored delivery is not held")
	}
	// The runner's sweep drops a note whose task is gone; Drop drops it too.
	if n := restarted.Retain(func(string, codec.Hash) bool { return false }); n != 1 {
		t.Fatalf("Retain dropped %d, want 1", n)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 || restarted.Released(taskID, t1) {
		t.Fatal("Retain left the note")
	}
	if !restarted.Hold(taskID, t1, d) || restarted.MarkReleased(taskID, t1) != nil {
		t.Fatal("hold and note again")
	}
	restarted.Drop(taskID)
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("Drop left the note")
	}
	// A new ticket of the task drops the old ticket's note.
	if !restarted.Hold(taskID, t1, d) || restarted.MarkReleased(taskID, t1) != nil || !restarted.Hold(taskID, t2, d) {
		t.Fatal("hold, note, hold under a new ticket")
	}
	if restarted.Released(taskID, t1) {
		t.Fatal("the old ticket's note survived a new ticket")
	}
	// Without a directory nothing is noted and nothing fails.
	mem := NewHeldDeliveries(1 << 20)
	mem.Hold(taskID, t1, d)
	if err := mem.MarkReleased(taskID, t1); err != nil || mem.Released(taskID, t1) {
		t.Fatalf("memory-only MarkReleased = %v, released %v", err, mem.Released(taskID, t1))
	}
}

// storedFileGenerator is a step checker that also reads a committed file back
// (DiffusionFileReader).
type storedFileGenerator struct {
	*fakeDiffusionGenerator
	file  []byte
	err   error
	reads atomic.Int32
	// errs, when set, answers the reads in order before err.
	errs []error
}

func (g *storedFileGenerator) ReadDiffusionFile(context.Context, string) ([]byte, error) {
	n := int(g.reads.Add(1))
	if n <= len(g.errs) && g.errs[n-1] != nil {
		return nil, g.errs[n-1]
	}
	return append([]byte(nil), g.file...), g.err
}

// After a restart, a task released at delivery re-enters without a model
// slot and without its delivery in memory: it reads the file back, never
// asks the step checker to generate, and its receipt is the one it would have
// signed from the held delivery.
func TestReleasedDeliveryReentryAfterARestartReadsTheFileBack(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readErr error
		file    func([]byte) []byte
		ok      bool
	}{
		{"read back", nil, func(f []byte) []byte { return f }, true},
		{"store has no such file", fmt.Errorf("%w: ivc service /v1/file: 404", ErrCommittedFileGone), func(f []byte) []byte { return f }, false},
		{"another file", nil, func(f []byte) []byte { return append([]byte("x"), f...) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDiffusionHarness(t)
			dir := t.TempDir()
			gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
			h.worker.cfg.Dispatch = gate
			held, err := OpenHeldDeliveries(1<<20, dir)
			if err != nil {
				t.Fatal(err)
			}
			h.worker.cfg.HeldDeliveries = held
			event, ticket := finalizedTask(), h.worker.cfg.DispatchTicketHash
			if _, err := h.worker.HandleDiffusionAssignment(context.Background(), event, h.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
				t.Fatalf("first attempt: %v", err)
			}
			if err := held.MarkReleased(event.TaskID, ticket); err != nil {
				t.Fatal(err)
			}

			// The restart: the held deliveries are gone, the note is not.
			if h.worker.cfg.HeldDeliveries, err = OpenHeldDeliveries(1<<20, dir); err != nil {
				t.Fatal(err)
			}
			h.worker.cfg.RequireHeldDelivery = true
			gate.mu.Lock()
			gate.state = DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}
			gate.mu.Unlock()
			reader := &storedFileGenerator{fakeDiffusionGenerator: h.generator, file: tc.file(h.delivery.File), err: tc.readErr}
			res, err := h.worker.HandleDiffusionAssignment(context.Background(), event, reader)
			if n := len(h.generator.tasks); n != 1 {
				t.Fatalf("the step checker was asked to generate %d times, want 1", n)
			}
			if reader.reads.Load() != 1 {
				t.Fatalf("the file was read back %d times, want 1", reader.reads.Load())
			}
			if !tc.ok {
				if !errors.Is(err, ErrHeldDeliveryGone) {
					t.Fatalf("err = %v, want ErrHeldDeliveryGone", err)
				}
				if h.worker.cfg.HeldDeliveries.Released(event.TaskID, ticket) {
					t.Fatal("an unusable note was kept: the next attempt would not take a slot")
				}
				return
			}
			if err != nil {
				t.Fatalf("re-entry: %v", err)
			}
			if res.Receipt.OutputHash != codec.HashBytes(h.delivery.File) || res.TaskDataReceipt.ExpiryHeight != 360 {
				t.Fatalf("receipt output %s expiry %d", res.Receipt.OutputHash, res.TaskDataReceipt.ExpiryHeight)
			}
			if !h.worker.cfg.HeldDeliveries.Holds(event.TaskID, ticket) {
				t.Fatal("the restored delivery is not held for the next re-entry")
			}
		})
	}
}

// The step checker's store is not up yet when the restarted node first reads
// a released task's file back (the box rebooted, ivc still loading; or the
// read is cancelled by a clean shutdown): the note survives, the attempt stops
// with ErrReleasedDeliveryUnreadable, and the next attempt, still without a
// model slot, reads the file back and finishes the task.
func TestReleasedDeliveryKeepsItsNoteWhileTheStoreIsUnreachable(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"connection refused", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}},
		{"read cancelled", context.Canceled},
		{"service unavailable", errors.New("ivc service /v1/file: 503 loading")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDiffusionHarness(t)
			dir := t.TempDir()
			gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
			h.worker.cfg.Dispatch = gate
			held, err := OpenHeldDeliveries(1<<20, dir)
			if err != nil {
				t.Fatal(err)
			}
			h.worker.cfg.HeldDeliveries = held
			event, ticket := finalizedTask(), h.worker.cfg.DispatchTicketHash
			if _, err := h.worker.HandleDiffusionAssignment(context.Background(), event, h.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
				t.Fatalf("first attempt: %v", err)
			}
			if err := held.MarkReleased(event.TaskID, ticket); err != nil {
				t.Fatal(err)
			}
			if h.worker.cfg.HeldDeliveries, err = OpenHeldDeliveries(1<<20, dir); err != nil {
				t.Fatal(err)
			}
			h.worker.cfg.RequireHeldDelivery = true
			gate.mu.Lock()
			gate.state = DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}
			gate.mu.Unlock()
			reader := &storedFileGenerator{fakeDiffusionGenerator: h.generator, file: h.delivery.File, errs: []error{tc.err}}

			_, err = h.worker.HandleDiffusionAssignment(context.Background(), event, reader)
			if !errors.Is(err, ErrReleasedDeliveryUnreadable) || errors.Is(err, ErrHeldDeliveryGone) {
				t.Fatalf("first attempt after the restart: %v, want ErrReleasedDeliveryUnreadable", err)
			}
			if !h.worker.cfg.HeldDeliveries.Released(event.TaskID, ticket) {
				t.Fatal("the note was removed on a passing read failure: the next attempt would take a slot")
			}
			// The same directory read again (another restart) still has it.
			if again, _ := OpenHeldDeliveries(1<<20, dir); !again.Released(event.TaskID, ticket) {
				t.Fatal("the note is gone from disk")
			}

			res, err := h.worker.HandleDiffusionAssignment(context.Background(), event, reader)
			if err != nil {
				t.Fatalf("second attempt, without a slot: %v", err)
			}
			if res.Receipt.OutputHash != codec.HashBytes(h.delivery.File) {
				t.Fatal("the second attempt did not finish from the released delivery")
			}
			if n := len(h.generator.tasks); n != 1 || reader.reads.Load() != 2 {
				t.Fatalf("generations %d, reads %d; want 1 and 2", n, reader.reads.Load())
			}
		})
	}
}
