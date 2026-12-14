package worker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
)

// orderingTaskData records whether the billing metadata or the output Fin reached the Builder first.
type orderingTaskData struct {
	*d5RecordingTaskData
	mu     sync.Mutex
	events []string
}

func (o *orderingTaskData) note(e string) {
	o.mu.Lock()
	o.events = append(o.events, e)
	o.mu.Unlock()
}

type finRecordingStream struct {
	builderclient.TaskOutputStream
	note func(string)
}

func (s finRecordingStream) Finish(fin builderclient.OutputFin) (builderclient.OutputStreamResult, error) {
	s.note("fin")
	return s.TaskOutputStream.Finish(fin)
}

func (o *orderingTaskData) OpenTaskOutputStream(ctx context.Context, endpoint string, request builderclient.OutputStreamRequest) (builderclient.TaskOutputStream, error) {
	stream, err := o.d5RecordingTaskData.OpenTaskOutputStream(ctx, endpoint, request)
	if err != nil {
		return nil, err
	}
	return finRecordingStream{TaskOutputStream: stream, note: o.note}, nil
}

func (o *orderingTaskData) SubmitWorkerBillingMetadata(ctx context.Context, endpoint string, proof dispatch.WorkerBillingMetadataProofV1, ids []uint32, seg *dispatch.CanonicalTextSegmentsV1) error {
	o.note("meta")
	return o.d5RecordingTaskData.SubmitWorkerBillingMetadata(ctx, endpoint, proof, ids, seg)
}

// D5 round 2 (audit 7): the gateway asks for usage when it sees the Fin, and the Builder only
// waits for a check whose metadata has arrived, so the metadata must leave before the Fin.
func TestD5BillingMetadataIsSentBeforeTheFin(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	td := &orderingTaskData{d5RecordingTaskData: &d5RecordingTaskData{diffusionTaskData: &diffusionTaskData{recordingTaskData: h.worker.cfg.TaskData.(*recordingTaskData)}}}
	h.worker.cfg.TaskData = td
	h.worker.cfg.Dispatch = &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	h.worker.cfg.AttachBillingTokenMetadata = true
	h.seedPreparedOutput(t, event)
	if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("HandleAssignmentFinalized: %v", err)
	}
	td.mu.Lock()
	defer td.mu.Unlock()
	meta, fin := -1, -1
	for i, e := range td.events {
		if e == "meta" && meta < 0 {
			meta = i
		}
		if e == "fin" && fin < 0 {
			fin = i
		}
	}
	if meta < 0 || fin < 0 || meta > fin {
		t.Fatalf("delivery order %v: metadata must precede the Fin", td.events)
	}
}

type stuckMetaTaskData struct{ *orderingTaskData }

func (s stuckMetaTaskData) SubmitWorkerBillingMetadata(ctx context.Context, _ string, _ dispatch.WorkerBillingMetadataProofV1, _ []uint32, _ *dispatch.CanonicalTextSegmentsV1) error {
	s.note("meta")
	<-ctx.Done() // a Builder metadata endpoint that never answers
	return ctx.Err()
}

// D5 round 3 (new 4): a stuck metadata endpoint holds the Fin no longer than the short send
// timeout; the Fin is still delivered.
func TestD5StuckBillingMetadataDoesNotHoldTheFin(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	inner := &orderingTaskData{d5RecordingTaskData: &d5RecordingTaskData{diffusionTaskData: &diffusionTaskData{recordingTaskData: h.worker.cfg.TaskData.(*recordingTaskData)}}}
	h.worker.cfg.TaskData = stuckMetaTaskData{inner}
	h.worker.cfg.Dispatch = &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	h.worker.cfg.AttachBillingTokenMetadata = true
	h.seedPreparedOutput(t, event)
	start := time.Now()
	if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("HandleAssignmentFinalized: %v", err)
	}
	if elapsed := time.Since(start); elapsed > BillingMetadataSendTimeout+2*time.Second {
		t.Fatalf("a stuck metadata endpoint held the Fin %v", elapsed)
	}
	inner.mu.Lock()
	defer inner.mu.Unlock()
	if len(inner.events) < 2 || inner.events[0] != "meta" || inner.events[len(inner.events)-1] != "fin" {
		t.Fatalf("events %v: the Fin must still go after the timed-out metadata", inner.events)
	}
}
