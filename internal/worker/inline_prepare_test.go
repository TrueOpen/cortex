package worker

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
)

type warmingTaskData struct {
	*d5RecordingTaskData
	warmed chan string
	err    error
}

func (w warmingTaskData) WarmConnection(_ context.Context, endpoint string) error {
	select {
	case w.warmed <- endpoint:
	default:
	}
	return w.err
}

type generatorFunc func(context.Context, DiffusionTask) (DiffusionDelivery, error)

func (f generatorFunc) GenerateDiffusion(ctx context.Context, task DiffusionTask) (DiffusionDelivery, error) {
	return f(ctx, task)
}

// The connection is opened while the file is generated, a failure to do so
// changes nothing, and the proof signs the binding read after the generation.
func TestInlineConnectionIsWarmedDuringTheGeneration(t *testing.T) {
	for name, warmErr := range map[string]error{"warmed": nil, "Builder not reached": errors.New("refused")} {
		t.Run(name, func(t *testing.T) {
			dh, rec := inlineHarness(t, bytes.Repeat([]byte{7}, 2048), "video/mp4", 7)
			warmed := make(chan string, 1)
			dh.worker.cfg.TaskData = warmingTaskData{rec, warmed, warmErr}
			gen := generatorFunc(func(ctx context.Context, task DiffusionTask) (DiffusionDelivery, error) {
				select {
				case endpoint := <-warmed:
					if endpoint == "" {
						t.Error("warmed an empty endpoint")
					}
				case <-time.After(5 * time.Second):
					t.Error("nothing warmed the connection during the generation")
				}
				dh.serviceKeys.binding.AuthorizationNonce = chainclient.NewUint64String(4)
				return dh.generator.GenerateDiffusion(ctx, task)
			})
			if _, err := dh.worker.HandleDiffusionAssignment(t.Context(), finalizedTask(), gen); err != nil {
				t.Fatal(err)
			}
			dh.worker.inlineDeliveries.Wait()
			if len(rec.inlineProofs) != 1 || rec.inlineProofs[0].ServiceAuthorizationNonce != 4 {
				t.Fatalf("inline proofs %+v, want one signed for nonce 4", rec.inlineProofs)
			}
		})
	}
}

func TestInlineConnectionIsNotWarmedWithTheSwitchOff(t *testing.T) {
	dh, rec := inlineHarness(t, bytes.Repeat([]byte{7}, 2048), "video/mp4", 7)
	warmed := make(chan string, 1)
	dh.worker.cfg.TaskData, dh.worker.cfg.InlineOutputMaxBytes = warmingTaskData{rec, warmed, nil}, 0
	if _, err := dh.worker.HandleDiffusionAssignment(t.Context(), finalizedTask(), dh.generator); err != nil {
		t.Fatal(err)
	}
	dh.worker.inlineDeliveries.Wait()
	if len(warmed) != 0 {
		t.Fatal("a connection was opened with inline delivery off")
	}
}

// A binding that is refused after the generation stops the delivery before anything is signed.
func TestInlineDeliverySignsNothingWithoutABinding(t *testing.T) {
	dh, rec := inlineHarness(t, bytes.Repeat([]byte{7}, 2048), "video/mp4", 7)
	reads := &inlineReads{
		nonce:   startAhead(t.Context(), func(context.Context) (uint64, error) { return 0, errors.New("revoked") }),
		builder: startAhead(t.Context(), func(context.Context) (BuilderEndpoint, error) { return BuilderEndpoint{}, nil }),
	}
	delivery, err := dh.generator.GenerateDiffusion(t.Context(), DiffusionTask{})
	if err != nil {
		t.Fatal(err)
	}
	signed := len(dh.signer.digests)
	err = dh.worker.deliverInlineMedia(t.Context(), rec, finalizedTask(), delivery, "video/mp4", 1, codec.HashBytes(delivery.File), codec.HashBytes(nil), reads, &inlineTiming{})
	if err == nil || len(dh.signer.digests) != signed || len(rec.inlineCalls()) != 0 {
		t.Fatalf("err %v, %d digests signed, %d uploads", err, len(dh.signer.digests)-signed, len(rec.inlineCalls()))
	}
}

// A read slower than the age limit is made once: waited for, or found just ended.
func TestSlowAheadReadIsMadeOnce(t *testing.T) {
	const slow = 800 * time.Millisecond
	if slow <= inlineReadMaxAge {
		t.Fatal("the read must take longer than the age limit")
	}
	for _, waited := range []bool{true, false} {
		var n atomic.Int32
		r := startAhead(t.Context(), func(context.Context) (int32, error) {
			time.Sleep(slow)
			return n.Add(1), nil
		})
		if !waited {
			<-r.done
		}
		if v, err := r.get(t.Context()); err != nil || v != 1 || n.Load() != 1 {
			t.Fatalf("waited for %t: %d after %d reads, %v", waited, v, n.Load(), err)
		}
		if r.took() < slow {
			t.Fatalf("the read ran %v", r.took())
		}
	}
}

func TestAheadReadIsReadAgainWhenOldOrFailed(t *testing.T) {
	old := inlineReadMaxAge
	inlineReadMaxAge = 50 * time.Millisecond
	defer func() { inlineReadMaxAge = old }()
	n := 0
	next := func(context.Context) (int, error) { n++; return n, nil }
	r := startAhead(t.Context(), next)
	<-r.done
	if v, err := r.get(t.Context()); err != nil || v != 1 {
		t.Fatalf("a recent answer: %d, %v", v, err)
	}
	time.Sleep(60 * time.Millisecond)
	if v, err := r.get(t.Context()); err != nil || v != 2 {
		t.Fatalf("an old answer was used: %d, %v", v, err)
	}
	failed := false
	f := startAhead(t.Context(), func(context.Context) (int, error) {
		if !failed {
			failed = true
			return 0, errors.New("node away")
		}
		return 9, nil
	})
	if v, err := f.get(t.Context()); err != nil || v != 9 {
		t.Fatalf("after a failed read: %d, %v", v, err)
	}
}
