package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store"
)

// D9 round-01 #1 (GPU1 cx3): the readiness gate closed while executions were writing; they parked
// context.Canceled after Run had already stopped on its own (cancelled) dispatch. When the gate
// reopened, the next Run took that Canceled as its own fatal error and cortexd exited. A Run now
// drops a cancellation left by a previous Run, and stop always takes what its executors parked.
func TestRunIgnoresACancellationLeftByThePreviousRun(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := NewTaskRunner(TaskRunnerConfig{Store: st, PollInterval: 10 * time.Millisecond})
	// What the previous generation's executors left behind.
	r.recordExecutionFailure(context.Canceled)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run after the gate reopened = %v, want a clean stop at its own cancellation", err)
	}
}

func TestRunStillStopsOnAParkedStoreFailure(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := NewTaskRunner(TaskRunnerConfig{Store: st, PollInterval: 10 * time.Millisecond})
	boom := errors.New("store refused the write")
	r.recordExecutionFailure(boom)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := r.Run(ctx); !errors.Is(err, boom) {
		t.Fatalf("Run = %v, want the parked store failure", err)
	}
}

func TestStopTakesTheParkedFailureEvenWhenItHasItsOwn(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := NewTaskRunner(TaskRunnerConfig{Store: st, PollInterval: 10 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A cancelled Run whose executors parked a Canceled: nothing is left for the next Run.
	r.recordExecutionFailure(context.Canceled)
	_ = r.Run(ctx)
	if err := r.takeExecutionFailure(); err != nil {
		t.Fatalf("a parked failure survived the Run that stopped: %v", err)
	}
}
