package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/txclient"
)

// A responsibility whose transaction was dropped because its window closed
// stops at once instead of signing the same dead message at every retry.
func TestATxPastItsDeadlineStopsTheResponsibility(t *testing.T) {
	r := NewTaskRunner(TaskRunnerConfig{MaxRetryAttempts: 10})
	task := store.VerifyTask{TaskID: "t", Stage: "queued", CommitDeadlineHeight: 100}
	err := fmt.Errorf("deliver the commit: %w", &txclient.DeadlinePassedError{TaskID: "t", Kind: txclient.MsgSubmitVerifyCommit,
		DeadlineHeight: 100, WindowCloseHeight: 100, Height: 101})
	r.recordVerifyRetry(&task, err, time.Now(), codec.Hash{})
	if task.Stage != "failed" || task.RetryCount != 0 {
		t.Fatalf("task %+v, want failed without a retry", task)
	}
	infer := store.InferTask{TaskID: "i", Stage: "queued"}
	r.recordInferRetry(&infer, err, time.Now(), codec.Hash{})
	if infer.Stage != "failed" {
		t.Fatalf("infer %+v, want failed", infer)
	}
}
