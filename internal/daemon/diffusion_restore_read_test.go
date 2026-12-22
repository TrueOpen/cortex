package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/worker"
)

// ReadDiffusionFile tells a store that definitively has no such file (the
// release note goes, the next attempt takes a slot) from one that cannot
// answer yet (the note stays): a refused connection, a 5xx, a throttle or a
// read past restoreReadTimeout, which bounds the read instead of the
// service's 10-minute fetch bound.
func TestReadDiffusionFileTellsNoSuchFileFromNotYet(t *testing.T) {
	taskID := strings.Repeat("ab", 32)
	file := []byte("the delivered image")
	old := restoreReadTimeout
	restoreReadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { restoreReadTimeout = old })

	read := func(status int, delay time.Duration) ([]byte, error, time.Duration) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
			if status != http.StatusOK {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"x"}`))
				return
			}
			_, _ = w.Write(file)
		}))
		defer srv.Close()
		g := diffusionGenerator{d: &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{BaseURL: srv.URL}}}}
		started := time.Now()
		got, err := g.ReadDiffusionFile(context.Background(), taskID)
		return got, err, time.Since(started)
	}

	if got, err, _ := read(http.StatusOK, 0); err != nil || string(got) != string(file) {
		t.Fatalf("ok: %q, %v", got, err)
	}
	if _, err, _ := read(http.StatusNotFound, 0); !errors.Is(err, worker.ErrCommittedFileGone) {
		t.Fatalf("404: %v, want ErrCommittedFileGone", err)
	}
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusTooManyRequests, http.StatusRequestTimeout} {
		if _, err, _ := read(status, 0); err == nil || errors.Is(err, worker.ErrCommittedFileGone) {
			t.Fatalf("%d: %v, want a passing error", status, err)
		}
	}
	_, err, took := read(http.StatusOK, 5*time.Second)
	if err == nil || errors.Is(err, worker.ErrCommittedFileGone) || took > 2*time.Second {
		t.Fatalf("slow store: %v after %v, want a passing error after about %v", err, took, restoreReadTimeout)
	}

	// Nothing listening (the service not up yet after a reboot).
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	g := diffusionGenerator{d: &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{BaseURL: url}}}}
	if _, err := g.ReadDiffusionFile(context.Background(), taskID); err == nil || errors.Is(err, worker.ErrCommittedFileGone) {
		t.Fatalf("connection refused: %v, want a passing error", err)
	}
}
