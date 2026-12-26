package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
)

// Over HTTP/2 the uploads to one Builder share a connection, and the kernel
// counts them together. An inline upload that stands still beside one that
// moves is then not seen to stand still: it ends at the limit, and no later.
func TestInlineUploadStuckBesideAMovingStreamEndsAtTheLimit(t *testing.T) {
	const limit, stall = 1500 * time.Millisecond, 200 * time.Millisecond
	for _, tc := range []struct {
		name     string
		beside   bool
		end      string
		from, to time.Duration
	}{
		{"another stream moves", true, "max", limit - 50*time.Millisecond, limit + 500*time.Millisecond},
		{"nothing moves", false, "stalled", 400 * time.Millisecond, 900 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shortInlineDeadline(t, 500*time.Millisecond, 10*time.Millisecond)
			var inlineConn, besideConn atomic.Value
			started := make(chan struct{}, 1)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/beside" {
					besideConn.Store(r.RemoteAddr)
					started <- struct{}{}
					_, _ = io.Copy(io.Discard, r.Body)
					return
				}
				inlineConn.Store(r.RemoteAddr)
				<-r.Context().Done() // reads nothing and never answers
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			httpClient := srv.Client()
			if tc.beside {
				body, feed := io.Pipe()
				done := make(chan struct{})
				defer func() { _ = feed.Close(); <-done }()
				go func() {
					defer close(done)
					if resp, err := httpClient.Post(srv.URL+"/beside", "application/octet-stream", body); err == nil {
						_ = resp.Body.Close()
					}
				}()
				go func() {
					for part := make([]byte, 8<<10); ; time.Sleep(10 * time.Millisecond) {
						if _, err := feed.Write(part); err != nil {
							return
						}
					}
				}()
				<-started
			}
			client := builderclient.NewConnectTaskDataClient(httpClient, "", builderclient.TaskDataTransport{})
			dh, rec := inlineHarness(t, bytes.Repeat([]byte{0x5a}, 32<<10), "video/mp4", 7)
			dh.worker.cfg.InlineUploadMax, dh.worker.cfg.InlineUploadStall = limit, stall
			lines := &traceLines{}
			dh.worker.cfg.Trace = lines.trace()
			var ran time.Duration
			var end error
			rec.inlineForward = func(ctx context.Context, d builderclient.InlineMediaDelivery) error {
				startedAt := time.Now()
				err := client.DeliverInlineMedia(ctx, srv.URL, d)
				ran, end = time.Since(startedAt), context.Cause(ctx)
				return err
			}
			if _, err := dh.worker.HandleDiffusionAssignment(t.Context(), finalizedTask(), dh.generator); err != nil {
				t.Fatal(err)
			}
			dh.worker.inlineDeliveries.Wait()
			if ran < tc.from || ran > tc.to || inlineEnd(errors.New("cut"), end) != tc.end {
				t.Fatalf("ended after %s with %v, want %s between %s and %s", ran, end, tc.end, tc.from, tc.to)
			}
			if tc.beside && inlineConn.Load() != besideConn.Load() {
				t.Fatalf("the two uploads went over two connections, %v and %v", inlineConn.Load(), besideConn.Load())
			}
			line := lines.one(t, "diffusion_inline_timing")
			for _, want := range []string{"ok=false", `end="` + tc.end + `"`, "progress_measured=true"} {
				if !strings.Contains(line, want) {
					t.Errorf("the timing line lacks %s: %s", want, line)
				}
			}
		})
	}
}
