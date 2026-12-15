package daemon

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Round 4 (package B nexus N6): the holder takes the TCP acknowledgement of
// every byte as delivery, so a read in progress is not cut when the attempt
// ends: it drains while bytes arrive, and stops only when the holder stops
// sending.
func TestReadEnvelopeDrainsAfterTheAttemptEnds(t *testing.T) {
	idle, max := V1DownloadDrainIdle, V1DownloadDrainMax
	V1DownloadDrainIdle, V1DownloadDrainMax = 150*time.Millisecond, 5*time.Second
	defer func() { V1DownloadDrainIdle, V1DownloadDrainMax = idle, max }()

	payload := bytes.Repeat([]byte{7}, 64<<10)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		half := len(payload) / 2
		_, _ = w.Write(payload[:half])
		w.(http.Flusher).Flush()
		if r.URL.Path == "/stall" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		for i := half; i < len(payload); i += 4 << 10 {
			time.Sleep(20 * time.Millisecond) // still sending after the attempt ended
			_, _ = w.Write(payload[i:min(i+4<<10, len(payload))])
			w.(http.Flusher).Flush()
		}
	}))
	defer slow.Close()
	defer close(release)

	f := V1VerifyFetcher{}
	attempt, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	body, err := f.readEnvelope(attempt, &http.Client{}, slow.URL+"/drip", "dc", 1<<20)
	if err != nil || !bytes.Equal(body, payload) {
		t.Fatalf("a download still delivering bytes when the attempt ended must complete: %d bytes, %v", len(body), err)
	}

	attempt2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	start := time.Now()
	if _, err := f.readEnvelope(attempt2, &http.Client{}, slow.URL+"/stall", "dc", 1<<20); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("a holder that stopped sending ends the read after the idle bound: %v after %v", err, time.Since(start))
	}
}
