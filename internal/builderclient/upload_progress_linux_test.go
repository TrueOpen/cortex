package builderclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// The kernel takes the whole file at once here, so only its acknowledgements
// tell an upload that moves from one that does not.
func TestUploadProgressFollowsTheReceiver(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		pause, resume := make(chan struct{}), make(chan struct{})
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			buf := make([]byte, 64<<10)
			for i := 0; ; i++ {
				if i == 40 {
					close(pause)
					<-resume
				}
				if _, err := io.ReadFull(r.Body, buf); err != nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			_, _ = io.Copy(io.Discard, r.Body)
		})
		srv := httptest.NewUnstartedServer(h)
		srv.EnableHTTP2 = tlsOn
		if tlsOn {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		client := NewConnectTaskDataClient(srv.Client(), "", TaskDataTransport{AllowInsecureEndpoint: true})
		data := make([]byte, 16<<20)
		h32 := "0x" + strings.Repeat("11", 32)
		proof := dispatch.InlineMediaDeliveryProofV1{
			ChainID: "chain-A", SessionID: h32, TaskID: h32, TaskHash: h32, DispatchTicketHash: h32,
			WorkerOperatorAddress: "worker", MediaType: "video/mp4", OutputHash: h32, OutputSizeBytes: uint64(len(data)),
			WorkUnits: 1, AnchorRoot: h32, OpeningSizeBytes: 1, OutputFilePath: []string{h32}, ServiceSignature: strings.Repeat("22", 64),
		}
		p := NewUploadProgress()
		done := make(chan error, 1)
		go func() {
			done <- client.DeliverInlineMedia(WithUploadProgress(context.Background(), p), srv.URL, InlineMediaDelivery{Proof: proof, Data: data})
		}()
		moving := true
		var most time.Duration
		for moving {
			select {
			case <-pause:
				moving = false
			case <-time.After(5 * time.Millisecond):
				most = max(most, p.Idle())
			}
		}
		if most > 300*time.Millisecond {
			t.Errorf("tls=%v: idle for %s while the receiver was reading", tlsOn, most)
		}
		for deadline := time.Now().Add(1200 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			p.Idle()
		}
		if idle := p.Idle(); idle < 500*time.Millisecond {
			t.Errorf("tls=%v: idle for %s only, a second after the receiver stopped", tlsOn, idle)
		}
		if !p.measured {
			t.Errorf("tls=%v: the connection was not measured", tlsOn)
		}
		close(resume)
		if err := <-done; err != nil {
			t.Errorf("tls=%v: %v", tlsOn, err)
		}
		srv.Close()
	}
}
