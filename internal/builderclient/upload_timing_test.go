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

func timingDelivery() InlineMediaDelivery {
	h32 := "0x" + strings.Repeat("11", 32)
	data := []byte(strings.Repeat("x", 100_000))
	return InlineMediaDelivery{Data: data, Proof: dispatch.InlineMediaDeliveryProofV1{
		ChainID: "chain-A", SessionID: h32, TaskID: h32, TaskHash: h32, DispatchTicketHash: h32,
		WorkerOperatorAddress: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut", MediaType: "video/mp4", OutputHash: h32, OutputSizeBytes: uint64(len(data)),
		WorkUnits: 1, AnchorRoot: h32, OpeningSizeBytes: 1, OutputFilePath: []string{h32}, ServiceSignature: strings.Repeat("22", 64),
	}}
}

// The upload uses the connection opened ahead of it, and its timing tells that
// from a new one, the Builder's own time from the transfer, and what else this
// process was uploading.
func TestUploadTimingTellsWhereTheTimeWent(t *testing.T) {
	const work = 80 * time.Millisecond
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			if r.Header.Get("Authorization") != "" {
				t.Error("the warming request carries the token")
			}
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(work)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pin := TLSPubkeyHash(srv.Certificate())
	c := NewConnectTaskDataClientWithDefaults("secret", TaskDataTransport{})
	ctx := WithTLSPubkeyHash(context.Background(), pin)
	upload := func() UploadTiming {
		t.Helper()
		var timer UploadTimer
		if err := c.DeliverInlineMedia(WithUploadTimer(ctx, &timer), srv.URL, timingDelivery()); err != nil {
			t.Fatal(err)
		}
		return timer.Timing()
	}
	if got := upload(); got.Attempts != 1 || got.Reused || got.Dial == 0 || got.TLS == 0 || got.Answer < work/2 || got.OtherUploads != 0 {
		t.Fatalf("first upload: %+v", got)
	}
	c = NewConnectTaskDataClientWithDefaults("secret", TaskDataTransport{})
	if err := c.WarmConnection(ctx, srv.URL); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	_, _, leave := c.uploads.enter(5000)
	got := upload()
	if !got.Reused || got.ConnIdle < 40*time.Millisecond || got.Dial != 0 || got.TLS != 0 || got.OtherUploads != 1 || got.OtherBytes != 5000 {
		t.Fatalf("after warming: %+v", got)
	}
	leave()
	if got := upload(); got.OtherUploads != 0 || got.OtherBytes != 0 {
		t.Fatalf("a finished upload is still counted: %+v", got)
	}
	if err := c.WarmConnection(WithTLSPubkeyHash(context.Background(), strings.Repeat("0", 64)), srv.URL); err == nil {
		t.Fatal("a connection was opened to a Builder with another key")
	}
}
