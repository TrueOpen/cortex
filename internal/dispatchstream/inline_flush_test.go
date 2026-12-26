package dispatchstream

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// A node that takes inline offer input declares it, with its bound, on every
// stream call; a node that takes none sends no declaration, as every release
// before the field. The bound cannot exceed the protocol ceiling.
func TestStreamDeclaresTheInlineCapability(t *testing.T) {
	for name, tc := range map[string]struct {
		max  uint64
		want string
	}{
		"off (default)":    {0, ""},
		"recommended":      {dispatch.RecommendedInlineInputMaxBytes, "262144"},
		"protocol ceiling": {dispatch.MaxInlineInputBytes, "524288"},
	} {
		t.Run(name, func(t *testing.T) {
			h := startSession(t, func(c *Config) { c.InlineInputMaxBytes = tc.max })
			c, _ := h.bind(t)
			if got := c.stream.RequestHeader().Get(dispatch.InlineInputCapabilityHeader); got != tc.want {
				t.Fatalf("%s = %q, want %q", dispatch.InlineInputCapabilityHeader, got, tc.want)
			}
			// It is declared again on every reconnect.
			c.disconnect()
			c2, _ := h.bind(t)
			if got := c2.stream.RequestHeader().Get(dispatch.InlineInputCapabilityHeader); got != tc.want {
				t.Fatalf("after a reconnect %s = %q, want %q", dispatch.InlineInputCapabilityHeader, got, tc.want)
			}
		})
	}
	h := startSession(t, nil)
	cfg := h.cfg
	cfg.Store = newTestStore(t)
	cfg.InlineInputMaxBytes = dispatch.MaxInlineInputBytes + 1
	if _, err := New(cfg); err == nil {
		t.Fatal("an inline bound above the protocol ceiling was accepted")
	}
}

// The receive bound of a stream is the one frame bound of the protocol,
// whatever inline bound the node declares: declaring inline input does not
// let a Builder send larger frames.
func TestInlineCapabilityDoesNotWidenTheFrameBound(t *testing.T) {
	if want := wrapEnvelope(make([]byte, dispatch.MaxMessageBytes)); len(want) != maxEnvelopeBytes {
		t.Fatalf("maxEnvelopeBytes = %d, want the envelope of one %d-byte frame (%d)", maxEnvelopeBytes, dispatch.MaxMessageBytes, len(want))
	}
	if dispatch.MaxInlineInputBytes >= dispatch.MaxMessageBytes {
		t.Fatalf("inline ceiling %d does not fit a %d-byte frame", dispatch.MaxInlineInputBytes, dispatch.MaxMessageBytes)
	}
}

// Flush puts a message on the stream from inside a Handler, before the
// Handler returns: the Builder holds the frame while the Handler is still
// working. It reports true only for a message this process wrote.
func TestFlushWritesBeforeTheHandlerReturns(t *testing.T) {
	ctx := context.Background()
	// The Session connects on its own as soon as it runs; the binding needs the
	// service authorization nonce, so holding that back holds the binding back.
	allowBinding := make(chan struct{})
	h := startSession(t, func(c *Config) {
		nonce := c.AuthNonce
		c.AuthNonce = func(ctx context.Context) (uint64, error) {
			select {
			case <-allowBinding:
				return nonce(ctx)
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
	})
	s := h.current()

	// No binding yet: nothing can be written.
	early, err := s.Enqueue(ctx, Outgoing{Message: reject(1), ExpiresAtUnixMilli: 2_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if s.Flush(ctx, early) {
		t.Fatal("Flush reported a write without a binding")
	}

	close(allowBinding)
	c, nonce := h.bind(t)
	if f := c.recvSkippingKeepalive(); f.GetReject() == nil {
		t.Fatalf("replayed frame = %v, want the first reject", f)
	}
	eventually(t, "the replayed message written", func() bool { return s.Flush(ctx, early) })

	flushed := make(chan bool, 1)
	release := make(chan struct{})
	h.handler.setFail(func(hctx context.Context, _ int) error {
		seq, err := s.Enqueue(hctx, Outgoing{Message: reject(2), ExpiresAtUnixMilli: 2_000_000})
		if err != nil {
			return err
		}
		flushed <- s.Flush(hctx, seq)
		<-release // the Handler goes on working (disk, engine start) after the flush
		return nil
	})
	c.send(revokeFrame(nonce, 1, revoke(t, 1, builderKeyHex)))
	select {
	case ok := <-flushed:
		if !ok {
			t.Fatal("Flush inside the Handler reported no write")
		}
	case <-time.After(waitFor):
		t.Fatal("the Handler did not flush")
	}
	// The frame is at the Builder while the Handler is still blocked; the ack
	// of the frame being handled has not been sent.
	f := c.recvSkippingKeepalive()
	if f.GetReject() == nil || !bytes.Equal(f.GetReject().GetDispatchTicketHash(), h32(4)) {
		t.Fatalf("frame received during the Handler = %v, want the flushed reject", f)
	}
	close(release)
	if f := c.recvSkippingKeepalive(); f.GetAck() == nil || f.GetAck().GetAckedCursor() != 1 {
		t.Fatalf("frame after the Handler = %v, want the ack of cursor 1", f)
	}
	// The loop does not send the flushed message a second time.
	h.handler.setFail(nil)
	third, err := s.Enqueue(ctx, Outgoing{Message: reject(3), ExpiresAtUnixMilli: 2_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if f := c.recvSkippingKeepalive(); f.GetReject() == nil || !bytes.Equal(f.GetReject().GetDispatchTicketHash(), h32(5)) {
		t.Fatalf("next business frame = %v, want the third reject, not a repeat of the flushed one", f)
	}
	eventually(t, "the third message written", func() bool { return s.Flush(ctx, third) })

	// A message already expired is never written, so Flush reports false.
	stale, err := s.Enqueue(ctx, Outgoing{Message: reject(6), ExpiresAtUnixMilli: 999_999})
	if err != nil {
		t.Fatal(err)
	}
	if s.Flush(ctx, stale) {
		t.Fatal("Flush reported a write of an expired message")
	}
}
