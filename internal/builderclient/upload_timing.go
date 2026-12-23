package builderclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

// UploadTiming is what one inline upload spent its time on, for the last
// attempt made with it.
type UploadTiming struct {
	Attempts int
	// Reused says the upload went out on a connection that already existed;
	// ConnIdle is how long that connection had carried nothing. After an idle
	// time longer than the retransmission timeout, TCP starts slowly again.
	Reused   bool
	ConnIdle time.Duration
	// ConnWait is the time to get a connection: Dial (name lookup and TCP) and
	// TLS are parts of it, both zero for a reused one.
	ConnWait, Dial, TLS time.Duration
	// Write is from having the connection until the last byte was handed to the
	// kernel; Answer from there to the first byte of the Builder's answer: what
	// was still on its way, and the Builder's own work.
	Write, Answer time.Duration
	// OtherUploads and OtherBytes are the uploads of this process, inline or
	// not, that were under way when this one started, and their full sizes.
	OtherUploads int
	OtherBytes   uint64
}

// UploadTimer collects an UploadTiming. Its zero value is ready for use.
type UploadTimer struct {
	mu                                       sync.Mutex
	timing                                   UploadTiming
	started, dialed, handshake, got, written time.Time
}

// Timing returns what was recorded so far.
func (t *UploadTimer) Timing() UploadTiming {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.timing
}

type uploadTimerKey struct{}

// WithUploadTimer makes DeliverInlineMedia record its timing in t.
func WithUploadTimer(ctx context.Context, t *UploadTimer) context.Context {
	return context.WithValue(ctx, uploadTimerKey{}, t)
}

// traceUpload starts a new attempt on the context's timer, if it has one.
func traceUpload(ctx context.Context, otherUploads int, otherBytes uint64) context.Context {
	t, _ := ctx.Value(uploadTimerKey{}).(*UploadTimer)
	if t == nil {
		return ctx
	}
	t.mu.Lock()
	t.timing = UploadTiming{Attempts: t.timing.Attempts + 1, OtherUploads: otherUploads, OtherBytes: otherBytes}
	t.started, t.dialed, t.handshake, t.got, t.written = time.Now(), time.Time{}, time.Time{}, time.Time{}, time.Time{}
	attempt := t.timing.Attempts
	t.mu.Unlock()
	// The transport calls these from its own goroutines, some of them after an
	// attempt was given up; those must not touch the next one.
	on := func(f func(now time.Time)) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.timing.Attempts == attempt {
			f(time.Now())
		}
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				on(func(now time.Time) { t.dialed, t.timing.Dial = now, now.Sub(t.started) })
			}
		},
		TLSHandshakeStart: func() { on(func(now time.Time) { t.handshake = now }) },
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			on(func(now time.Time) {
				if !t.handshake.IsZero() {
					t.timing.TLS = now.Sub(t.handshake)
				}
			})
		},
		GotConn: func(info httptrace.GotConnInfo) {
			on(func(now time.Time) {
				t.got, t.timing.ConnWait = now, now.Sub(t.started)
				t.timing.Reused, t.timing.ConnIdle = info.Reused, info.IdleTime
				if info.Reused {
					// A dial that lost the race against a connection that
					// became free is not this upload's.
					t.timing.Dial, t.timing.TLS = 0, 0
				}
			})
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			on(func(now time.Time) {
				if !t.got.IsZero() {
					t.written, t.timing.Write = now, now.Sub(t.got)
				}
			})
		},
		GotFirstResponseByte: func() {
			on(func(now time.Time) {
				if !t.written.IsZero() {
					t.timing.Answer = now.Sub(t.written)
				}
			})
		},
	})
}

// uploadGauge counts the uploads under way in this process.
type uploadGauge struct {
	mu    sync.Mutex
	count int
	bytes uint64
}

// enter counts an upload of size bytes until leave is called, and returns the
// ones that were already under way.
func (g *uploadGauge) enter(size uint64) (count int, bytes uint64, leave func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	count, bytes = g.count, g.bytes
	g.count, g.bytes = g.count+1, g.bytes+size
	return count, bytes, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.count, g.bytes = g.count-1, g.bytes-size
	}
}

// ConnectionWarmer is implemented by a task-data client that can open the
// connection a later upload to endpoint will use.
type ConnectionWarmer interface {
	WarmConnection(ctx context.Context, endpoint string) error
}

// WarmConnection opens a connection to endpoint, or keeps the pooled one from
// being closed as idle, with a request that asks for nothing. It carries no
// credential, and any HTTP answer will do. The dial verifies the Builder
// exactly as an upload's does (WithTLSPubkeyHash), and an upload that asks for
// another key does not get this connection.
func (c *ConnectTaskDataClient) WarmConnection(ctx context.Context, endpoint string) error {
	baseURL, err := c.dialOrigin(endpoint)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, strings.TrimRight(baseURL, "/")+"/", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("open a connection to the Builder: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.Body.Close()
}
