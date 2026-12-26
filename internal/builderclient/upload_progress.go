package builderclient

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http/httptrace"
	"sync"
	"syscall"
	"time"
)

// UploadProgress says when an inline upload last moved. Where the kernel tells
// (Linux), a move is the Builder's side acknowledging more bytes. Bytes handed
// to the kernel are not one: a send buffer can take a whole file at once and
// then drain it, or fail to, for seconds. Elsewhere the reads of the body are
// all there is to go by. Create one with NewUploadProgress.
//
// What moves is the connection, not this file alone. Over HTTP/2 the uploads to
// one Builder share it, the receipt path's copy of the same file among them, and
// the kernel counts them together. An upload that stands still beside one that
// moves is therefore taken to move, so whoever waits on this needs a limit of
// its own as well.
type UploadProgress struct {
	mu       sync.Mutex
	movedAt  time.Time
	conn     syscall.RawConn
	acked    uint64
	measured bool
}

// NewUploadProgress counts its own creation as the first move.
func NewUploadProgress() *UploadProgress { return &UploadProgress{movedAt: time.Now()} }

type uploadProgressKey struct{}

// WithUploadProgress makes DeliverInlineMedia report its moves to p.
func WithUploadProgress(ctx context.Context, p *UploadProgress) context.Context {
	return context.WithValue(ctx, uploadProgressKey{}, p)
}

// UploadProgressFrom returns the context's UploadProgress, or nil.
func UploadProgressFrom(ctx context.Context) *UploadProgress {
	p, _ := ctx.Value(uploadProgressKey{}).(*UploadProgress)
	return p
}

// Note records a move seen by the caller. It counts only while the connection
// itself cannot be measured.
func (p *UploadProgress) Note() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.measured {
		p.movedAt = time.Now()
	}
}

// Idle asks the connection for news and returns how long the upload has not
// moved. A move is dated to the call that finds it, so call it often.
func (p *UploadProgress) Idle() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		if acked, ok := ackedBytes(p.conn); ok && acked != p.acked {
			p.acked, p.movedAt = acked, time.Now()
		}
	}
	return time.Since(p.movedAt)
}

// Measured says whether the kernel told the acknowledged bytes of the
// connection the last attempt went out on.
func (p *UploadProgress) Measured() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.measured
}

// watch takes the connection an attempt goes out on. Having got one is a move.
func (p *UploadProgress) watch(conn net.Conn) {
	for {
		inner, ok := conn.(interface{ NetConn() net.Conn }) // *tls.Conn
		if !ok {
			break
		}
		conn = inner.NetConn()
	}
	var raw syscall.RawConn
	if sc, ok := conn.(syscall.Conn); ok {
		raw, _ = sc.SyscallConn()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conn, p.acked, p.measured = nil, 0, false
	p.movedAt = time.Now()
	if raw == nil {
		return
	}
	if acked, ok := ackedBytes(raw); ok {
		p.conn, p.acked, p.measured = raw, acked, true
	}
}

func (p *UploadProgress) trace(ctx context.Context) context.Context {
	if p == nil {
		return ctx
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { p.watch(info.Conn) },
	})
}

// body is a reader over data that notes each read.
func (p *UploadProgress) body(data []byte) io.ReadCloser {
	return io.NopCloser(&notedReader{r: bytes.NewReader(data), p: p})
}

type notedReader struct {
	r *bytes.Reader
	p *UploadProgress
}

func (n *notedReader) Read(b []byte) (int, error) {
	c, err := n.r.Read(b)
	if c > 0 {
		n.p.Note()
	}
	return c, err
}
