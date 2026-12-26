package chainclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/TrueOpen/cortex/internal/tlstrust"
)

// Keeper state reads over the node's Cosmos SDK gRPC server.
//
// Why: CometBFT's /abci_query and /abci_info reach the application through
// the local ABCI client, whose single mutex also serializes FinalizeBlock and
// Commit. Every such read on a validator delays block execution while it holds
// the lock, and waits behind it while a block executes. The SDK gRPC server
// (baseapp RegisterGRPCServer) builds its query context straight from the
// latest committed multistore and never takes that lock. Both paths dispatch
// to the same GRPCQueryRouter and build the context with the same
// CreateQueryContext, so the answer for a given path, request and height is
// the same.
//
// Height: a pinned read sends the height in the x-cosmos-block-height request
// header, which the SDK reads exactly where /abci_query reads its height
// parameter. The SDK echoes the height it served in the same response header
// (the latest committed height for an unpinned read), which stands in for the
// ABCI response height.
//
// Fallback: an answer from the application (OK, NotFound, FailedPrecondition,
// InvalidArgument, Unimplemented, ...) is final. A failure to get an answer --
// the connection, a per-call timeout, an internal error, or the SDK's
// transient "invalid height" while a block is being committed -- is retried
// once over /abci_query (or /abci_info), so a misconfigured or unreachable
// gRPC endpoint degrades to the previous behaviour instead of failing reads.
// Fallbacks are logged, at most once per grpcFallbackLogInterval.

// grpcBlockHeightHeader is the Cosmos SDK's gRPC height header
// (types/grpc.GRPCBlockHeightHeader).
const grpcBlockHeightHeader = "x-cosmos-block-height"

// grpcNodeStatusMethod is the SDK node service's Status. Its answer is not
// read: the served-height response header on an unpinned call is the newest
// height the application has committed, which is what /abci_info reports.
const grpcNodeStatusMethod = "/cosmos.base.node.v1beta1.Service/Status"

// grpcMaxRecvMsgSize matches what the ABCI path accepts: an 8 MiB JSON-RPC
// body carries a base64 value of at most 6 MiB.
const grpcMaxRecvMsgSize = 16 << 20

const grpcFallbackLogInterval = 30 * time.Second

const (
	grpcStartWait  = 2 * time.Second  // for the connections at start, and for a probe's answer
	grpcAnswerWait = 3 * time.Second  // for a read's answer, with several nodes; then it goes to CometBFT RPC
	grpcProbeEvery = 10 * time.Second // of a node that did not answer
)

// rawFrame carries an already-encoded protobuf message through gRPC, so the
// gRPC path issues the exact request bytes the ABCI path sends and hands back
// the exact response bytes, decoded by the same code.
type rawFrame struct{ data []byte }

// rawCodec is a pass-through codec for rawFrame. It is named "proto" so the
// call goes out as application/grpc+proto, which the node decodes with its own
// protobuf codec.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	frame, ok := v.(*rawFrame)
	if !ok {
		return nil, fmt.Errorf("raw gRPC codec cannot marshal %T", v)
	}
	return frame.data, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	frame, ok := v.(*rawFrame)
	if !ok {
		return fmt.Errorf("raw gRPC codec cannot unmarshal into %T", v)
	}
	frame.data = append([]byte(nil), data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

type keeperGRPC struct {
	endpoint string
	// conns has one connection per chain node, nil for a node without a gRPC
	// endpoint. hold, set when there are several nodes, says which is in use.
	conns []*grpc.ClientConn
	hold  HoldNode
	// With several nodes a read never waits for a connection: it uses one that
	// is up, and otherwise goes to CometBFT RPC at once. silent marks a node
	// whose connection is up but did not answer in time; it is not used until
	// a probe is answered. closed ends the probes.
	silent    []atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once

	logMu      sync.Mutex
	lastLogged time.Time
	suppressed uint64
}

// GRPCNode is the gRPC endpoint of one chain node (empty: it has none) and the
// TLS trust for it, as EnableGRPC takes them.
type GRPCNode struct {
	Endpoint string
	TLS      *tls.Config
}

// HoldNode returns the index of the chain node in use, a context that ends when
// that node is left, and what to call when the read is over.
type HoldNode func() (node int, left context.Context, done func())

// EnableGRPCNodes is EnableGRPC for several chain nodes of which one is in use
// at a time, so that gRPC reads come from the same node as everything else. A
// read out when its node is left, and one while the node in use has no gRPC
// endpoint, cannot be reached on it or does not answer there, goes to CometBFT
// RPC, which follows the node in use as well.
func (c *KeeperABCIClient) EnableGRPCNodes(nodes []GRPCNode, hold HoldNode) (*KeeperABCIClient, error) {
	conns := make([]*grpc.ClientConn, len(nodes))
	for i, n := range nodes {
		one, err := (&KeeperABCIClient{}).EnableGRPC(n.Endpoint, n.TLS)
		if err != nil {
			for _, conn := range conns {
				if conn != nil {
					_ = conn.Close()
				}
			}
			return nil, err
		}
		if one.grpcReads != nil {
			conns[i] = one.grpcReads.conns[0]
		}
	}
	_ = c.Close()
	c.grpcReads = newKeeperGRPCNodes(nodes[0].Endpoint, conns, hold)
	return c, nil
}

func newKeeperGRPCNodes(endpoint string, conns []*grpc.ClientConn, hold HoldNode) *keeperGRPC {
	g := &keeperGRPC{endpoint: endpoint, conns: conns, hold: hold, silent: make([]atomic.Bool, len(conns)), closed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), grpcStartWait)
	defer cancel()
	for _, conn := range conns {
		if conn != nil {
			conn.Connect()
		}
	}
	for i, conn := range conns {
		if conn == nil {
			continue
		}
		state := conn.GetState()
		for state != connectivity.Ready && conn.WaitForStateChange(ctx, state) {
			state = conn.GetState()
		}
		if state != connectivity.Ready {
			slog.Warn("chain node's gRPC endpoint cannot be reached; its state reads go to CometBFT RPC until it can", "alert", "chain_node_grpc_unusable", "node", i, "grpc_endpoint", conn.Target())
		}
	}
	return g
}

// connOf returns the connection of node i when it is up and answering.
func (g *keeperGRPC) connOf(i int) (*grpc.ClientConn, error) {
	conn := g.conns[i]
	if conn == nil {
		return nil, fmt.Errorf("%w: chain node %d has no gRPC endpoint", errGRPCNoAnswer, i)
	}
	if state := conn.GetState(); state != connectivity.Ready {
		conn.Connect()
		return nil, fmt.Errorf("%w: the gRPC connection to chain node %d is not up (%s)", errGRPCNoAnswer, i, state)
	}
	if g.silent[i].Load() {
		return nil, fmt.Errorf("%w: chain node %d did not answer gRPC in time earlier", errGRPCNoAnswer, i)
	}
	return conn, nil
}

// notAnswering stops the use of node i's connection until a probe is answered.
func (g *keeperGRPC) notAnswering(i int) {
	if g.silent[i].Swap(true) {
		return
	}
	slog.Warn("chain node does not answer gRPC in time; its state reads go to CometBFT RPC until it does", "alert", "chain_node_grpc_unusable", "node", i, "grpc_endpoint", g.conns[i].Target())
	go func() {
		t := time.NewTicker(grpcProbeEvery)
		defer t.Stop()
		for {
			select {
			case <-g.closed:
				return
			case <-t.C:
			}
			ctx, cancel := context.WithTimeout(context.Background(), grpcStartWait)
			err := g.conns[i].Invoke(ctx, grpcNodeStatusMethod, &rawFrame{}, &rawFrame{}, grpc.ForceCodec(rawCodec{}))
			cancel()
			if code := status.Code(err); code == codes.OK || code == codes.Unimplemented {
				g.silent[i].Store(false)
				slog.Info("chain node answers gRPC again", "node", i, "grpc_endpoint", g.conns[i].Target())
				return
			}
		}
	}()
}

// EnableGRPC sends Keeper state reads (every /abci_query, and the committed
// height /abci_info answered) to the node's Cosmos SDK gRPC endpoint, falling
// back to the CometBFT RPC endpoint when the gRPC call gets no answer. An
// empty endpoint leaves the client on CometBFT RPC alone.
//
// tlsConfig is the node's TLS trust (node.tls) for a grpcs:// endpoint; nil
// means the system root CAs. It is ignored for a plaintext endpoint.
//
// The connection is made lazily, on the first read.
func (c *KeeperABCIClient) EnableGRPC(endpoint string, tlsConfig *tls.Config) (*KeeperABCIClient, error) {
	if strings.TrimSpace(endpoint) == "" {
		return c, nil
	}
	useTLS, hostPort, err := tlstrust.GRPCEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	creds := insecure.NewCredentials()
	if useTLS {
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		creds = credentials.NewTLS(tlsConfig.Clone())
	}
	return c.enableGRPCWithOptions(strings.TrimSpace(endpoint), hostPort, grpc.WithTransportCredentials(creds))
}

func (c *KeeperABCIClient) enableGRPCWithOptions(endpoint, target string, opts ...grpc.DialOption) (*KeeperABCIClient, error) {
	opts = append(opts, grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(grpcMaxRecvMsgSize)))
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("node gRPC endpoint %q: %w", endpoint, err)
	}
	_ = c.Close()
	c.grpcReads = &keeperGRPC{endpoint: endpoint, conns: []*grpc.ClientConn{conn}}
	slog.Info("keeper state reads use the node gRPC endpoint", "grpc_endpoint", endpoint, "fallback_rpc_endpoint", c.rpcURL)
	return c, nil
}

// GRPCEnabled reports whether state reads go to a gRPC endpoint first.
func (c *KeeperABCIClient) GRPCEnabled() bool { return c != nil && c.grpcReads != nil }

// Close releases the gRPC connections, if any. Reads made afterwards get no
// gRPC answer and fall back to CometBFT RPC.
func (c *KeeperABCIClient) Close() error {
	if c == nil || c.grpcReads == nil {
		return nil
	}
	if c.grpcReads.closed != nil {
		c.grpcReads.closeOnce.Do(func() { close(c.grpcReads.closed) })
	}
	var errs []error
	for _, conn := range c.grpcReads.conns {
		if conn != nil {
			errs = append(errs, conn.Close())
		}
	}
	return errors.Join(errs...)
}

// errGRPCNoAnswer marks a gRPC read that got no answer from the application;
// the caller retries it over CometBFT RPC.
var errGRPCNoAnswer = errors.New("node gRPC read got no answer")

// invoke issues one raw gRPC call and returns the response bytes and the
// height the node reports having served. An error wrapping errGRPCNoAnswer
// asks for the CometBFT RPC fallback; any other error is the final answer.
func (g *keeperGRPC) invoke(ctx context.Context, serviceMethod string, height uint64, requestBytes []byte) ([]byte, uint64, error) {
	limit := keeperQueryTimeout
	if g.hold != nil {
		limit = grpcAnswerWait
	}
	callCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, node := g.conns[0], 0
	if g.hold != nil {
		i, left, done := g.hold()
		defer done()
		var err error
		if conn, err = g.connOf(i); err != nil {
			return nil, 0, err
		}
		node = i
		defer context.AfterFunc(left, cancel)()
	}
	// A pinned read must not inherit some other height header from ctx.
	callCtx = metadata.NewOutgoingContext(callCtx, metadata.MD{})
	if height != 0 {
		callCtx = metadata.AppendToOutgoingContext(callCtx, grpcBlockHeightHeader, strconv.FormatUint(height, 10))
	}
	var header metadata.MD
	response := &rawFrame{}
	err := conn.Invoke(callCtx, serviceMethod, &rawFrame{data: requestBytes}, response, grpc.ForceCodec(rawCodec{}), grpc.Header(&header))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			// The caller gave up; the RPC path would not get further.
			return nil, 0, keeperRequestError("gRPC "+serviceMethod, ctxErr)
		}
		if g.hold != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			g.notAnswering(node)
		}
		return nil, 0, grpcQueryError(serviceMethod, err)
	}
	served, err := grpcServedHeight(header)
	if err != nil {
		// Without a usable height the answer cannot be checked against the
		// request; let the RPC path answer instead.
		return nil, 0, fmt.Errorf("%w: Keeper %s: %v", errGRPCNoAnswer, serviceMethod, err)
	}
	return response.data, served, nil
}

// grpcQueryError maps a gRPC status onto the errors the ABCI path returns for
// the same answer, so callers see no difference:
//
//   - NotFound is ErrNotFound and FailedPrecondition is ErrFailedPrecondition,
//     as the ABCI path reads them from the gRPC status the SDK writes into the
//     ABCI log;
//   - Unimplemented (no such service or method) reads as "unknown query path",
//     the ABCI wording that IsUnknownQueryPath and unsupportedQuery look for;
//   - every other answer from the application is a plain error;
//   - no answer at all wraps errGRPCNoAnswer.
func grpcQueryError(serviceMethod string, err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return fmt.Errorf("%w: Keeper %s: %v", errGRPCNoAnswer, serviceMethod, err)
	}
	detail := strings.TrimSpace(st.Message())
	switch st.Code() {
	case codes.NotFound:
		return ErrNotFound
	case codes.FailedPrecondition:
		return fmt.Errorf("%w: Keeper %s: %s", ErrFailedPrecondition, serviceMethod, detail)
	case codes.Unimplemented:
		return fmt.Errorf("Keeper %s gRPC query failed: unknown query path (Unimplemented): %s", serviceMethod, detail)
	case codes.InvalidArgument, codes.OutOfRange, codes.PermissionDenied, codes.Unauthenticated, codes.AlreadyExists:
		return fmt.Errorf("Keeper %s gRPC query failed (%s): %s", serviceMethod, st.Code(), detail)
	case codes.Unknown:
		// The SDK's own errors (cosmossdk.io/errors) travel as Unknown. The
		// height errors among them -- a height not committed yet, or the
		// moment inside Commit when no state carries the new header -- are
		// what the ABCI path never sees, because the ABCI lock orders the read
		// after the commit. Ask RPC rather than fail a read the old path
		// would have answered. Any other Unknown is the handler's answer.
		if strings.Contains(detail, "invalid height") {
			return fmt.Errorf("%w: Keeper %s: %s", errGRPCNoAnswer, serviceMethod, detail)
		}
		return fmt.Errorf("Keeper %s gRPC query failed (%s): %s", serviceMethod, st.Code(), detail)
	default:
		// Unavailable, DeadlineExceeded / Canceled of the per-call timeout,
		// ResourceExhausted, Internal, Aborted, DataLoss: transport or server
		// trouble, not an answer.
		return fmt.Errorf("%w: Keeper %s: %s: %s", errGRPCNoAnswer, serviceMethod, st.Code(), detail)
	}
}

// grpcServedHeight reads the height the SDK reports in the response header.
// An absent header is reported as 0 (no height), as an ABCI response without
// a height is.
func grpcServedHeight(header metadata.MD) (uint64, error) {
	values := header.Get(grpcBlockHeightHeader)
	if len(values) == 0 {
		return 0, nil
	}
	if len(values) != 1 {
		return 0, fmt.Errorf("node gRPC response carries %d %s headers", len(values), grpcBlockHeightHeader)
	}
	raw := strings.TrimSpace(values[0])
	served, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("decode gRPC response height %q: %w", raw, err)
	}
	return served, nil
}

// noteFallback logs a read that went back to CometBFT RPC, at most once per
// grpcFallbackLogInterval, with how many were not logged in between.
func (g *keeperGRPC) noteFallback(what string, err error) {
	g.logMu.Lock()
	now := time.Now()
	if !g.lastLogged.IsZero() && now.Sub(g.lastLogged) < grpcFallbackLogInterval {
		g.suppressed++
		g.logMu.Unlock()
		return
	}
	suppressed := g.suppressed
	g.suppressed = 0
	g.lastLogged = now
	g.logMu.Unlock()
	slog.Warn("keeper gRPC read fell back to CometBFT RPC", "grpc_endpoint", g.endpoint, "read", what, "err", err, "earlier_fallbacks_not_logged", suppressed)
}

// queryBytesGRPC is queryBytes over gRPC with the same height contract:
// height 0 is the latest committed state, any other height pins the read, and
// an answer served at another height than the pinned one is refused. ok is
// false when the read should be retried over CometBFT RPC.
func (c *KeeperABCIClient) queryBytesGRPC(ctx context.Context, g *keeperGRPC, serviceMethod string, height uint64, requestBytes []byte) (payload []byte, served uint64, ok bool, err error) {
	payload, served, err = g.invoke(ctx, serviceMethod, height, requestBytes)
	if err != nil {
		if errors.Is(err, errGRPCNoAnswer) {
			g.noteFallback(serviceMethod, err)
			return nil, 0, false, nil
		}
		return nil, 0, true, err
	}
	switch {
	case served == 0:
		served = height
	case height != 0 && served != height:
		return nil, 0, true, fmt.Errorf("Keeper %s was queried at height %d and answered at height %d", serviceMethod, height, served)
	}
	return payload, served, true, nil
}

// committedHeightGRPC reads the newest committed application height from the
// served-height header of an unpinned node Status call. The SDK sets that
// header to the committed multistore's latest version, which is the height
// /abci_info reports as last_block_height. ok is false when the read should
// be retried over /abci_info.
func (c *KeeperABCIClient) committedHeightGRPC(ctx context.Context, g *keeperGRPC) (height uint64, ok bool, err error) {
	_, served, err := g.invoke(ctx, grpcNodeStatusMethod, 0, nil)
	if err == nil && served == 0 {
		err = fmt.Errorf("%w: node Status response carries no %s header", errGRPCNoAnswer, grpcBlockHeightHeader)
	}
	if err != nil {
		if ctx.Err() != nil {
			return 0, true, err
		}
		// Any failure here -- including Unimplemented from a node without the
		// node service -- falls back: /abci_info always answers this.
		g.noteFallback("committed height", err)
		return 0, false, nil
	}
	return served, true, nil
}
