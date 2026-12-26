package chainclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	gproto "google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// fakeSDKGRPC stands in for the Cosmos SDK gRPC server: it reads the
// x-cosmos-block-height request header and echoes the served height in the
// response header, as baseapp RegisterGRPCServer does.
type fakeSDKGRPC struct {
	t         testing.TB
	committed uint64

	mu    sync.Mutex
	calls []fakeGRPCCall
	// answer returns the response bytes or a status error for one call.
	answer func(method string, height uint64, request []byte) ([]byte, error)
	// servedHeader overrides the served-height header; nil echoes the height.
	servedHeader func(height uint64) []string
}

type fakeGRPCCall struct {
	method        string
	height        uint64
	heightHeaders []string
	request       []byte
}

func (f *fakeSDKGRPC) handle(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	md, _ := metadata.FromIncomingContext(stream.Context())
	headers := md.Get(grpcBlockHeightHeader)
	var height uint64
	if len(headers) == 1 {
		parsed, err := strconv.ParseUint(headers[0], 10, 64)
		if err != nil {
			return status.Error(codes.InvalidArgument, "bad height header")
		}
		height = parsed
	}
	request := &rawFrame{}
	if err := stream.RecvMsg(request); err != nil {
		return err
	}
	f.mu.Lock()
	f.calls = append(f.calls, fakeGRPCCall{method: method, height: height, heightHeaders: headers, request: request.data})
	f.mu.Unlock()

	served := height
	if served == 0 {
		served = f.committed
	}
	header := []string{strconv.FormatUint(served, 10)}
	if f.servedHeader != nil {
		header = f.servedHeader(height)
	}
	if header != nil {
		if err := stream.SetHeader(metadata.MD{grpcBlockHeightHeader: header}); err != nil {
			return err
		}
	}
	payload, err := f.answer(method, height, request.data)
	if err != nil {
		return err
	}
	return stream.SendMsg(&rawFrame{data: payload})
}

func (f *fakeSDKGRPC) recorded() []fakeGRPCCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeGRPCCall(nil), f.calls...)
}

// startFakeSDKGRPC serves f over an in-memory listener and returns a dial
// option set that reaches it.
func startFakeSDKGRPC(t testing.TB, f *fakeSDKGRPC) []grpc.DialOption {
	t.Helper()
	f.t = t
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(f.handle))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
	}
}

// fakeCometRPC is the CometBFT RPC fallback: it counts /abci_query and
// /abci_info hits and answers each with fixed values.
type fakeCometRPC struct {
	server  *httptest.Server
	queries atomic.Int64
	infos   atomic.Int64
	value   []byte
	info    uint64
}

func startFakeCometRPC(t testing.TB, value []byte, committed uint64) *fakeCometRPC {
	t.Helper()
	f := &fakeCometRPC{value: value, info: committed}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/abci_info":
			f.infos.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": -1, "result": map[string]any{
				"response": map[string]any{"last_block_height": strconv.FormatUint(f.info, 10)},
			}})
		case "/abci_query":
			f.queries.Add(1)
			height := r.URL.Query().Get("height")
			if height == "" {
				height = strconv.FormatUint(f.info, 10)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": -1, "result": map[string]any{
				"response": map[string]any{"code": 0, "value": base64.StdEncoding.EncodeToString(f.value), "height": height},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func newGRPCTestClient(t testing.TB, rpc *fakeCometRPC, grpcNode *fakeSDKGRPC) *KeeperABCIClient {
	t.Helper()
	opts := startFakeSDKGRPC(t, grpcNode)
	client, err := NewKeeperABCIClient(rpc.server.URL).enableGRPCWithOptions("grpc://bufnet", "passthrough:///bufnet", opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// A pinned read carries its height in x-cosmos-block-height, the request bytes
// are the protobuf encoding the ABCI path sends, and the answer is decoded from
// the gRPC response -- the CometBFT RPC endpoint is never asked.
func TestGRPCStateReadPinsHeightAndSkipsABCI(t *testing.T) {
	want := &taskv1.QueryTaskRequest{TaskId: bytes.Repeat([]byte{0xab}, 32)}
	wantBytes, err := gproto.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	node := &fakeSDKGRPC{committed: 120, answer: func(method string, _ uint64, request []byte) ([]byte, error) {
		// Echo the request so the client decodes a real message from the reply.
		return request, nil
	}}
	rpc := startFakeCometRPC(t, nil, 120)
	client := newGRPCTestClient(t, rpc, node)

	var got taskv1.QueryTaskRequest
	served, err := client.queryServed(context.Background(), taskQuery+"Task", 117, want, &got)
	if err != nil {
		t.Fatal(err)
	}
	if served != 117 {
		t.Fatalf("served height = %d, want the pinned 117", served)
	}
	if !bytes.Equal(got.GetTaskId(), want.GetTaskId()) {
		t.Fatalf("decoded task_id = %x, want %x", got.GetTaskId(), want.GetTaskId())
	}
	calls := node.recorded()
	if len(calls) != 1 {
		t.Fatalf("gRPC calls = %d, want 1", len(calls))
	}
	if calls[0].method != "/task.v1.Query/Task" {
		t.Fatalf("gRPC method = %q", calls[0].method)
	}
	if len(calls[0].heightHeaders) != 1 || calls[0].heightHeaders[0] != "117" {
		t.Fatalf("height header = %q, want [117]", calls[0].heightHeaders)
	}
	if !bytes.Equal(calls[0].request, wantBytes) {
		t.Fatalf("request bytes = %x, want %x", calls[0].request, wantBytes)
	}
	if rpc.queries.Load() != 0 || rpc.infos.Load() != 0 {
		t.Fatalf("CometBFT RPC was asked %d abci_query / %d abci_info, want none", rpc.queries.Load(), rpc.infos.Load())
	}
}

// An unpinned read sends no height header and reports the height the node says
// it served, as the ABCI path reports the ABCI response height.
func TestGRPCStateReadLatestReportsServedHeight(t *testing.T) {
	node := &fakeSDKGRPC{committed: 450, answer: func(string, uint64, []byte) ([]byte, error) { return []byte{0x0a, 0x01, 0x07}, nil }}
	rpc := startFakeCometRPC(t, nil, 450)
	client := newGRPCTestClient(t, rpc, node)

	payload, served, err := client.queryBytes(context.Background(), bankBalanceQuery, 0, []byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	if served != 450 || !bytes.Equal(payload, []byte{0x0a, 0x01, 0x07}) {
		t.Fatalf("served %d payload %x, want 450 and the node's bytes", served, payload)
	}
	if calls := node.recorded(); len(calls) != 1 || len(calls[0].heightHeaders) != 0 {
		t.Fatalf("calls = %+v, want one call without a height header", calls)
	}
}

// A pinned read answered at another height is refused, exactly as on the ABCI
// path; a reply without a height header keeps the pinned height.
func TestGRPCStateReadServedHeightContract(t *testing.T) {
	node := &fakeSDKGRPC{committed: 90, answer: func(string, uint64, []byte) ([]byte, error) { return nil, nil }}
	node.servedHeader = func(uint64) []string { return []string{"89"} }
	rpc := startFakeCometRPC(t, nil, 90)
	client := newGRPCTestClient(t, rpc, node)
	if _, _, err := client.queryBytes(context.Background(), bankBalanceQuery, 88, nil); err == nil || !strings.Contains(err.Error(), "queried at height 88 and answered at height 89") {
		t.Fatalf("err = %v, want a served-height mismatch", err)
	}
	if rpc.queries.Load() != 0 {
		t.Fatal("a mismatched answer must be refused, not retried over RPC")
	}

	node.servedHeader = func(uint64) []string { return nil }
	_, served, err := client.queryBytes(context.Background(), bankBalanceQuery, 88, nil)
	if err != nil || served != 88 {
		t.Fatalf("served %d err %v, want the pinned 88 when the node reports no height", served, err)
	}
}

// Answers from the application keep the ABCI path's meaning and are final:
// NotFound is ErrNotFound, FailedPrecondition is ErrFailedPrecondition,
// Unimplemented reads as an unknown query path. None of them goes to RPC.
func TestGRPCStateReadMapsApplicationAnswers(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		check func(error) bool
	}{
		{"not found", status.Error(codes.NotFound, "task not found"), func(err error) bool { return errors.Is(err, ErrNotFound) }},
		{"failed precondition", status.Error(codes.FailedPrecondition, "window header waits for its beacon"), func(err error) bool {
			return errors.Is(err, ErrFailedPrecondition) && strings.Contains(err.Error(), "waits for its beacon")
		}},
		{"unimplemented", status.Error(codes.Unimplemented, "unknown service task.v1.Query"), func(err error) bool {
			return IsUnknownQueryPath(err) && unsupportedQuery(err)
		}},
		{"invalid argument", status.Error(codes.InvalidArgument, "task_id must be 32 bytes"), func(err error) bool {
			return err != nil && !errors.Is(err, ErrNotFound) && !IsRetryable(err) && strings.Contains(err.Error(), "task_id must be 32 bytes")
		}},
		{"handler error", status.Error(codes.Unknown, "task has no assignment"), func(err error) bool {
			return err != nil && !errors.Is(err, ErrNotFound) && strings.Contains(err.Error(), "task has no assignment")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := &fakeSDKGRPC{committed: 10, answer: func(string, uint64, []byte) ([]byte, error) { return nil, tc.err }}
			rpc := startFakeCometRPC(t, []byte{0x01}, 10)
			client := newGRPCTestClient(t, rpc, node)
			_, _, err := client.queryBytes(context.Background(), taskQuery+"Task", 0, nil)
			if !tc.check(err) {
				t.Fatalf("err = %v", err)
			}
			if rpc.queries.Load() != 0 {
				t.Fatal("an application answer was retried over CometBFT RPC")
			}
		})
	}
}

// A gRPC call that gets no answer -- the node unreachable or failing, or the
// SDK's transient invalid-height refusal during Commit -- is retried once over
// /abci_query, and the RPC answer is returned.
func TestGRPCStateReadFallsBackToABCIWithoutAnAnswer(t *testing.T) {
	for _, failure := range []error{
		status.Error(codes.Unavailable, "connection refused"),
		status.Error(codes.Internal, "stream terminated"),
		status.Error(codes.ResourceExhausted, "too many streams"),
		status.Error(codes.Unknown, "context did not contain latest block height in either check state or finalize block state (41): invalid height"),
	} {
		t.Run(status.Code(failure).String(), func(t *testing.T) {
			node := &fakeSDKGRPC{committed: 41, answer: func(string, uint64, []byte) ([]byte, error) { return nil, failure }}
			rpc := startFakeCometRPC(t, []byte{0x08, 0x05}, 41)
			client := newGRPCTestClient(t, rpc, node)
			payload, served, err := client.queryBytes(context.Background(), bankBalanceQuery, 40, nil)
			if err != nil {
				t.Fatal(err)
			}
			if served != 40 || !bytes.Equal(payload, []byte{0x08, 0x05}) {
				t.Fatalf("served %d payload %x, want the RPC answer at 40", served, payload)
			}
			if rpc.queries.Load() != 1 {
				t.Fatalf("abci_query hits = %d, want 1", rpc.queries.Load())
			}
		})
	}
}

// An unreachable gRPC endpoint degrades to CometBFT RPC rather than failing
// reads.
func TestGRPCStateReadUnreachableEndpointFallsBack(t *testing.T) {
	rpc := startFakeCometRPC(t, []byte{0x10, 0x01}, 7)
	client, err := NewKeeperABCIClient(rpc.server.URL).enableGRPCWithOptions("grpc://down", "passthrough:///down",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return nil, errors.New("dial refused") }))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload, _, err := client.queryBytes(ctx, bankBalanceQuery, 0, nil)
	if err != nil || !bytes.Equal(payload, []byte{0x10, 0x01}) {
		t.Fatalf("payload %x err %v, want the RPC answer", payload, err)
	}
	height, err := client.CommittedHeight(ctx)
	if err != nil || height != 7 {
		t.Fatalf("committed height %d err %v, want 7 from /abci_info", height, err)
	}
}

// A caller that gives up is not retried over RPC.
func TestGRPCStateReadCallerCancelIsNotRetried(t *testing.T) {
	release := make(chan struct{})
	node := &fakeSDKGRPC{committed: 3, answer: func(string, uint64, []byte) ([]byte, error) { <-release; return nil, nil }}
	rpc := startFakeCometRPC(t, nil, 3)
	client := newGRPCTestClient(t, rpc, node)
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := client.queryBytes(ctx, bankBalanceQuery, 0, nil); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the caller's deadline", err)
	}
	if rpc.queries.Load() != 0 {
		t.Fatal("a cancelled read was retried over CometBFT RPC")
	}
}

// The committed height comes from the served-height header of an unpinned node
// Status call, not /abci_info; a node that cannot answer it falls back to
// /abci_info.
func TestGRPCCommittedHeight(t *testing.T) {
	node := &fakeSDKGRPC{committed: 3071, answer: func(method string, _ uint64, _ []byte) ([]byte, error) {
		if method != grpcNodeStatusMethod {
			t.Errorf("committed height read called %q", method)
		}
		return nil, nil
	}}
	rpc := startFakeCometRPC(t, nil, 1)
	client := newGRPCTestClient(t, rpc, node)
	height, err := client.CommittedHeight(context.Background())
	if err != nil || height != 3071 {
		t.Fatalf("committed height %d err %v, want 3071", height, err)
	}
	if calls := node.recorded(); len(calls) != 1 || len(calls[0].heightHeaders) != 0 {
		t.Fatalf("calls = %+v, want one unpinned Status call", calls)
	}
	if rpc.infos.Load() != 0 {
		t.Fatal("/abci_info was asked")
	}

	for name, setup := range map[string]func(*fakeSDKGRPC){
		"unimplemented": func(f *fakeSDKGRPC) {
			f.answer = func(string, uint64, []byte) ([]byte, error) {
				return nil, status.Error(codes.Unimplemented, "unknown service")
			}
		},
		"no header": func(f *fakeSDKGRPC) {
			f.answer = func(string, uint64, []byte) ([]byte, error) { return nil, nil }
			f.servedHeader = func(uint64) []string { return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			node := &fakeSDKGRPC{committed: 3071}
			setup(node)
			rpc := startFakeCometRPC(t, nil, 3070)
			client := newGRPCTestClient(t, rpc, node)
			height, err := client.CommittedHeight(context.Background())
			if err != nil || height != 3070 {
				t.Fatalf("committed height %d err %v, want 3070 from /abci_info", height, err)
			}
			if rpc.infos.Load() != 1 {
				t.Fatalf("/abci_info hits = %d, want 1", rpc.infos.Load())
			}
		})
	}
}

// Through the read cache, a pinned read uses the gRPC committed height and the
// gRPC pinned read, with no CometBFT RPC traffic at all.
func TestGRPCReadCachePinnedReadNeverTouchesABCI(t *testing.T) {
	node := &fakeSDKGRPC{committed: 64, answer: func(method string, _ uint64, request []byte) ([]byte, error) {
		if method == grpcNodeStatusMethod {
			return nil, nil
		}
		return request, nil
	}}
	rpc := startFakeCometRPC(t, nil, 1)
	client := newGRPCTestClient(t, rpc, node)
	client.EnableReadCache(time.Second)
	height, err := client.CommittedHeight(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := &taskv1.QueryTaskRequest{TaskId: []byte{1, 2, 3}}
	var got taskv1.QueryTaskRequest
	if served, err := client.queryServed(context.Background(), taskQuery+"Task", height, want, &got); err != nil || served != 64 {
		t.Fatalf("served %d err %v", served, err)
	}
	if rpc.queries.Load()+rpc.infos.Load() != 0 {
		t.Fatal("CometBFT RPC was asked")
	}
}

// Without a gRPC endpoint the client keeps the old CometBFT RPC path.
func TestEnableGRPCEmptyEndpointKeepsABCI(t *testing.T) {
	rpc := startFakeCometRPC(t, []byte{0x01}, 5)
	client, err := NewKeeperABCIClient(rpc.server.URL).EnableGRPC("  ", nil)
	if err != nil {
		t.Fatal(err)
	}
	if client.GRPCEnabled() {
		t.Fatal("an empty endpoint enabled gRPC")
	}
	if _, _, err := client.queryBytes(context.Background(), bankBalanceQuery, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CommittedHeight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rpc.queries.Load() != 1 || rpc.infos.Load() != 1 {
		t.Fatalf("abci_query %d abci_info %d, want 1 and 1", rpc.queries.Load(), rpc.infos.Load())
	}
}

func TestEnableGRPCRejectsEndpointWithoutScheme(t *testing.T) {
	for _, endpoint := range []string{"62.84.178.46:9443", "grpcs://host", "tcp://host:9090", "grpcs://host:9443/path"} {
		if _, err := NewKeeperABCIClient("http://127.0.0.1:26657").EnableGRPC(endpoint, nil); err == nil {
			t.Fatalf("EnableGRPC(%q) accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"grpcs://node.example:9443", "grpc://127.0.0.1:9090"} {
		client, err := NewKeeperABCIClient("http://127.0.0.1:26657").EnableGRPC(endpoint, nil)
		if err != nil || !client.GRPCEnabled() {
			t.Fatalf("EnableGRPC(%q) = %v", endpoint, err)
		}
		_ = client.Close()
	}
}

func TestGRPCServedHeightHeader(t *testing.T) {
	for _, tc := range []struct {
		values []string
		want   uint64
		ok     bool
	}{
		{nil, 0, true}, {[]string{"12"}, 12, true}, {[]string{" 12 "}, 12, true},
		{[]string{"x"}, 0, false}, {[]string{"1", "2"}, 0, false},
	} {
		md := metadata.MD{}
		if tc.values != nil {
			md[grpcBlockHeightHeader] = tc.values
		}
		got, err := grpcServedHeight(md)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("%q: got %d err %v", tc.values, got, err)
		}
	}
}

func TestRawCodecRoundTrip(t *testing.T) {
	payload, _ := hex.DecodeString("0a0301020312")
	encoded, err := rawCodec{}.Marshal(&rawFrame{data: payload})
	if err != nil || !bytes.Equal(encoded, payload) {
		t.Fatalf("marshal = %x, %v", encoded, err)
	}
	var out rawFrame
	if err := (rawCodec{}).Unmarshal(encoded, &out); err != nil || !bytes.Equal(out.data, payload) {
		t.Fatalf("unmarshal = %x, %v", out.data, err)
	}
	if _, err := (rawCodec{}).Marshal("not a frame"); err == nil {
		t.Fatal("marshalled a non-frame")
	}
}

// With several nodes a gRPC read goes to the node in use. One that is out when
// its node is left, or that finds a node without a gRPC endpoint, is answered
// over CometBFT RPC.
func TestGRPCStateReadsFollowTheNodeInUse(t *testing.T) {
	rpc := startFakeCometRPC(t, nil, 900)
	client := NewKeeperABCIClient(rpc.server.URL)
	var conns []*grpc.ClientConn
	for _, height := range []uint64{100, 200} {
		opts := append(startFakeSDKGRPC(t, &fakeSDKGRPC{committed: height, answer: func(string, uint64, []byte) ([]byte, error) { return nil, nil }}), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(grpcMaxRecvMsgSize)))
		conn, err := grpc.NewClient("passthrough:///bufnet", opts...)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	inUse, left, held := 0, context.Background(), 0
	client.grpcReads = newKeeperGRPCNodes("test", append(conns, nil), func() (int, context.Context, func()) {
		held++
		return inUse, left, func() { held-- }
	})
	t.Cleanup(func() { _ = client.Close() })
	read := func(want uint64) {
		t.Helper()
		got, err := client.readCommittedHeight(context.Background())
		if err != nil || got != want {
			t.Fatalf("node %d: height %d, %v; want %d", inUse, got, err, want)
		}
	}
	read(100)
	inUse = 1
	read(200)
	gone, leave := context.WithCancel(context.Background())
	leave()
	left = gone
	read(900)
	inUse, left = 2, context.Background()
	read(900)
	if held != 0 {
		t.Fatalf("%d reads still hold their node", held)
	}
}

// A node whose gRPC port drops packets, or whose connection is up but stays
// silent, does not slow reads down: they go to CometBFT RPC.
func TestGRPCStateReadsDoNotWaitForANodeThatDoesNotAnswer(t *testing.T) {
	rpc := startFakeCometRPC(t, nil, 900)
	dropped, err := grpc.NewClient("passthrough:///dropped", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }))
	if err != nil {
		t.Fatal(err)
	}
	wake := make(chan struct{})
	silent, err := grpc.NewClient("passthrough:///bufnet", startFakeSDKGRPC(t, &fakeSDKGRPC{committed: 100, answer: func(string, uint64, []byte) ([]byte, error) { <-wake; return nil, nil }})...)
	if err != nil {
		t.Fatal(err)
	}
	inUse := 0
	client := NewKeeperABCIClient(rpc.server.URL)
	client.grpcReads = newKeeperGRPCNodes("test", []*grpc.ClientConn{dropped, silent}, func() (int, context.Context, func()) { return inUse, context.Background(), func() {} })
	t.Cleanup(func() { close(wake); _ = client.Close() })
	read := func(limit time.Duration) {
		t.Helper()
		start := time.Now()
		got, err := client.readCommittedHeight(context.Background())
		if err != nil || got != 900 || time.Since(start) > limit {
			t.Fatalf("node %d: height %d, %v after %s", inUse, got, err, time.Since(start))
		}
	}
	for range 5 {
		read(500 * time.Millisecond)
	}
	inUse = 1
	read(grpcAnswerWait + time.Second) // the one read that finds out
	for range 5 {
		read(500 * time.Millisecond)
	}
}
