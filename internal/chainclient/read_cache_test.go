package chainclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// fakeKeeperNode answers /abci_info and CurrentServiceKey queries in memory, so
// these tests open no listener.
type fakeKeeperNode struct {
	t         *testing.T
	height    atomic.Uint64
	failInfo  atomic.Bool
	failNext  atomic.Int64
	infoCalls atomic.Int64
	keyCalls  atomic.Int64
	gate      chan struct{}
	keyGate   chan struct{}
	failKey   atomic.Int64
	binding   func(participant sharedv1.ParticipantType, operator string) *hubv1.CurrentServiceKeyViewV1
}

func (n *fakeKeeperNode) RoundTrip(r *http.Request) (*http.Response, error) {
	encode := func(result any) (*http.Response, error) {
		body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": -1, "result": result})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	}
	switch r.URL.Path {
	case "/abci_info":
		n.infoCalls.Add(1)
		if n.gate != nil {
			<-n.gate
		}
		if n.failInfo.Load() || n.failNext.Add(-1) >= 0 {
			return &http.Response{StatusCode: http.StatusBadGateway, Status: "502 Bad Gateway", Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}}, nil
		}
		return encode(map[string]any{"response": map[string]any{"last_block_height": strconv.FormatUint(n.height.Load(), 10)}})
	case "/abci_query":
		n.keyCalls.Add(1)
		if n.keyGate != nil {
			<-n.keyGate
		}
		if n.failKey.Add(-1) >= 0 {
			return &http.Response{StatusCode: http.StatusBadGateway, Status: "502 Bad Gateway", Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}}, nil
		}
		var request hubv1.QueryCurrentServiceKeyRequest
		if err := decodeTestABCIData(r.URL.Query().Get("data"), &request); err != nil {
			n.t.Errorf("decode request: %v", err)
		}
		payload, err := marshalTestProto(&hubv1.QueryCurrentServiceKeyResponse{Binding: n.binding(request.ParticipantType, request.OperatorAddress)})
		if err != nil {
			n.t.Fatalf("marshal binding: %v", err)
		}
		return encode(map[string]any{"response": map[string]any{
			"code":   0,
			"value":  base64.StdEncoding.EncodeToString(payload),
			"height": r.URL.Query().Get("height"),
		}})
	}
	return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}}, nil
}

func newFakeKeeperNode(t *testing.T, height uint64) *fakeKeeperNode {
	node := &fakeKeeperNode{t: t}
	node.height.Store(height)
	node.binding = func(participant sharedv1.ParticipantType, operator string) *hubv1.CurrentServiceKeyViewV1 {
		binding := commitBoundaryBinding()
		binding.ParticipantType = participant
		binding.OperatorAddress = operator
		if participant == sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER {
			binding.ParticipantStatus = &hubv1.CurrentServiceKeyViewV1_BuilderServiceKeyStatus{BuilderServiceKeyStatus: hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE}
		}
		return binding
	}
	return node
}

func TestCommittedHeightReadsEveryTimeWithoutReadCache(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node)
	for i := 0; i < 3; i++ {
		if _, err := client.CommittedHeight(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := node.infoCalls.Load(); got != 3 {
		t.Fatalf("abci_info calls = %d, want 3", got)
	}
}

func TestCommittedHeightReusedWithinMaxAge(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	for i := 0; i < 3; i++ {
		height, err := client.CommittedHeight(context.Background())
		if err != nil || height != 100 {
			t.Fatalf("height = %d, %v", height, err)
		}
	}
	if got := node.infoCalls.Load(); got != 1 {
		t.Fatalf("abci_info calls = %d, want 1", got)
	}
}

func TestCommittedHeightRereadAfterMaxAge(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Nanosecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 100 {
		t.Fatalf("first height = %d", height)
	}
	node.height.Store(101)
	time.Sleep(time.Millisecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 101 {
		t.Fatalf("second height = %d, want 101", height)
	}
	if got := node.infoCalls.Load(); got != 2 {
		t.Fatalf("abci_info calls = %d, want 2", got)
	}
}

// A caller that allows an older height keeps reusing the cached one past the
// client's own max age; a caller without that allowance still rereads.
func TestCommittedHeightReusedWithinTheCallersLongerMaxAge(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Nanosecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 100 {
		t.Fatalf("first height = %d", height)
	}
	node.height.Store(101)
	time.Sleep(time.Millisecond)
	if height, _ := client.CommittedHeight(WithHeightMaxAge(context.Background(), time.Hour)); height != 100 {
		t.Fatalf("height with a longer max age = %d, want the cached 100", height)
	}
	if got := node.infoCalls.Load(); got != 1 {
		t.Fatalf("abci_info calls = %d, want 1", got)
	}
	if height, _ := client.CommittedHeight(context.Background()); height != 101 {
		t.Fatalf("height without it = %d, want 101", height)
	}
	// A required minimum still wins over the allowance.
	if height, _ := client.CommittedHeight(WithMinCommittedHeight(WithHeightMaxAge(context.Background(), time.Hour), 101)); height != 101 {
		t.Fatalf("height with a minimum = %d, want 101", height)
	}
}

func TestCommittedHeightRefusesLowerHeightOnlyWithinGuard(t *testing.T) {
	node := newFakeKeeperNode(t, 101)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(20 * time.Millisecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 101 {
		t.Fatalf("first height = %d", height)
	}
	// A replica one block behind: refused while the higher height is recent.
	node.height.Store(99)
	time.Sleep(30 * time.Millisecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 101 {
		t.Fatalf("height within guard = %d, want 101", height)
	}
	// Still low after the guard window: a reset chain, accepted.
	time.Sleep(heightGuardFactor * 20 * time.Millisecond)
	if height, _ := client.CommittedHeight(context.Background()); height != 99 {
		t.Fatalf("height after guard = %d, want 99", height)
	}
}

func TestCommittedHeightWaiterRereadsAfterSharedFailure(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.gate = make(chan struct{})
	node.failNext.Store(1)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	leaderDone := make(chan error, 1)
	go func() {
		_, err := client.CommittedHeight(context.Background())
		leaderDone <- err
	}()
	for node.infoCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	waiterDone := make(chan uint64, 1)
	go func() {
		height, _ := client.CommittedHeight(context.Background())
		waiterDone <- height
	}()
	time.Sleep(20 * time.Millisecond)
	// The shared read fails; the waiter then reads for itself and succeeds.
	close(node.gate)
	if err := <-leaderDone; err == nil {
		t.Fatal("leader read should have failed")
	}
	if height := <-waiterDone; height != 100 {
		t.Fatalf("waiter height = %d, want 100", height)
	}
}

func TestCommittedHeightWaiterHonoursItsContext(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.gate = make(chan struct{})
	defer close(node.gate)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	go func() { _, _ = client.CommittedHeight(context.Background()) }()
	for node.infoCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := client.CommittedHeight(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestCommittedHeightConcurrentCallersShareOneRead(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.gate = make(chan struct{})
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	var wg sync.WaitGroup
	results := make([]uint64, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = client.CommittedHeight(context.Background())
		}(i)
	}
	// Let every caller reach the in-flight read before it completes.
	for node.infoCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(node.gate)
	wg.Wait()
	for i, height := range results {
		if height != 100 {
			t.Fatalf("caller %d height = %d", i, height)
		}
	}
	if got := node.infoCalls.Load(); got != 1 {
		t.Fatalf("abci_info calls = %d, want 1", got)
	}
}

func TestCommittedHeightFailureIsNotCached(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.failInfo.Store(true)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	if _, err := client.CommittedHeight(context.Background()); err == nil {
		t.Fatal("expected the failed read to surface")
	}
	node.failInfo.Store(false)
	height, err := client.CommittedHeight(context.Background())
	if err != nil || height != 100 {
		t.Fatalf("height = %d, %v", height, err)
	}
	if got := node.infoCalls.Load(); got != 2 {
		t.Fatalf("abci_info calls = %d, want 2", got)
	}
}

func TestServiceKeyReusedAtSameCommittedHeight(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	for i := 0; i < 3; i++ {
		binding, height, err := client.CommittedCurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator")
		if err != nil || height != 100 || binding.OperatorAddress != "trueopen1operator" {
			t.Fatalf("binding = %#v height = %d err = %v", binding, height, err)
		}
		if _, err := client.CurrentServiceKey(context.Background(), ParticipantTypeBuilder, "trueopen1builder", 0); err != nil {
			t.Fatal(err)
		}
	}
	if got := node.infoCalls.Load(); got != 1 {
		t.Fatalf("abci_info calls = %d, want 1", got)
	}
	if got := node.keyCalls.Load(); got != 2 {
		t.Fatalf("CurrentServiceKey queries = %d, want 2 (one per identity)", got)
	}
}

func TestServiceKeyRereadWhenHeightMoves(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Nanosecond)
	if _, _, err := client.CommittedCurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator"); err != nil {
		t.Fatal(err)
	}
	// The key is revoked in block 101; the next read must see it.
	node.height.Store(101)
	node.binding = func(participant sharedv1.ParticipantType, operator string) *hubv1.CurrentServiceKeyViewV1 {
		binding := commitBoundaryBinding()
		binding.ParticipantStatus = &hubv1.CurrentServiceKeyViewV1_CortexServiceKeyStatus{CortexServiceKeyStatus: hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_REVOKED}
		return binding
	}
	time.Sleep(time.Millisecond)
	binding, height, err := client.CommittedCurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator")
	if err != nil {
		t.Fatal(err)
	}
	if height != 101 || binding.Status != "REVOKED" {
		t.Fatalf("height = %d status = %q, want 101 REVOKED", height, binding.Status)
	}
	if got := node.keyCalls.Load(); got != 2 {
		t.Fatalf("CurrentServiceKey queries = %d, want 2", got)
	}
}

func TestServiceKeyMemoKeepsOnlyRecentHeights(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	for height := uint64(100); height < 110; height++ {
		if _, err := client.CurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator", height); err != nil {
			t.Fatal(err)
		}
	}
	client.readCache.mu.Lock()
	size := len(client.readCache.serviceKeys)
	client.readCache.mu.Unlock()
	if size != serviceKeyMemoHeights {
		t.Fatalf("memo entries = %d, want %d", size, serviceKeyMemoHeights)
	}
}

func TestEnableConnectionPoolRaisesIdleConnsPerHost(t *testing.T) {
	client := NewKeeperABCIClientWithTransport("http://node", &http.Transport{}).EnableConnectionPool()
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", client.http.Transport)
	}
	if transport.MaxIdleConnsPerHost != keeperIdleConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost = %d, want %d", transport.MaxIdleConnsPerHost, keeperIdleConnsPerHost)
	}
}

func decodeTestABCIData(data string, message proto.Message) error {
	raw, err := hex.DecodeString(strings.TrimPrefix(data, "0x"))
	if err != nil {
		return err
	}
	return proto.Unmarshal(raw, message)
}

func TestCommittedHeightHonoursMinimumFromContext(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	if height, _ := client.CommittedHeight(context.Background()); height != 100 {
		t.Fatalf("first height = %d", height)
	}
	// Block 101 has committed and an event from it is being checked: the cached
	// 100 must not be used for it.
	node.height.Store(101)
	height, err := client.CommittedHeight(WithMinCommittedHeight(context.Background(), 101))
	if err != nil || height != 101 {
		t.Fatalf("height with minimum = %d, %v; want 101", height, err)
	}
	if got := node.infoCalls.Load(); got != 2 {
		t.Fatalf("abci_info calls = %d, want 2", got)
	}
	// The fresh read also refreshed the cache for ordinary callers.
	if height, _ := client.CommittedHeight(context.Background()); height != 101 {
		t.Fatalf("height after refresh = %d, want 101", height)
	}
	// A minimum already met is served from the cache.
	if height, _ := client.CommittedHeight(WithMinCommittedHeight(context.Background(), 100)); height != 101 {
		t.Fatalf("height with met minimum = %d", height)
	}
	if got := node.infoCalls.Load(); got != 2 {
		t.Fatalf("abci_info calls = %d, want still 2", got)
	}
}

func TestServiceKeyWithMinimumReadsAtNewHeight(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	if _, _, err := client.CommittedCurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator"); err != nil {
		t.Fatal(err)
	}
	node.height.Store(101)
	_, height, err := client.CommittedCurrentServiceKey(WithMinCommittedHeight(context.Background(), 101), ParticipantTypeCortexNode, "trueopen1operator")
	if err != nil || height != 101 {
		t.Fatalf("height = %d, %v; want 101", height, err)
	}
}

func TestCommittedHeightBelowMinimumIsRetryable(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	if _, err := client.CommittedHeight(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The event is from block 101 but the node still answers 100.
	_, err := client.CommittedHeight(WithMinCommittedHeight(context.Background(), 101))
	if err == nil || !IsRetryable(err) {
		t.Fatalf("err = %v, want a retryable error", err)
	}
	client.readCache.mu.Lock()
	cached := client.readCache.height
	client.readCache.mu.Unlock()
	if cached != 100 {
		t.Fatalf("cached height = %d, want 100", cached)
	}
}

func TestRunReadsReportsErrorsInListedOrder(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	for _, parallel := range []bool{false, true} {
		client := NewKeeperABCIClientWithTransport("http://node", newFakeKeeperNode(t, 1))
		if parallel {
			client.EnableParallelReads()
		}
		ran := atomic.Int64{}
		errs := client.runReads(
			func() error { ran.Add(1); time.Sleep(10 * time.Millisecond); return first },
			func() error { ran.Add(1); return second },
		)
		if got := firstError(errs); got != first {
			t.Fatalf("parallel=%v first error = %v, want %v", parallel, got, first)
		}
		want := int64(1)
		if parallel {
			want = 2
		}
		if ran.Load() != want {
			t.Fatalf("parallel=%v ran %d reads, want %d", parallel, ran.Load(), want)
		}
	}
}

// keyCallers starts n concurrent CommittedCurrentServiceKey reads for one
// identity once the committed height is cached, and waits until the first has
// reached the node.
func keyCallers(ctx context.Context, t *testing.T, client *KeeperABCIClient, node *fakeKeeperNode, n int) (wait func() []error) {
	t.Helper()
	if _, err := client.CommittedHeight(context.Background()); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			_, _, errs[i] = client.CommittedCurrentServiceKey(ctx, ParticipantTypeCortexNode, "trueopen1operator")
		})
	}
	for node.keyCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	return func() []error { wg.Wait(); return errs }
}

func TestServiceKeyConcurrentCallersShareOneRead(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.keyGate = make(chan struct{})
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	wait := keyCallers(context.Background(), t, client, node, 8)
	close(node.keyGate)
	for i, err := range wait() {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if got := node.keyCalls.Load(); got != 1 {
		t.Fatalf("CurrentServiceKey queries = %d, want 1", got)
	}
}

func TestServiceKeyWaiterRereadsAfterSharedFailure(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.keyGate = make(chan struct{})
	node.failKey.Store(1)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	wait := keyCallers(context.Background(), t, client, node, 2)
	close(node.keyGate)
	errs := wait()
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	// The caller whose read failed sees the failure; the waiter reads again
	// for itself and succeeds. The failure is not kept.
	if failed != 1 {
		t.Fatalf("errors = %v, want exactly the shared read's failure", errs)
	}
	if got := node.keyCalls.Load(); got != 2 {
		t.Fatalf("CurrentServiceKey queries = %d, want 2", got)
	}
}

func TestServiceKeyWaiterHonoursItsContext(t *testing.T) {
	node := newFakeKeeperNode(t, 100)
	node.keyGate = make(chan struct{})
	defer close(node.keyGate)
	client := NewKeeperABCIClientWithTransport("http://node", node).EnableReadCache(time.Hour)
	if _, err := client.CommittedHeight(context.Background()); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _, _ = client.CommittedCurrentServiceKey(context.Background(), ParticipantTypeCortexNode, "trueopen1operator")
	}()
	for node.keyCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := client.CommittedCurrentServiceKey(ctx, ParticipantTypeCortexNode, "trueopen1operator"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter error = %v, want its own deadline", err)
	}
}
