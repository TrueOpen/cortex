package txclient

import (
	"context"
	"errors"
	"testing"
)

type fixedHeights struct {
	heights []uint64
	calls   int
}

func (h *fixedHeights) CommittedHeight(context.Context) (uint64, error) {
	h.calls++
	if len(h.heights) == 0 {
		return 0, errors.New("no height")
	}
	height := h.heights[0]
	if len(h.heights) > 1 {
		h.heights = h.heights[1:]
	}
	return height, nil
}

func deadlineBroadcaster(signer *recordingSigner, rpc *scriptedRPC, heights HeightReader, lifecycle LifecycleRecorder) *Broadcaster {
	return NewBroadcaster(BroadcasterConfig{
		ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 500, FeeDenom: "uctx", GasLimit: 200000,
		Signer: signer, RPC: rpc, Confirmer: confirmAlways(), Heights: heights, Lifecycle: lifecycle,
	})
}

func commitRequest(t *testing.T, deadline, window uint64) Request {
	return Request{
		TaskID: "task-1", Kind: MsgSubmitVerifyCommit, Payload: validPayload(t, MsgSubmitVerifyCommit),
		FeeCap: Coin{Amount: 100, Denom: "uctx"}, DeadlineHeight: deadline, WindowCloseHeight: window,
		MaterialDigest: digest("commit"),
	}
}

// A commit whose deadline the chain has already reached is dropped before it
// is signed: nothing is broadcast, and the error says the window closed.
func TestBroadcasterDropsATxWhoseDeadlinePassedBeforeSigning(t *testing.T) {
	for _, height := range []uint64{2430622, 2430674} { // at the deadline nothing can land in a block <= it
		signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
		rpc := &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}
		b := deadlineBroadcaster(signer, rpc, &fixedHeights{heights: []uint64{height}}, nil)
		_, err := b.Submit(context.Background(), commitRequest(t, 2430622, 0))
		var passed *DeadlinePassedError
		if !errors.As(err, &passed) || !IsDeadlinePassed(err) {
			t.Fatalf("height %d: error = %v, want a DeadlinePassedError", height, err)
		}
		if passed.Height != height || passed.DeadlineHeight != 2430622 || passed.TxHash != "" {
			t.Fatalf("height %d: %+v", height, passed)
		}
		if len(signer.requests) != 0 || len(rpc.broadcasts) != 0 {
			t.Fatalf("height %d: signed %d, broadcast %d; want nothing", height, len(signer.requests), len(rpc.broadcasts))
		}
	}
}

// A height below the deadline signs the request's own deadline, unchanged.
func TestBroadcasterSignsTheDeadlineWhileItIsAhead(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	rpc := &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}
	b := deadlineBroadcaster(signer, rpc, &fixedHeights{heights: []uint64{2430600}}, nil)
	obs, err := b.Submit(context.Background(), commitRequest(t, 2430622, 0))
	if err != nil || !obs.Accepted {
		t.Fatalf("Submit = %+v, %v", obs, err)
	}
	if len(signer.requests) != 1 || signer.requests[0].DeadlineHeight != 2430622 || obs.DeadlineHeight != 2430622 {
		t.Fatalf("signed %+v", signer.requests)
	}
}

// The chain's code 30 refusal (block height past the timeout height) is final
// for that bound: with no window beyond it the message is dropped after one
// broadcast, not signed and broadcast again with the same height.
func TestBroadcasterDoesNotRetryATimeoutHeightRefusal(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	lifecycle := &recordingLifecycle{}
	rpc := &scriptedRPC{
		account: Account{Address: "cortex1operator", Sequence: 7},
		results: []BroadcastResult{{Code: CodeTxTimeoutHeight, TxHash: "B38AA621",
			Log: "block height: 2430674, timeout height: 2430622: tx timeout height"}},
	}
	// No height reader: the refusal itself is how the node learns the height.
	b := deadlineBroadcaster(signer, rpc, nil, lifecycle)
	obs, err := b.Submit(context.Background(), commitRequest(t, 2430622, 0))
	var passed *DeadlinePassedError
	if !errors.As(err, &passed) {
		t.Fatalf("error = %v, want a DeadlinePassedError", err)
	}
	if passed.Height != 2430674 || passed.TxHash != "B38AA621" || !obs.Rejected || obs.Status != LifecycleRejected {
		t.Fatalf("error %+v, observation %+v", passed, obs)
	}
	if len(rpc.broadcasts) != 1 || len(signer.requests) != 1 {
		t.Fatalf("broadcast %d, signed %d; want one each", len(rpc.broadcasts), len(signer.requests))
	}
	if n := len(lifecycle.records); n != 1 || lifecycle.records[0].State != LifecycleRejected {
		t.Fatalf("lifecycle %+v", lifecycle.records)
	}
}

// A request whose deadline is only a validity bound of the transaction is
// signed again with a later bound while its window is open: before signing
// when the height is already past the bound, and after a code 30 refusal.
func TestBroadcasterRenewsAValidityBoundWhileTheWindowIsOpen(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	rpc := &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}
	b := deadlineBroadcaster(signer, rpc, &fixedHeights{heights: []uint64{120}}, nil)
	obs, err := b.Submit(context.Background(), commitRequest(t, 100, 200))
	if err != nil || !obs.Accepted {
		t.Fatalf("Submit = %+v, %v", obs, err)
	}
	if got := signer.requests[0].DeadlineHeight; got != 120+DefaultRenewBlocks {
		t.Fatalf("signed timeout %d, want %d", got, 120+DefaultRenewBlocks)
	}

	// Near the window the renewed bound stops at the window.
	signer = &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	b = deadlineBroadcaster(signer, &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}, &fixedHeights{heights: []uint64{195}}, nil)
	if _, err := b.Submit(context.Background(), commitRequest(t, 100, 200)); err != nil {
		t.Fatal(err)
	}
	if got := signer.requests[0].DeadlineHeight; got != 200 {
		t.Fatalf("signed timeout %d, want the window close 200", got)
	}

	// A code 30 refusal while the window is open: the second signature
	// carries a later bound, never the refused one again.
	signer = &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	rpc = &scriptedRPC{
		account: Account{Address: "cortex1operator", Sequence: 7},
		results: []BroadcastResult{
			{Code: CodeTxTimeoutHeight, TxHash: "OLD", Log: "block height: 130, timeout height: 100: tx timeout height"},
			{Code: CodeOK, TxHash: "NEW"},
		},
	}
	b = deadlineBroadcaster(signer, rpc, nil, nil)
	obs, err = b.Submit(context.Background(), commitRequest(t, 100, 200))
	if err != nil || !obs.Accepted || obs.TxHash != "NEW" {
		t.Fatalf("Submit = %+v, %v", obs, err)
	}
	if len(signer.requests) != 2 || signer.requests[0].DeadlineHeight != 100 || signer.requests[1].DeadlineHeight != 130+DefaultRenewBlocks {
		t.Fatalf("signed timeouts %d then %d, want 100 then %d", signer.requests[0].DeadlineHeight, signer.requests[1].DeadlineHeight, 130+DefaultRenewBlocks)
	}

	// Once the window itself is reached the message is dropped.
	signer = &recordingSigner{address: "cortex1operator", signedTx: []byte("signed")}
	rpc = &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}
	b = deadlineBroadcaster(signer, rpc, &fixedHeights{heights: []uint64{200}}, nil)
	if _, err := b.Submit(context.Background(), commitRequest(t, 100, 200)); !IsDeadlinePassed(err) || len(rpc.broadcasts) != 0 {
		t.Fatalf("error %v, broadcasts %d; want the message dropped", err, len(rpc.broadcasts))
	}
}

// A request without a deadline never reads the height.
func TestBroadcasterReadsNoHeightWithoutADeadline(t *testing.T) {
	heights := &fixedHeights{heights: []uint64{1}}
	b := deadlineBroadcaster(&recordingSigner{address: "cortex1operator", signedTx: []byte("s")},
		&scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}, heights, nil)
	if _, err := b.Submit(context.Background(), commitRequest(t, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if heights.calls != 0 {
		t.Fatalf("height read %d times", heights.calls)
	}
}
