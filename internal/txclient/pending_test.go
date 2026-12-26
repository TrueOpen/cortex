package txclient

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// laggingNode is a node as a broadcaster sees it through one endpoint: the
// account sequence and the transactions it shows are those of the blocks it
// has executed, which may be behind the chain.
type laggingNode struct {
	sequence   uint64                     // committed sequence the node answers
	visible    map[string]InclusionResult // transactions the node shows
	broadcasts [][]byte
	// onBroadcast answers a BroadcastTx; nil: code 0.
	onBroadcast func(n int, tx []byte) BroadcastResult
	height      uint64
}

func (n *laggingNode) Account(context.Context, string) (Account, error) {
	return Account{Address: "cortex1operator", AccountNumber: 7, Sequence: n.sequence}, nil
}

func (n *laggingNode) BroadcastTx(_ context.Context, tx []byte) (BroadcastResult, error) {
	n.broadcasts = append(n.broadcasts, append([]byte(nil), tx...))
	if n.onBroadcast != nil {
		r := n.onBroadcast(len(n.broadcasts), tx)
		if r.TxHash == "" {
			r.TxHash = cosmosTxHash(tx)
		}
		return r, nil
	}
	return BroadcastResult{Code: CodeOK, TxHash: cosmosTxHash(tx)}, nil
}

func (n *laggingNode) Tx(_ context.Context, hash string) (InclusionResult, error) {
	if r, ok := n.visible[hash]; ok {
		return r, nil
	}
	return InclusionResult{}, ErrTxNotFound
}

func (n *laggingNode) CommittedHeight(context.Context) (uint64, error) { return n.height, nil }

// catchUp makes the node show tx as included at height and count its sequence.
func (n *laggingNode) catchUp(tx []byte, height uint64) {
	if n.visible == nil {
		n.visible = map[string]InclusionResult{}
	}
	n.visible[cosmosTxHash(tx)] = InclusionResult{Code: CodeOK, Height: height, TxHash: cosmosTxHash(tx)}
	n.sequence++
}

// seqSigner signs bytes that differ with the sequence and timeout height, as
// real transactions do.
type seqSigner struct{ requests []SignRequest }

func (s *seqSigner) Address(context.Context, Kind) (string, error) { return "cortex1operator", nil }

func (s *seqSigner) Sign(_ context.Context, req SignRequest) ([]byte, error) {
	s.requests = append(s.requests, req)
	return []byte(fmt.Sprintf("tx|%s|seq=%d|timeout=%d|fee=%d", req.TaskID, req.AccountSequence, req.DeadlineHeight, req.Fee.Amount)), nil
}

func newLaggingBroadcaster(node *laggingNode, signer *seqSigner) *Broadcaster {
	return NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: 3, PollInterval: time.Nanosecond, Signer: signer, RPC: node, Heights: node,
		Confirmer: confirmAlways()})
}

func pendingCommitRequest(t *testing.T) Request {
	return Request{TaskID: "task-1", Kind: MsgSubmitVerifyCommit, Payload: validPayload(t, MsgSubmitVerifyCommit), FeeCap: Coin{Amount: 1, Denom: "utrueopen"}}
}

// The testnet case: the commit is in a block, the node the seat reads is
// behind and does not show it. Every Submit runs out of its window; none of
// them signs the message again, and when the node has caught up the first
// transaction is the one reported.
func TestBroadcasterDoesNotSignAgainWhileTheNodeLagsBehind(t *testing.T) {
	ctx := context.Background()
	node, signer := &laggingNode{sequence: 5}, &seqSigner{}
	b := newLaggingBroadcaster(node, signer)
	req := pendingCommitRequest(t)

	_, err := b.Submit(ctx, req)
	if !errors.Is(err, ErrInclusionTimeout) {
		t.Fatalf("first Submit error = %v, want an inclusion timeout", err)
	}
	if len(signer.requests) != 1 || len(node.broadcasts) != 1 {
		t.Fatalf("first Submit signed %d and broadcast %d, want 1 and 1", len(signer.requests), len(node.broadcasts))
	}
	first := node.broadcasts[0]

	// The node is still behind for the next retries of the caller.
	for i := 0; i < 4; i++ {
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("retry %d error = %v, want an inclusion timeout", i, err)
		}
	}
	if len(signer.requests) != 1 {
		t.Fatalf("the message was signed %d times while its first transaction could still land, want 1", len(signer.requests))
	}
	for i, tx := range node.broadcasts {
		if string(tx) != string(first) {
			t.Fatalf("broadcast %d is %q, want only the first transaction's bytes %q again", i, tx, first)
		}
	}

	// The node catches up: the first transaction was in a block all along.
	node.catchUp(first, 123)
	sent := len(node.broadcasts)
	obs, err := b.Submit(ctx, req)
	if err != nil {
		t.Fatalf("Submit after the node caught up: %v", err)
	}
	if !obs.Accepted || obs.TxHash != cosmosTxHash(first) || obs.IncludedHeight != 123 || obs.AccountSequence != 5 {
		t.Fatalf("observation %+v, want the first transaction accepted at height 123", obs)
	}
	if len(signer.requests) != 1 || len(node.broadcasts) != sent {
		t.Fatalf("signed %d, broadcast %d more after the transaction was visible; want nothing signed or sent", len(signer.requests), len(node.broadcasts)-sent)
	}

	// Its end is known now: the same message submitted again is a new transaction (a replay).
	if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
		t.Fatalf("replay error = %v", err)
	}
	if len(signer.requests) != 2 || signer.requests[1].AccountSequence != 6 {
		t.Fatalf("replay sign requests %+v, want a second one at sequence 6", signer.requests)
	}
}

// An included transaction whose Keeper confirmation was not seen in the
// window is taken up again too, not signed again.
func TestBroadcasterResumesAfterAConfirmationTimeout(t *testing.T) {
	ctx := context.Background()
	node, signer := &laggingNode{sequence: 5}, &seqSigner{}
	confirmed := false
	b := NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: 2, PollInterval: time.Nanosecond, Signer: signer, RPC: node,
		Confirmer: ConfirmFunc(func(context.Context, Request, InclusionResult) (bool, error) { return confirmed, nil })})
	node.onBroadcast = func(_ int, tx []byte) BroadcastResult {
		node.catchUp(tx, 77)
		return BroadcastResult{Code: CodeOK}
	}
	req := pendingCommitRequest(t)
	if _, err := b.Submit(ctx, req); !errors.Is(err, ErrConfirmationTimeout) {
		t.Fatalf("first Submit error = %v, want a confirmation timeout", err)
	}
	confirmed = true
	obs, err := b.Submit(ctx, req)
	if err != nil || !obs.Accepted || obs.IncludedHeight != 77 {
		t.Fatalf("second Submit = %+v, %v; want the first transaction confirmed", obs, err)
	}
	if len(signer.requests) != 1 || len(node.broadcasts) != 1 {
		t.Fatalf("signed %d, broadcast %d; want 1 and 1", len(signer.requests), len(node.broadcasts))
	}
}

// A transaction that can no longer be included is given up and the message
// is signed again: its sequence went to another transaction, the chain is
// past its timeout height, or the node refuses its bytes for good.
func TestBroadcasterSignsAgainOnceTheFirstTransactionIsDead(t *testing.T) {
	ctx := context.Background()
	t.Run("sequence used by another transaction", func(t *testing.T) {
		node, signer := &laggingNode{sequence: 5}, &seqSigner{}
		b := newLaggingBroadcaster(node, signer)
		req := pendingCommitRequest(t)
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("first Submit error = %v", err)
		}
		node.sequence = 6 // another transaction of this account took sequence 5
		node.onBroadcast = func(_ int, tx []byte) BroadcastResult {
			node.catchUp(tx, 200)
			return BroadcastResult{Code: CodeOK}
		}
		obs, err := b.Submit(ctx, req)
		if err != nil || !obs.Accepted {
			t.Fatalf("second Submit = %+v, %v", obs, err)
		}
		if len(signer.requests) != 2 || signer.requests[1].AccountSequence != 6 || obs.AccountSequence != 6 {
			t.Fatalf("sign requests %+v, want a new transaction at sequence 6", signer.requests)
		}
	})
	t.Run("chain past its timeout height", func(t *testing.T) {
		node, signer := &laggingNode{sequence: 5, height: 90}, &seqSigner{}
		b := newLaggingBroadcaster(node, signer)
		req := pendingCommitRequest(t)
		req.DeadlineHeight, req.WindowCloseHeight = 100, 400
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("first Submit error = %v", err)
		}
		if signer.requests[0].DeadlineHeight != 100 {
			t.Fatalf("first timeout height %d, want 100", signer.requests[0].DeadlineHeight)
		}
		node.height = 100
		node.onBroadcast = func(_ int, tx []byte) BroadcastResult {
			node.catchUp(tx, 101)
			return BroadcastResult{Code: CodeOK}
		}
		obs, err := b.Submit(ctx, req)
		if err != nil || !obs.Accepted {
			t.Fatalf("second Submit = %+v, %v", obs, err)
		}
		if len(signer.requests) != 2 || signer.requests[1].DeadlineHeight <= 100 || signer.requests[1].AccountSequence != 5 {
			t.Fatalf("sign requests %+v, want a second one with a later timeout height at the unused sequence 5", signer.requests)
		}
		if len(node.broadcasts) != 2 {
			t.Fatalf("%d broadcasts, want 2 (the dead bytes are not sent again)", len(node.broadcasts))
		}
	})
	t.Run("node refuses the bytes for good", func(t *testing.T) {
		node, signer := &laggingNode{sequence: 5}, &seqSigner{}
		b := newLaggingBroadcaster(node, signer)
		req := pendingCommitRequest(t)
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("first Submit error = %v", err)
		}
		node.onBroadcast = func(n int, tx []byte) BroadcastResult {
			if n == 2 { // the same bytes again
				return BroadcastResult{Code: CodeInsufficientFunds, Log: "insufficient funds"}
			}
			node.catchUp(tx, 300)
			return BroadcastResult{Code: CodeOK}
		}
		obs, err := b.Submit(ctx, req)
		if err != nil || !obs.Accepted {
			t.Fatalf("second Submit = %+v, %v", obs, err)
		}
		if len(signer.requests) != 2 || len(node.broadcasts) != 3 {
			t.Fatalf("signed %d, broadcast %d; want 2 and 3", len(signer.requests), len(node.broadcasts))
		}
	})
}

// The first transaction still in the node's mempool (code 19 on the same
// bytes) or counted by it (code 32) is waited for, and another message of the
// same signer is not held up by it.
func TestBroadcasterWaitsOnAMempoolAnswerAndLeavesOtherMessagesAlone(t *testing.T) {
	ctx := context.Background()
	for _, code := range []uint32{CodeTxInMempoolCache, CodeWrongSequence} {
		node, signer := &laggingNode{sequence: 5}, &seqSigner{}
		b := newLaggingBroadcaster(node, signer)
		req := pendingCommitRequest(t)
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("first Submit error = %v", err)
		}
		node.onBroadcast = func(int, []byte) BroadcastResult { return BroadcastResult{Code: code, Log: "held"} }
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("code %d: second Submit error = %v, want another inclusion timeout", code, err)
		}
		if len(signer.requests) != 1 {
			t.Fatalf("code %d: signed %d times, want 1", code, len(signer.requests))
		}

		node.onBroadcast = func(_ int, tx []byte) BroadcastResult {
			node.catchUp(tx, 50)
			return BroadcastResult{Code: CodeOK}
		}
		other := pendingCommitRequest(t)
		other.TaskID = "task-2"
		obs, err := b.Submit(ctx, other)
		if err != nil || !obs.Accepted || len(signer.requests) != 2 || signer.requests[1].TaskID != "task-2" {
			t.Fatalf("code %d: another message = %+v, %v (signed %d); want it signed and accepted on its own", code, obs, err, len(signer.requests))
		}
	}
}

func TestBroadcasterBoundsItsPendingTransactions(t *testing.T) {
	ctx := context.Background()
	node, signer := &laggingNode{sequence: 5}, &seqSigner{}
	b := newLaggingBroadcaster(node, signer)
	for i := 0; i < maxPendingTxs+20; i++ {
		req := pendingCommitRequest(t)
		req.TaskID = fmt.Sprintf("task-%d", i)
		if _, err := b.Submit(ctx, req); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("Submit %d error = %v", i, err)
		}
	}
	if n := len(b.pending); n != maxPendingTxs {
		t.Fatalf("%d pending transactions, want the bound %d", n, maxPendingTxs)
	}
}

// unansweredNode loses the answer of its first broadcasts, as a node does that
// stops while it holds the request, and may have passed the transaction on.
type unansweredNode struct {
	*laggingNode
	lost   int
	onLost func(tx []byte)
}

func (n *unansweredNode) BroadcastTx(ctx context.Context, tx []byte) (BroadcastResult, error) {
	if n.lost > 0 {
		n.lost--
		n.broadcasts = append(n.broadcasts, append([]byte(nil), tx...))
		if n.onLost != nil {
			n.onLost(tx)
		}
		return BroadcastResult{}, fmt.Errorf("%w: transport failure", ErrRetryableCosmos)
	}
	return n.laggingNode.BroadcastTx(ctx, tx)
}

func newUnanswered(lost int) (*unansweredNode, *seqSigner, *Broadcaster) {
	node, signer := &unansweredNode{laggingNode: &laggingNode{sequence: 5}, lost: lost}, &seqSigner{}
	b := newLaggingBroadcaster(node.laggingNode, signer)
	b.cfg.RPC = node
	return node, signer, b
}

func TestUnansweredBroadcastIsNotSignedAgain(t *testing.T) {
	for _, code := range []uint32{CodeTxInMempoolCache, CodeWrongSequence, CodeMempoolFull} {
		// The next node has the transaction in its mempool, or takes nothing yet; then the
		// transaction is in a block.
		node, signer, b := newUnanswered(1)
		node.onBroadcast = func(n int, tx []byte) BroadcastResult {
			if n == 3 || code == CodeTxInMempoolCache {
				node.catchUp(tx, 9)
			}
			return BroadcastResult{Code: code}
		}
		obs, err := b.Submit(context.Background(), pendingCommitRequest(t))
		if err != nil || len(signer.requests) != 1 || obs.TxHash != cosmosTxHash(node.broadcasts[0]) {
			t.Fatalf("code %d: %+v, %v; signed %d times, want once", code, obs, err, len(signer.requests))
		}
	}
}

func TestUnansweredBroadcastIsTakenUpByTheNextSubmit(t *testing.T) {
	node, signer, b := newUnanswered(3)
	req := pendingCommitRequest(t)
	if _, err := b.Submit(context.Background(), req); err == nil {
		t.Fatal("a broadcast nobody answered succeeded")
	}
	node.catchUp(node.broadcasts[0], 9)
	if _, err := b.Submit(context.Background(), req); err != nil || len(signer.requests) != 1 {
		t.Fatalf("next Submit: %v, signed %d times, want once", err, len(signer.requests))
	}
}

// Another transaction took the sequence: this one can never land and is signed
// again with the next one.
func TestUnansweredBroadcastWhoseSequenceIsTakenIsSignedAgain(t *testing.T) {
	node, signer, b := newUnanswered(1)
	node.onLost = func([]byte) { node.sequence++ }
	node.onBroadcast = func(n int, tx []byte) BroadcastResult {
		if n == 2 {
			return BroadcastResult{Code: CodeWrongSequence}
		}
		node.catchUp(tx, 9)
		return BroadcastResult{Code: CodeOK}
	}
	if _, err := b.Submit(context.Background(), pendingCommitRequest(t)); err != nil {
		t.Fatal(err)
	}
	if len(signer.requests) != 2 || signer.requests[1].AccountSequence != 6 {
		t.Fatalf("signed %+v, want a second time at sequence 6", signer.requests)
	}
}
