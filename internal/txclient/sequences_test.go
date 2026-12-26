package txclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// mempoolNode is a node behind the chain head: Account answers the committed sequence, and its
// mempool refuses a transaction whose sequence is not the next one it counts, as CheckTx does.
type mempoolNode struct {
	mu        sync.Mutex
	committed uint64
	pool      []uint64 // sequences in the mempool, in order
	visible   map[string]InclusionResult
	refused   int
	signed    map[uint64][]string // task IDs signed per sequence
	accepted  int
}

func (n *mempoolNode) Address(context.Context, Kind) (string, error) { return "cortex1operator", nil }

func (n *mempoolNode) Sign(_ context.Context, req SignRequest) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.signed[req.AccountSequence] = append(n.signed[req.AccountSequence], req.TaskID)
	return []byte(fmt.Sprintf("%d|%s", req.AccountSequence, req.TaskID)), nil
}

func (n *mempoolNode) Account(context.Context, string) (Account, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return Account{Address: "cortex1operator", AccountNumber: 7, Sequence: n.committed}, nil
}

func (n *mempoolNode) BroadcastTx(_ context.Context, tx []byte) (BroadcastResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var seq uint64
	var task string
	if _, err := fmt.Sscanf(string(tx), "%d|%s", &seq, &task); err != nil {
		return BroadcastResult{}, err
	}
	if want := n.committed + uint64(len(n.pool)); seq != want {
		n.refused++
		return BroadcastResult{Code: CodeWrongSequence, TxHash: cosmosTxHash(tx),
			Log: fmt.Sprintf("account sequence mismatch, expected %d, got %d: incorrect account sequence", want, seq)}, nil
	}
	n.pool = append(n.pool, seq)
	n.accepted++
	return BroadcastResult{Code: CodeOK, TxHash: cosmosTxHash(tx)}, nil
}

func (n *mempoolNode) Tx(_ context.Context, hash string) (InclusionResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r, ok := n.visible[hash]; ok {
		return r, nil
	}
	return InclusionResult{}, ErrTxNotFound
}

func (n *mempoolNode) broadcaster(polls int, s *AccountSequences) *Broadcaster {
	return NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: polls, PollInterval: time.Millisecond, Signer: n, RPC: n,
		Confirmer: confirmAlways(), Sequences: s})
}

func newMempoolNode(committed uint64) *mempoolNode {
	return &mempoolNode{committed: committed, visible: map[string]InclusionResult{}, signed: map[uint64][]string{}}
}

// Transactions of one account sent at once by different Broadcasters, on a node that does not
// execute a block meanwhile: each gets its own sequence, none is refused, and none waits for
// another one's inclusion before it is sent.
func TestOneAccountsTransactionsTakeDifferentSequences(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := pendingCommitRequest(t)
			req.TaskID = fmt.Sprintf("task-%d", i)
			if _, err := node.broadcaster(100, shared).Submit(context.Background(), req); !errors.Is(err, ErrInclusionTimeout) {
				t.Errorf("Submit %d = %v, want an inclusion timeout", i, err)
			}
		}()
	}
	wg.Wait()
	if node.refused != 0 || node.accepted != 6 {
		t.Fatalf("accepted %d, refused %d; want 6 and 0", node.accepted, node.refused)
	}
	for seq := uint64(5); seq < 11; seq++ {
		if len(node.signed[seq]) != 1 {
			t.Fatalf("sequence %d signed for %v, want one transaction", seq, node.signed[seq])
		}
	}
}

// The mempool holds transactions of this account that this process does not know (sent before a
// restart, or by another process). The sequence the refusal names is used at once.
func TestTheSequenceARefusalNamesIsUsed(t *testing.T) {
	node := newMempoolNode(5)
	node.pool = []uint64{5, 6, 7}
	_, err := node.broadcaster(2, nil).Submit(context.Background(), pendingCommitRequest(t))
	if !errors.Is(err, ErrInclusionTimeout) {
		t.Fatalf("Submit = %v, want an inclusion timeout", err)
	}
	if node.refused != 1 || node.accepted != 1 || len(node.signed[8]) != 1 {
		t.Fatalf("refused %d, accepted %d, signed %v; want one refusal, then sequence 8", node.refused, node.accepted, node.signed)
	}
}

// The node lost a transaction that a Submit is still waiting for. Another message does not take
// its sequence: it waits until the first is sent again, for more polls than it has attempts, then
// takes the next one.
func TestAWaitingTransactionKeepsItsSequence(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	release := shared.of("cortex1operator").hold(5) // sent earlier, lost by the node since
	done := make(chan error, 1)
	go func() {
		_, err := node.broadcaster(2, shared).Submit(context.Background(), pendingCommitRequest(t))
		done <- err
	}()
	for refused := 0; refused < 10; time.Sleep(time.Millisecond) { // MaxAttempts is 3
		select {
		case err := <-done:
			t.Fatalf("Submit ended after %d refusals while sequence 5 was held: %v", refused, err)
		default:
		}
		node.mu.Lock()
		refused = node.refused
		node.mu.Unlock()
	}
	node.mu.Lock()
	if len(node.signed[5]) != 0 || node.accepted != 0 {
		t.Errorf("signed %v, accepted %d while sequence 5 was held", node.signed, node.accepted)
	}
	node.pool = append(node.pool, 5) // its own Submit sent it again
	node.mu.Unlock()
	if err := <-done; !errors.Is(err, ErrInclusionTimeout) {
		t.Fatalf("Submit = %v, want an inclusion timeout", err)
	}
	release()
	if node.accepted != 1 || len(node.signed[5]) != 0 {
		t.Fatalf("accepted %d, signed %v; want one transaction at sequence 6", node.accepted, node.signed)
	}
}

func TestAccountSequenceNext(t *testing.T) {
	a := NewAccountSequences().of("x")
	r5, r6 := a.hold(5), a.hold(6)
	for _, tc := range []struct {
		committed, expected, want uint64
		ok                        bool
	}{{5, 0, 7, true}, {5, 9, 9, true}, {5, 5, 5, false}, {8, 6, 8, true}, {6, 0, 7, true}} {
		if got, ok := a.next(tc.committed, tc.expected); got != tc.want || ok != tc.ok {
			t.Errorf("next(%d, %d) = %d, %v; want %d, %v", tc.committed, tc.expected, got, ok, tc.want, tc.ok)
		}
	}
	r5()
	r5() // a second release of the same hold does nothing
	if got, _ := a.next(5, 0); got != 5 {
		t.Errorf("a freed sequence is not used again: %d", got)
	}
	r6()
	if len(a.waiting) != 0 {
		t.Errorf("sequences still held: %v", a.waiting)
	}
}
