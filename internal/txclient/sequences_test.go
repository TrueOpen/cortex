package txclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// mempoolNode is one chain node. Account answers the committed sequence; the mempool refuses a
// transaction whose sequence is not the next one it counts, as CheckTx does. Blocks are made by
// the tests (block, run).
type mempoolNode struct {
	mu        sync.Mutex
	height    uint64
	committed uint64
	pool      []poolTx
	visible   map[string]InclusionResult
	never     map[string]bool // task IDs the node refuses for another reason than the sequence
	refused   int
	onRefused func()              // runs with every refusal for the sequence, under mu
	signed    map[uint64][]string // task IDs signed per sequence
	landed    []string            // task IDs in blocks, in order
}

type poolTx struct {
	seq, timeout uint64
	task, hash   string
}

func newMempoolNode(committed uint64) *mempoolNode {
	return &mempoolNode{height: 100, committed: committed, visible: map[string]InclusionResult{}, never: map[string]bool{}, signed: map[uint64][]string{}}
}

func (n *mempoolNode) Address(context.Context, Kind) (string, error) { return "cortex1operator", nil }

func (n *mempoolNode) Sign(_ context.Context, req SignRequest) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.signed[req.AccountSequence] = append(n.signed[req.AccountSequence], req.TaskID)
	return []byte(fmt.Sprintf("%d %d %s", req.AccountSequence, req.DeadlineHeight, req.TaskID)), nil
}

func (n *mempoolNode) Account(context.Context, string) (Account, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return Account{Address: "cortex1operator", AccountNumber: 7, Sequence: n.committed}, nil
}

func (n *mempoolNode) CommittedHeight(context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.height, nil
}

func (n *mempoolNode) BroadcastTx(_ context.Context, tx []byte) (BroadcastResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := poolTx{hash: cosmosTxHash(tx)}
	if _, err := fmt.Sscanf(string(tx), "%d %d %s", &p.seq, &p.timeout, &p.task); err != nil {
		return BroadcastResult{}, err
	}
	for _, q := range n.pool {
		if q.hash == p.hash {
			return BroadcastResult{Code: CodeTxInMempoolCache, TxHash: p.hash}, nil
		}
	}
	if p.timeout != 0 && n.height >= p.timeout {
		return BroadcastResult{Code: CodeTxTimeoutHeight, TxHash: p.hash}, nil
	}
	if n.never[p.task] {
		return BroadcastResult{Code: 11, TxHash: p.hash, Log: "refused"}, nil
	}
	if want := n.committed + uint64(len(n.pool)); p.seq != want {
		n.refused++
		if n.onRefused != nil {
			n.onRefused()
		}
		return BroadcastResult{Code: CodeWrongSequence, TxHash: p.hash,
			Log: fmt.Sprintf("account sequence mismatch, expected %d, got %d: incorrect account sequence", want, p.seq)}, nil
	}
	n.pool = append(n.pool, p)
	return BroadcastResult{Code: CodeOK, TxHash: p.hash}, nil
}

func (n *mempoolNode) Tx(_ context.Context, hash string) (InclusionResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r, ok := n.visible[hash]; ok {
		return r, nil
	}
	return InclusionResult{}, ErrTxNotFound
}

// block makes one block; with include it takes the whole mempool.
func (n *mempoolNode) block(include bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.height++
	if !include {
		return
	}
	for _, p := range n.pool {
		n.visible[p.hash] = InclusionResult{TxHash: p.hash, Height: n.height}
		n.landed = append(n.landed, p.task)
		n.committed++
	}
	n.pool = nil
}

// run makes a block every 5 ms until the returned func is called.
func (n *mempoolNode) run() func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				n.block(true)
			}
		}
	}()
	return func() { close(stop); <-done }
}

func (n *mempoolNode) with(f func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f()
}

// until waits for a condition on the node.
func (n *mempoolNode) until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		met := false
		if n.with(func() { met = ok() }); met {
			return
		}
	}
	t.Fatalf("not reached: %s", what)
}

func (n *mempoolNode) broadcaster(polls int, s *AccountSequences) *Broadcaster {
	return NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: polls, PollInterval: time.Millisecond, Signer: n, RPC: n, Heights: n,
		Confirmer: confirmAlways(), Sequences: s})
}

type sent struct {
	obs Observation
	err error
}

// send submits task's message on its own Broadcaster; manyPolls never run out in a test.
func (n *mempoolNode) send(t *testing.T, s *AccountSequences, polls int, task string, deadline uint64) chan sent {
	req := pendingCommitRequest(t)
	req.TaskID, req.DeadlineHeight = task, deadline
	out := make(chan sent, 1)
	go func() {
		obs, err := n.broadcaster(polls, s).Submit(context.Background(), req)
		out <- sent{obs, err}
	}()
	return out
}

// sendInOrder has the tasks' transactions in the mempool, first task first.
func (n *mempoolNode) sendInOrder(t *testing.T, s *AccountSequences, deadlines []uint64, tasks ...string) []chan sent {
	t.Helper()
	var outs []chan sent
	for i, task := range tasks {
		before := 0
		n.with(func() { before = len(n.pool) })
		outs = append(outs, n.send(t, s, manyPolls, task, deadlines[i]))
		n.until(t, task+" in the mempool", func() bool { return len(n.pool) == before+1 })
	}
	return outs
}

const manyPolls = 1_000_000

func included(t *testing.T, out chan sent, seq uint64) {
	t.Helper()
	select {
	case r := <-out:
		if r.err != nil || r.obs.IncludedHeight == 0 || r.obs.AccountSequence != seq {
			t.Errorf("Submit = %+v, %v; want it in a block with sequence %d", r.obs, r.err, seq)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Submit does not end")
	}
}

// Transactions of one account sent at once by different Broadcasters, on a node that makes no
// block meanwhile: each gets its own sequence, none is refused, none waits for another one's
// inclusion before it is sent.
func TestOneAccountsTransactionsTakeDifferentSequences(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	var outs []chan sent
	for i := range 6 {
		outs = append(outs, node.send(t, shared, manyPolls, fmt.Sprintf("task-%d", i), 0))
	}
	node.until(t, "six in the mempool", func() bool { return len(node.pool) == 6 })
	node.block(true)
	for _, out := range outs {
		if r := <-out; r.err != nil {
			t.Error(r.err)
		}
	}
	if node.refused != 0 || len(node.landed) != 6 || len(node.signed) != 6 {
		t.Fatalf("refused %d, landed %v, signed %v; want 0, six and six sequences", node.refused, node.landed, node.signed)
	}
}

// Without AccountSequences nothing changes: a transaction takes the sequence the node answers.
func TestWithoutSharedSequencesTheNodesAnswerIsUsed(t *testing.T) {
	node := newMempoolNode(5)
	node.pool = []poolTx{{seq: 5, task: "other"}}
	if r := <-node.send(t, nil, 2, "task-1", 0); r.err != nil || !r.obs.Rejected {
		t.Fatalf("Submit = %+v, %v; want a refusal", r.obs, r.err)
	}
	if len(node.signed) != 1 || len(node.signed[5]) != 3 {
		t.Fatalf("signed %v, want sequence 5 in each of the 3 attempts", node.signed)
	}
}

// The process restarted and its node has transactions of the account it does not know. The first
// refusal names the sequence; the following messages are not refused for the same reason again.
func TestAfterARestartOneRefusalIsEnough(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	node.pool = []poolTx{{seq: 5, task: "a", hash: "a"}, {seq: 6, task: "b", hash: "b"}, {seq: 7, task: "c", hash: "c"}}
	var outs []chan sent
	for i := range 3 {
		outs = append(outs, node.send(t, shared, manyPolls, fmt.Sprintf("new-%d", i), 0))
		node.until(t, "the new one in the mempool", func() bool { return len(node.pool) == 4+i })
	}
	if node.refused != 1 {
		t.Errorf("%d refusals, want 1", node.refused)
	}
	node.block(true)
	for i, out := range outs {
		included(t, out, uint64(8+i))
	}
}

// The node loses what is in its mempool: the first of two transactions with the one after it, or
// all of several. Every one is taken again with the bytes it has, in order.
func TestLostTransactionsAreTakenAgainInOrder(t *testing.T) {
	for _, count := range []int{2, 6} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			node, shared := newMempoolNode(5), NewAccountSequences()
			var tasks []string
			for i := range count {
				tasks = append(tasks, fmt.Sprintf("task-%d", i))
			}
			outs := node.sendInOrder(t, shared, make([]uint64, count), tasks...)
			node.with(func() { node.pool = nil })
			defer node.run()()
			for i, out := range outs {
				included(t, out, uint64(5+i))
			}
			node.with(func() {
				if !slices.Equal(node.landed, tasks) {
					t.Errorf("landed %v, want %v", node.landed, tasks)
				}
				for seq, by := range node.signed {
					if len(by) != 1 {
						t.Errorf("sequence %d signed for %v, want one signature", seq, by)
					}
				}
			})
		})
	}
}

// The first transaction can never land: the node lost it, does not take it again, and its window
// closes. Until then the one after it keeps its bytes; afterwards it is signed again with the
// sequence that became free, and is in the chain once.
func TestATransactionBehindADeadOneIsSignedAgain(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	outs := node.sendInOrder(t, shared, []uint64{140, 10_000, 10_000}, "dead", "next", "last")
	node.with(func() { node.pool, node.never["dead"] = nil, true })
	defer node.run()()
	node.until(t, "a block shortly before the timeout", func() bool { return node.height >= 135 })
	node.with(func() {
		if node.height < 140 && (len(node.signed[5]) != 1 || len(node.signed[6]) != 1 || len(node.landed) != 0) {
			t.Errorf("signed %v, landed %v while the first could still land", node.signed, node.landed)
		}
	})
	var passed *DeadlinePassedError
	if r := <-outs[0]; !errors.As(r.err, &passed) {
		t.Errorf("the first Submit = %+v, %v; want its window closed", r.obs, r.err)
	}
	for _, out := range outs[1:] {
		if r := <-out; r.err != nil || r.obs.IncludedHeight == 0 {
			t.Errorf("Submit = %+v, %v; want it in a block", r.obs, r.err)
		}
	}
	node.with(func() {
		slices.Sort(node.landed)
		if !slices.Equal(node.landed, []string{"last", "next"}) || node.committed != 7 {
			t.Errorf("landed %v at sequence %d, want each of the two once and 7", node.landed, node.committed)
		}
	})
}

// The wait for the first transaction ran out, so nobody sends it again, but it may still land:
// the one after it is not signed again before the first one's timeout height.
func TestATransactionBehindAnOpenOneKeepsItsBytes(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	if r := <-node.send(t, shared, 2, "open", 150); !errors.Is(r.err, ErrInclusionTimeout) {
		t.Fatalf("Submit = %v, want an inclusion timeout", r.err)
	}
	out := node.sendInOrder(t, shared, []uint64{10_000}, "next")[0]
	node.with(func() { node.pool = nil })
	defer node.run()()
	node.until(t, "a block shortly before the timeout", func() bool { return node.height >= 145 })
	node.with(func() {
		if node.height < 150 && len(node.signed[5]) != 1 {
			t.Errorf("signed %v while the first could still land", node.signed)
		}
	})
	included(t, out, 5)
}

// The node lost a transaction that a Submit is still waiting for. Another message does not take
// its sequence: it waits until the first is sent again, for more polls than it has attempts, then
// takes the next one.
func TestAWaitingTransactionKeepsItsSequence(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	release := shared.of("cortex1operator").hold(5) // sent earlier, lost by the node since
	defer release()
	node.onRefused = func() {
		if node.refused != 10 {
			return
		}
		if len(node.signed[5]) != 0 || len(node.pool) != 0 {
			t.Errorf("signed %v, mempool %v while sequence 5 was held", node.signed, node.pool)
		}
		node.pool = append(node.pool, poolTx{seq: 5, task: "first", hash: "first"}) // its own Submit sent it again
	}
	out := node.send(t, shared, manyPolls, "task-1", 0)
	node.until(t, "the message in the mempool", func() bool { return len(node.pool) == 2 })
	node.block(true)
	included(t, out, 6)
}

// The process changes to a chain node that is behind: it has not executed the block with this
// account's last transaction. That sequence is not signed again; the next message goes out once
// the node has the block.
func TestANodeBehindTheLastInclusionDoesNotGetItsSequenceSignedAgain(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	first := node.sendInOrder(t, shared, []uint64{0}, "first")[0]
	node.block(true)
	included(t, first, 5)
	node.with(func() {
		node.committed, node.height = 5, 90 // the other node
		node.onRefused = func() {
			if node.refused != 10 {
				return
			}
			if len(node.signed[5]) != 1 || len(node.pool) != 0 {
				t.Errorf("signed %v, mempool %v on the node behind", node.signed, node.pool)
			}
			node.committed, node.height = 6, 101
		}
	})
	out := node.send(t, shared, manyPolls, "second", 0)
	node.until(t, "the second in the mempool", func() bool { return len(node.pool) == 1 })
	node.block(true)
	included(t, out, 6)
}

func TestAccountSequenceNext(t *testing.T) {
	a := NewAccountSequences().of("x")
	r5, r6 := a.hold(5), a.hold(6)
	for _, tc := range []struct {
		committed, expected, want uint64
		ok                        bool
	}{{5, 0, 7, true}, {5, 5, 5, false}, {8, 6, 8, true}, {6, 0, 7, true}, {5, 9, 9, true}, {5, 0, 9, true}} {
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
