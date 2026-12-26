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
	silent    bool            // broadcasts reach the mempool and are not answered
	refused   int
	void      bool                // transactions are in blocks without effect (Code 30)
	taken     []string            // hashes of the transactions the mempool took, in order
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
	n.pool, n.taken = append(n.pool, p), append(n.taken, p.hash)
	if n.silent {
		return BroadcastResult{}, fmt.Errorf("%w: no answer", ErrRetryableCosmos)
	}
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
		// The checks before a transaction's messages run, as the chain does them when it executes
		// the block: a transaction they refuse is in the block and does not use its sequence.
		r := InclusionResult{TxHash: p.hash, Height: n.height}
		switch {
		case n.void || p.timeout != 0 && n.height > p.timeout:
			r.Code, r.Log = CodeTxTimeoutHeight, "tx timeout height"
		case p.seq != n.committed:
			r.Code, r.Log = CodeWrongSequence, "account sequence mismatch"
		}
		n.visible[p.hash] = r
		if r.Code != 0 {
			continue
		}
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

// The first transaction can never land: the node lost it and does not take the message again. It
// ends as refused, and the ones after it are signed again with the sequence that became free: each
// is in the chain once, long before the first one's window closes.
func TestATransactionBehindADeadOneIsSignedAgain(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	outs := node.sendInOrder(t, shared, []uint64{10_000, 10_000, 10_000}, "dead", "next", "last")
	node.with(func() { node.pool, node.never["dead"] = nil, true })
	defer node.run()()
	if r := <-outs[0]; r.err != nil || !r.obs.Rejected {
		t.Errorf("the first Submit = %+v, %v; want it refused", r.obs, r.err)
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
	release := shared.of("cortex1operator").hold(5, 0) // sent earlier, lost by the node since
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
	r5, r6 := a.hold(5, 40), a.hold(6, 40)
	for _, tc := range []struct {
		committed, expected, want uint64
		ok                        bool
	}{{5, 0, 7, true}, {5, 5, 5, false}, {8, 6, 8, true}, {6, 0, 7, true}, {5, 9, 9, true}, {5, 0, 9, true}} {
		if got, ok := a.next(tc.committed, tc.expected, 10); got != tc.want || ok != tc.ok {
			t.Errorf("next(%d, %d) = %d, %v; want %d, %v", tc.committed, tc.expected, got, ok, tc.want, tc.ok)
		}
	}
	r5()
	r5() // a second release of the same hold does nothing
	if got, _ := a.next(5, 0, 39); got != 9 || a.open[5] != 40 {
		t.Errorf("sequence %d, open %v; want 5 kept until its timeout", got, a.open)
	}
	if got, _ := a.next(5, 0, 40); got != 5 {
		t.Errorf("a freed sequence is not used again: %d", got)
	}
	r6()
	if len(a.waiting) != 0 {
		t.Errorf("sequences still held: %v", a.waiting)
	}
}

// A transaction is in a block after its timeout height, the ones behind it in the same block:
// all are refused before their messages run, and the chain uses none of their sequences. Those
// whose window is open are signed again and land, and so does a message sent afterwards.
func TestTransactionsInABlockWithoutEffectAreSignedAgain(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	outs := node.sendInOrder(t, shared, []uint64{101, 10_000, 10_000}, "late", "next", "last")
	node.block(false)
	node.block(true) // 102: the first is past its timeout, the others are out of sequence
	node.with(func() {
		if node.committed != 5 || len(node.landed) != 0 {
			t.Fatalf("landed %v at sequence %d, want none", node.landed, node.committed)
		}
	})
	var passed *DeadlinePassedError
	if r := <-outs[0]; !errors.As(r.err, &passed) {
		t.Errorf("the first Submit = %+v, %v; want its window closed", r.obs, r.err)
	}
	defer node.run()()
	for _, out := range append(outs[1:], node.send(t, shared, manyPolls, "after", 0)) {
		if r := <-out; r.err != nil || !r.obs.Accepted {
			t.Errorf("Submit = %+v, %v; want it accepted", r.obs, r.err)
		}
	}
	node.with(func() {
		slices.Sort(node.landed)
		if !slices.Equal(node.landed, []string{"after", "last", "next"}) || node.committed != 8 {
			t.Errorf("landed %v at sequence %d, want each once and 8", node.landed, node.committed)
		}
	})
}

// A sequence taken for used although the chain did not use it: once the node has executed that
// block its answer counts again. A node behind that block does not lower it.
func TestTheChainsAnswerLowersTheFloor(t *testing.T) {
	a := NewAccountSequences().of("x")
	release := a.hold(5, 0)
	a.settle(5, 100)
	release()
	a.lower(5, 99)
	if got, _ := a.next(5, 0, 99); got != 6 {
		t.Errorf("next = %d on a node behind the block, want 6", got)
	}
	a.lower(5, 100)
	if got, _ := a.next(5, 0, 100); got != 5 {
		t.Errorf("next = %d on a node with the block, want 5", got)
	}
}

// A message without a deadline gets a timeout height with shared sequences, and only then. When
// the node lost its transaction and its Submit is over, the one behind it is signed again as
// soon as that height has passed.
func TestAnUndatedTransactionDoesNotBlockTheNextForEver(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	if r := <-node.send(t, nil, 2, "plain", 0); r.obs.DeadlineHeight != 0 {
		t.Errorf("timeout height %d without shared sequences, want none", r.obs.DeadlineHeight)
	}
	node.with(func() { node.pool, node.signed = nil, map[uint64][]string{} })
	r := <-node.send(t, shared, 2, "undated", 0)
	if !errors.Is(r.err, ErrInclusionTimeout) || r.obs.DeadlineHeight != 100+undatedTimeoutBlocks {
		t.Fatalf("Submit = %+v, %v; want an inclusion timeout and a timeout height", r.obs, r.err)
	}
	out := node.sendInOrder(t, shared, []uint64{10_000}, "next")[0]
	node.with(func() { node.pool, node.height = nil, 100+undatedTimeoutBlocks })
	defer node.run()()
	included(t, out, 5)
}

// The node lost a transaction and then refuses its bytes, not for the sequence. The message is
// signed again at the same sequence, and the one behind it keeps its bytes until then. When that is
// refused too, the sequence goes to the one behind.
func TestARefusedTransactionIsSignedAgainAtItsSequence(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	outs := node.sendInOrder(t, shared, []uint64{10_000, 10_000}, "first", "next")
	node.with(func() { node.pool, node.never["first"] = nil, true })
	defer node.run()()
	node.until(t, "the first signed again", func() bool {
		return len(node.signed[5]) >= 2
	})
	node.with(func() {
		if by := node.signed[6]; !slices.Equal(by, []string{"next"}) {
			t.Errorf("sequence 6 signed for %v, want once for the second", by)
		}
		if by := node.signed[5]; !slices.Equal(by[:2], []string{"first", "first"}) {
			t.Errorf("sequence 5 signed for %v, want twice for the first", by)
		}
	})
	if r := <-outs[0]; r.err != nil || !r.obs.Rejected {
		t.Errorf("the first Submit = %+v, %v; want the refusal", r.obs, r.err)
	}
	if r := <-outs[1]; r.err != nil || !r.obs.Accepted {
		t.Errorf("the second Submit = %+v, %v; want it accepted", r.obs, r.err)
	}
}

// Submits that end without an answer from the node, and ones that are cancelled while they take
// up an earlier transaction, leave it in the account's books: it may still land.
func TestAnEndlessSubmitLeavesItsSequenceOpen(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	account := shared.of("cortex1operator")
	openAt := func(what string) {
		t.Helper()
		account.mu.Lock()
		defer account.mu.Unlock()
		if timeout, open := account.open[5]; !open || timeout != 10_000 || len(account.waiting) != 0 {
			t.Errorf("%s: open %v, waiting %v; want 5 open until 10000", what, account.open, account.waiting)
		}
	}
	req := pendingCommitRequest(t)
	req.TaskID, req.DeadlineHeight = "task", 10_000
	b := node.broadcaster(manyPolls, shared)
	node.with(func() { node.silent = true })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		node.until(t, "the transaction in the mempool", func() bool { return len(node.pool) == 1 })
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	if _, err := b.Submit(ctx, req); err == nil {
		t.Fatal("Submit ended without an error")
	}
	openAt("no answer")

	node.with(func() { node.silent = false })
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := b.Submit(ctx, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Submit = %v, want it cancelled", err)
	}
	openAt("cancelled")
	node.with(func() {
		if by := node.signed[5]; len(by) != 1 {
			t.Errorf("signed %v, want one signature", by)
		}
	})
}

// At most maxInFlight transactions of one account are in flight; the next ones follow as they land.
func TestTransactionsInFlightAreBounded(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	var outs []chan sent
	for i := range maxInFlight + 4 {
		outs = append(outs, node.send(t, shared, manyPolls, fmt.Sprintf("task-%d", i), 0))
	}
	node.until(t, "the mempool at the bound", func() bool { return len(node.pool) == maxInFlight })
	time.Sleep(20 * time.Millisecond)
	node.with(func() {
		if len(node.pool) != maxInFlight || node.refused != 0 {
			t.Errorf("%d in the mempool, %d refused; want %d and none", len(node.pool), node.refused, maxInFlight)
		}
	})
	defer node.run()()
	for _, out := range outs {
		if r := <-out; r.err != nil || !r.obs.Accepted {
			t.Errorf("Submit = %+v, %v; want it accepted", r.obs, r.err)
		}
	}
}

// A message that finds no free sequence waits until its window closes, and that is counted.
func TestAMessageWaitsForASequenceUntilItsWindowCloses(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	defer shared.of("cortex1operator").hold(5, 0)()
	dated := node.send(t, shared, manyPolls, "dated", 160)
	node.until(t, "a refusal for the sequence", func() bool { return node.refused > 0 })
	time.Sleep(20 * time.Millisecond)
	defer node.run()()
	var passed *DeadlinePassedError
	if r := <-dated; !errors.As(r.err, &passed) || passed.Height < 160 {
		t.Errorf("Submit = %+v, %v; want its window closed", r.obs, r.err)
	}
	if r := <-node.send(t, shared, 5, "undated", 0); r.err != nil || !r.obs.Rejected {
		t.Errorf("Submit = %+v, %v; want it given up", r.obs, r.err)
	}
	if n := shared.GaveUp(); n != 2 || len(node.landed) != 0 {
		t.Errorf("%d given up, landed %v; want 2 and none", n, node.landed)
	}
}

// The daily model support confirmation, which names no deadline, goes out among the commits and
// reveals of several seats, each path with its own Broadcaster, on a node that loses its mempool
// again and again: every message is in the chain once.
func TestRenewalAmongVerifierTransactions(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	req := func(task string, kind Kind, deadline uint64) Request {
		return Request{TaskID: task, Kind: kind, Payload: validPayload(t, kind), FeeCap: Coin{Amount: 1, Denom: "utrueopen"}, DeadlineHeight: deadline}
	}
	var reqs []Request
	for i := range 4 {
		reqs = append(reqs, req(fmt.Sprintf("commit-%d", i), MsgSubmitVerifyCommit, 10_000),
			req(fmt.Sprintf("renewal-%d", i), MsgBatchConfirmModelSupport, 0),
			req(fmt.Sprintf("reveal-%d", i), MsgSubmitVerifyResult, 10_000))
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			if i < 30 && i%3 != 0 {
				node.with(func() { node.pool = nil })
			}
			node.block(i >= 30 || i%3 == 0)
		}
	}()
	defer func() { close(stop); <-done }()
	out := make(chan sent)
	for _, r := range reqs {
		go func() {
			obs, err := node.broadcaster(manyPolls, shared).Submit(context.Background(), r)
			out <- sent{obs, err}
		}()
	}
	for range reqs {
		select {
		case r := <-out:
			if r.err != nil || !r.obs.Accepted {
				t.Errorf("Submit = %+v, %v; want it accepted", r.obs, r.err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Submit does not end")
		}
	}
	node.with(func() {
		slices.Sort(node.landed)
		if len(node.landed) != len(reqs) || len(slices.Compact(slices.Clone(node.landed))) != len(reqs) {
			t.Errorf("landed %v, want each of the %d once", node.landed, len(reqs))
		}
	})
}

// A message whose transactions were in blocks without effect is submitted again: the new
// transaction has other bytes than all before, whose results the node still answers by hash.
func TestALaterSubmitDoesNotSignTheSameBytesAgain(t *testing.T) {
	onceEach := func(t *testing.T, node *mempoolNode, sent int) {
		t.Helper()
		node.with(func() {
			hashes := slices.Clone(node.taken)
			slices.Sort(hashes)
			if len(hashes) != sent || len(slices.Compact(hashes)) != sent {
				t.Errorf("%d transactions sent, want %d, all different: %v", len(node.taken), sent, node.taken)
			}
			if !slices.Equal(node.landed, []string{"again"}) {
				t.Errorf("landed %v, want the message once", node.landed)
			}
		})
	}
	for _, deadline := range []uint64{10_000, 0} {
		t.Run(fmt.Sprintf("every attempt used, deadline %d", deadline), func(t *testing.T) {
			node, shared := newMempoolNode(5), NewAccountSequences()
			node.void = true
			defer node.run()()
			if r := <-node.send(t, shared, manyPolls, "again", deadline); r.err != nil || !r.obs.Rejected {
				t.Fatalf("the first Submit = %+v, %v; want it rejected", r.obs, r.err)
			}
			node.with(func() { node.void = false })
			included(t, node.send(t, shared, manyPolls, "again", deadline), 5)
			onceEach(t, node, 4)
		})
	}
	t.Run("the wait ran out", func(t *testing.T) {
		node, shared := newMempoolNode(5), NewAccountSequences()
		node.void = true
		req := pendingCommitRequest(t)
		req.TaskID, req.DeadlineHeight = "again", 10_000
		b := node.broadcaster(500, shared)
		first := make(chan sent, 1)
		go func() {
			obs, err := b.Submit(context.Background(), req)
			first <- sent{obs, err}
		}()
		node.until(t, "the first transaction", func() bool { return len(node.pool) == 1 })
		node.block(true)
		node.until(t, "the second transaction", func() bool { return len(node.taken) == 2 })
		if r := <-first; !errors.Is(r.err, ErrInclusionTimeout) {
			t.Fatalf("the first Submit = %+v, %v; want its wait to run out", r.obs, r.err)
		}
		node.block(true)
		node.with(func() { node.void = false })
		defer node.run()()
		if obs, err := b.Submit(context.Background(), req); err != nil || !obs.Accepted {
			t.Fatalf("the second Submit = %+v, %v; want it accepted", obs, err)
		}
		onceEach(t, node, 3)
	})
}

// The node, not this process, finds that the window of a message that waits has closed.
func TestAMessageTheNodeFindsTooLateAfterAWaitIsCounted(t *testing.T) {
	node, shared := newMempoolNode(5), NewAccountSequences()
	defer shared.of("cortex1operator").hold(5, 0)()
	b := node.broadcaster(manyPolls, shared)
	b.cfg.Heights = nil
	req := pendingCommitRequest(t)
	req.TaskID, req.DeadlineHeight = "dated", 160
	out := make(chan error, 1)
	go func() {
		_, err := b.Submit(context.Background(), req)
		out <- err
	}()
	node.until(t, "a second refusal for the sequence", func() bool { return node.refused > 1 })
	node.with(func() { node.height = 200 })
	if err := <-out; !IsDeadlinePassed(err) || shared.GaveUp() != 1 {
		t.Errorf("Submit = %v with %d given up; want its window closed and 1", err, shared.GaveUp())
	}
}
