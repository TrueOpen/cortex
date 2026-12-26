package txclient

import (
	"context"
	"regexp"
	"strconv"
	"sync"
)

// Several paths of one node sign as the same account: a Verifier seat's commits, reveals and
// reports, the daily model support confirmation, receipt rescues, dispatch claims. Each reads the
// account sequence from the node, which answers that of the blocks it has executed. Two of them at
// once, or a second one while the first is in the mempool, sign the same sequence and the node
// refuses the later one; on a node behind the chain head that lasts as long as the node is behind.
//
// AccountSequences gives the transactions of one account different sequences. One transaction at a
// time reads the sequence, signs and broadcasts. The wait for its inclusion is outside that turn,
// so a transaction that is slow to land does not keep the others from being sent.
//
// With several in flight, a transaction depends on the ones before it: when the node loses them,
// each Submit sends its own bytes again and the node takes them back lowest sequence first. When
// an earlier one can never land and nothing else takes its sequence, the ones after it are signed
// again (rebroadcaster.gap).

// AccountSequences is shared by every Broadcaster of a process that may sign as the same account.
// A nil one gives every transaction the sequence the node answers, as without it.
type AccountSequences struct {
	mu       sync.Mutex
	accounts map[string]*accountSequence
}

// NewAccountSequences returns an empty AccountSequences.
func NewAccountSequences() *AccountSequences {
	return &AccountSequences{accounts: map[string]*accountSequence{}}
}

func (s *AccountSequences) of(address string) *accountSequence {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[address]
	if a == nil {
		a = &accountSequence{turn: make(chan struct{}, 1), waiting: map[uint64]int{}, open: map[uint64]uint64{}}
		s.accounts[address] = a
	}
	return a
}

type accountSequence struct {
	turn chan struct{} // holds one token while a transaction is signed and broadcast

	mu      sync.Mutex
	waiting map[uint64]int // sequences of broadcast transactions a Submit is waiting for
	// open has the sequences of transactions that may still land and that no Submit waits for: a
	// wait that ran out, or a transaction of the node's mempool this process did not send. The
	// value is the transaction's timeout height, 0 when it has none or it is not known.
	open map[uint64]uint64
	// floor is above every sequence this process has seen in a block. A node that answers less is
	// behind that block (the process changed to another chain node).
	floor uint64
}

// hold keeps sequence from being given to another transaction until the returned func is called.
func (a *accountSequence) hold(sequence uint64) func() {
	if a == nil {
		return func() {}
	}
	a.mu.Lock()
	a.waiting[sequence]++
	delete(a.open, sequence)
	a.mu.Unlock()
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.waiting[sequence]--; a.waiting[sequence] <= 0 {
			delete(a.waiting, sequence)
		}
	})
}

// ended records how the wait for obs ended: seen in a block, or not known.
func (a *accountSequence) ended(obs Observation, unknown bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case obs.IncludedHeight != 0:
		a.floor = max(a.floor, obs.AccountSequence+1)
	case unknown:
		a.open[obs.AccountSequence] = obs.DeadlineHeight
	}
}

// next is the sequence to sign: the first at or after committed (the account's sequence on the
// node) that no transaction in flight has. expected, when not 0, is the sequence the node asked
// for when it refused the previous try; its mempool knows of transactions this process does not.
// ok is false when the sequence the node asks for is taken: a waiting transaction has it, which
// the node lost and its Submit sends again (rebroadcast.go), or it is in a block the node has not
// executed yet.
func (a *accountSequence) next(committed, expected uint64) (sequence uint64, ok bool) {
	if a == nil {
		return committed, true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for s := range a.open {
		if s < committed {
			delete(a.open, s)
		}
	}
	if expected != 0 {
		sequence = max(committed, expected)
		for s := max(committed, a.floor); s < sequence; s++ {
			if _, known := a.open[s]; !known && a.waiting[s] == 0 {
				a.open[s] = 0
			}
		}
		return sequence, a.waiting[sequence] == 0 && sequence >= a.floor
	}
	for sequence = max(committed, a.floor); ; sequence++ {
		if _, open := a.open[sequence]; !open && a.waiting[sequence] == 0 {
			return sequence, true
		}
	}
}

// filled reports whether the sequences from expected (what the node asks for) up to sequence are
// all accounted for: in a block, waited for, or of a transaction that may still land at height.
func (a *accountSequence) filled(expected, sequence, height uint64) bool {
	if a == nil {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for s := max(expected, a.floor); s < sequence; s++ {
		timeout, open := a.open[s]
		if a.waiting[s] == 0 && !(open && (timeout == 0 || height < timeout)) {
			return false
		}
	}
	return true
}

// sendTurn is one Submit's hold on its account's turn. take and give may be repeated.
type sendTurn struct {
	account *accountSequence
	held    bool
}

func (t *sendTurn) take(ctx context.Context) error {
	if t.account == nil || t.held {
		return nil
	}
	select {
	case t.account.turn <- struct{}{}:
		t.held = true
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *sendTurn) give() {
	if t.held {
		t.held = false
		<-t.account.turn
	}
}

// maxSequenceWaits bounds the polls one Submit waits for a sequence another transaction has.
const maxSequenceWaits = 60

var sequenceMismatch = regexp.MustCompile(`account sequence mismatch, expected (\d+), got \d+`)

// expectedSequence is the sequence a node's refusal (CodeWrongSequence) asks for, 0 when the log
// does not name one.
func expectedSequence(log string) uint64 {
	m := sequenceMismatch.FindStringSubmatch(log)
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseUint(m[1], 10, 64)
	return n
}
