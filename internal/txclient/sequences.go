package txclient

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"sync"

	"github.com/TrueOpen/cortex/internal/codec"
)

// Several paths of one node sign as the same account: a Verifier seat's commits, reveals and
// reports, the daily model support confirmation, receipt rescues, dispatch claims. Each reads the
// account sequence from the node, which answers that of the blocks it has executed. Two of them at
// once, or a second one while the first is in the mempool, sign the same sequence and the node
// refuses the later one; on a node behind the chain head that lasts as long as the node is behind.
//
// AccountSequences gives the transactions of one account different sequences. One transaction at a
// time reads the sequence, signs and broadcasts. The wait for its inclusion is outside that turn,
// so a transaction that is slow to land does not keep the others from being sent. A turn on a node
// that does not answer lasts as long as the retries of its requests.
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
		a = &accountSequence{turn: make(chan struct{}, 1), waiting: map[uint64]*heldSequence{}, open: map[uint64]uint64{}, used: map[signedAs]struct{}{}}
		s.accounts[address] = a
	}
	return a
}

type accountSequence struct {
	turn chan struct{} // holds one token while a transaction is signed and broadcast

	mu      sync.Mutex
	waiting map[uint64]*heldSequence // broadcast transactions a Submit is waiting for, by sequence
	// open has the sequences of transactions that may still land and that no Submit waits for: a
	// wait that ran out, or a transaction of the node's mempool this process did not send. The
	// value is the height from which the transaction cannot land any more, 0 when not known.
	open map[uint64]uint64
	// floor is above every sequence this process has seen in a block, the last one at
	// floorHeight. A node that answers less has not executed that block (the process changed to
	// another chain node), or the transaction did not use its sequence; lower tells them apart.
	floor, floorHeight uint64
	gaveUp             uint64
	// used has what was sent before, oldest first in usedOrder (unusedTimeout).
	used      map[signedAs]struct{}
	usedOrder []signedAs
}

// signedAs is what makes the bytes of one message's transaction differ from those of the last.
type signedAs struct {
	message           codec.Hash
	sequence, timeout uint64
}

// maxUsed bounds the remembered transactions of one account; past it the oldest goes.
const maxUsed = 1024

// sent records that a node was given message's transaction signed with sequence and timeout.
func (a *accountSequence) sent(message codec.Hash, sequence, timeout uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k := signedAs{message, sequence, timeout}
	if _, ok := a.used[k]; ok {
		return
	}
	a.used[k] = struct{}{}
	if a.usedOrder = append(a.usedOrder, k); len(a.usedOrder) > maxUsed {
		delete(a.used, a.usedOrder[0])
		a.usedOrder = a.usedOrder[1:]
	}
}

// unusedTimeout is timeout, or the first height below it that message was not yet sent with at
// sequence, by this Submit or an earlier one. The same timeout would give the same bytes, and
// the chain's index and the node's mempool know those by how they ended before.
func (a *accountSequence) unusedTimeout(message codec.Hash, sequence, timeout uint64) uint64 {
	if a == nil {
		return timeout
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for t := timeout; t > 0; t-- {
		if _, ok := a.used[signedAs{message, sequence, t}]; !ok {
			return t
		}
	}
	return timeout
}

type heldSequence struct {
	holders int
	timeout uint64
	over    bool // how the transaction ended is known
}

// laterTimeout is the later of two timeout heights, 0 being none.
func laterTimeout(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

// hold keeps sequence from being given to another transaction until the returned func is called.
// Unless settle was called for it by then, the transaction may still land, until timeout.
func (a *accountSequence) hold(sequence, timeout uint64) func() {
	if a == nil {
		return func() {}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.waiting[sequence]
	if h == nil {
		h = &heldSequence{timeout: timeout}
		a.waiting[sequence] = h
	} else if h.over {
		h.over, h.timeout = false, timeout
	} else {
		h.timeout = laterTimeout(h.timeout, timeout)
	}
	if before, open := a.open[sequence]; open {
		h.timeout = laterTimeout(h.timeout, before)
		delete(a.open, sequence)
	}
	h.holders++
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if h.holders--; h.holders > 0 {
			return
		}
		delete(a.waiting, sequence)
		if !h.over {
			a.open[sequence] = h.timeout
		}
	})
}

// settle records how a held transaction ended: in a block at height, or, with height 0, not and
// never, so that its sequence is free.
func (a *accountSequence) settle(sequence, height uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if h := a.waiting[sequence]; h != nil {
		h.over = true
	}
	delete(a.open, sequence)
	if height != 0 && sequence >= a.floor {
		a.floor, a.floorHeight = sequence+1, height
	}
}

// lower takes the node's answer over the floor when the node, read at height, has executed the
// block the floor comes from. A transaction can be in a block without using its sequence: one
// that fails the checks before its messages run does not.
func (a *accountSequence) lower(committed, height uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if committed < a.floor && height >= a.floorHeight {
		slog.Warn("the chain did not use a sequence this node took for used; using it again",
			"sequence", committed, "taken_for_next", a.floor, "height", height)
		a.floor, a.floorHeight = committed, height
	}
}

// canLand reports whether an open transaction holds sequence at height (0: not known).
func (a *accountSequence) canLand(sequence, height uint64) bool {
	timeout, open := a.open[sequence]
	return open && (timeout == 0 || height < timeout)
}

// next is the sequence to sign at height: the first at or after committed (the account's
// sequence on the node) that no transaction in flight has. expected, when not 0, is the sequence
// the node asked for when it refused the previous try; its mempool knows of transactions this
// process does not. ok is false when the sequence the node asks for is taken: a waiting
// transaction has it, which the node lost and its Submit sends again (rebroadcast.go), or it is
// in a block the node has not executed yet. It is false too when maxInFlight transactions are
// waited for, unless the sequence is before one of them, which may need it to land.
func (a *accountSequence) next(committed, expected, height uint64) (sequence uint64, ok bool) {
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
	defer func() {
		if !ok || len(a.waiting) < maxInFlight {
			return
		}
		ok = false
		for s := range a.waiting {
			ok = ok || s > sequence
		}
	}()
	if expected != 0 {
		sequence = max(committed, expected)
		for s := max(committed, a.floor); s < sequence; s++ {
			if _, known := a.open[s]; !known && a.waiting[s] == nil {
				// Its timeout is not known. This process signs none further ahead than this.
				a.open[s] = 0
				if height != 0 {
					a.open[s] = height + undatedTimeoutBlocks
				}
			}
		}
		return sequence, a.waiting[sequence] == nil && sequence >= a.floor
	}
	for sequence = max(committed, a.floor); a.waiting[sequence] != nil || a.canLand(sequence, height); {
		sequence++
	}
	return sequence, true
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
		if a.waiting[s] == nil && !a.canLand(s, height) {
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

// maxInFlight bounds the transactions of one account that are waited for at once. The chain takes
// 16 fee-exempt transactions of one signer per block.
const maxInFlight = 16

// undatedTimeoutBlocks is the timeout, in blocks ahead, of a transaction whose message names no
// deadline. Without one it could land for ever, and the transactions behind it could never tell
// that its sequence is free. It is above what a chain node in use was seen to be behind (330).
const undatedTimeoutBlocks uint64 = 600

// GaveUp counts the messages that were given up while they waited for a sequence.
func (s *AccountSequences) GaveUp() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var n uint64
	for _, a := range s.accounts {
		a.mu.Lock()
		n += a.gaveUp
		a.mu.Unlock()
	}
	return n
}

func (a *accountSequence) giveUp(req Request, waits int, why error) {
	a.mu.Lock()
	a.gaveUp++
	inFlight := len(a.waiting)
	a.mu.Unlock()
	slog.Error("message given up while it waited for an account sequence",
		"kind", string(req.Kind), "task_id", req.TaskID, "polls", waits, "in_flight", inFlight, "why", why)
}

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
