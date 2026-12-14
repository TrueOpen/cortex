package daemon

import (
	"math/big"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
)

// acceptedLiabilities holds the task liability of the tickets this node accepted whose dispatch
// records the chain state the next offer is checked at may not contain yet.
//
// The winner-eligibility check (checkNode) compares an order's required task liability with the
// bond the chain reports available at the evaluation height. Orders this node accepted a moment
// before are not recorded at that height, so under a burst it accepted more than its bond covers;
// the chain then recorded the later ones as WORKER_DISPATCH_INELIGIBLE, a fault that jails the
// Worker (D9 after run: three in one block, the node's service key revoked). Each accepted
// ticket's liability now counts against the available bond until its record is in the chain
// state at the evaluation height, or the ticket is released, or acceptedLiabilityTTL passed.
type acceptedLiabilities struct {
	mu sync.Mutex
	// staged holds the liability of an offer between its checks and its accept.
	staged map[layout.StoredHash]acceptedLiability
	held   map[layout.StoredHash]acceptedLiability
}

type acceptedLiability struct {
	need *big.Int
	// recordedHeight is the record's height once known (0 before).
	recordedHeight uint64
	at             time.Time
}

// acceptedLiabilityTTL bounds an entry nothing released: by then its record landed or the ticket
// ended, and the chain's own figure is right again.
const acceptedLiabilityTTL = 10 * time.Minute

func newAcceptedLiabilities() *acceptedLiabilities {
	return &acceptedLiabilities{staged: map[layout.StoredHash]acceptedLiability{}, held: map[layout.StoredHash]acceptedLiability{}}
}

// pending is the liability accepted here and not yet in the chain state at height.
func (a *acceptedLiabilities) pending(height uint64, now time.Time) *big.Int {
	total := new(big.Int)
	if a == nil {
		return total
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.staged {
		if now.Sub(e.at) > acceptedLiabilityTTL {
			delete(a.staged, k) // checked, never accepted nor dropped through release
		}
	}
	for k, e := range a.held {
		switch {
		case now.Sub(e.at) > acceptedLiabilityTTL:
			delete(a.held, k)
		case e.recordedHeight != 0 && e.recordedHeight <= height:
			delete(a.held, k) // the chain state at height carries it
		default:
			total.Add(total, e.need)
		}
	}
	return total
}

// stage keeps the liability of an offer that passed its checks, until it is accepted or dropped.
func (a *acceptedLiabilities) stage(ticket layout.StoredHash, need *big.Int, now time.Time) {
	if a == nil || need == nil || need.Sign() <= 0 {
		return
	}
	a.mu.Lock()
	a.staged[ticket] = acceptedLiability{need: new(big.Int).Set(need), at: now}
	a.mu.Unlock()
}

// accepted turns the staged liability of ticket into a held one.
func (a *acceptedLiabilities) accepted(ticket layout.StoredHash, now time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.staged[ticket]
	delete(a.staged, ticket)
	if ok {
		a.held[ticket] = acceptedLiability{need: e.need, at: now}
	}
}

// recorded notes the height the ticket's record landed at.
func (a *acceptedLiabilities) recorded(ticket layout.StoredHash, height uint64) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.held[ticket]; ok {
		e.recordedHeight = height
		a.held[ticket] = e
	}
}

// release forgets ticket (released, rejected or dropped).
func (a *acceptedLiabilities) release(ticket layout.StoredHash) {
	if a == nil {
		return
	}
	a.mu.Lock()
	delete(a.staged, ticket)
	delete(a.held, ticket)
	a.mu.Unlock()
}
