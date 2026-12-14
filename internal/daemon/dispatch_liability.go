package daemon

import (
	"context"
	"math/big"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
)

// acceptedLiabilities holds the task liability of the tickets this node has taken on and whose
// dispatch records the chain state the next offer is checked at may not contain yet.
//
// The winner-eligibility check (checkNode) compares an order's required task liability with the
// bond the chain reports available at the evaluation height. Orders this node accepted a moment
// before are not recorded at that height, so under a burst it accepted more than its bond covers;
// the chain then recorded the later ones as WORKER_DISPATCH_INELIGIBLE, a fault that jails the
// Worker (D9 after run: three in one block, the node's service key revoked).
//
// An offer reserves its liability atomically with the check (reserve): the reservations of the
// other offers being evaluated at the same moment (staged) and of the accepted, unrecorded tickets
// (held) count against the available bond, so two offers evaluated concurrently cannot both take
// the last of it (D9 round-01 #3). A staged reservation becomes held at the accept, goes back with
// a reject or a drop, and lapses after stagedLiabilityTTL; a held one counts until the record is
// in the chain state at the evaluation height, the ticket is released, or acceptedLiabilityTTL.
// The held amount is stored with the dispatch record (LiabilityNeed), so a restart counts it again
// (recover).
type acceptedLiabilities struct {
	mu     sync.Mutex
	staged map[layout.StoredHash]acceptedLiability
	held   map[layout.StoredHash]acceptedLiability
}

type acceptedLiability struct {
	need *big.Int
	// recordedHeight is the record's height once known (0 before).
	recordedHeight uint64
	at             time.Time
}

const (
	// acceptedLiabilityTTL bounds a held entry nothing released: by then its record landed or the
	// ticket ended, and the chain's own figure is right again.
	acceptedLiabilityTTL = 10 * time.Minute
	// stagedLiabilityTTL bounds a reservation whose offer was neither accepted nor released: an
	// offer's answer is due within its accept window (at most maxAcceptWindow).
	stagedLiabilityTTL = 30 * time.Second
)

func newAcceptedLiabilities() *acceptedLiabilities {
	return &acceptedLiabilities{staged: map[layout.StoredHash]acceptedLiability{}, held: map[layout.StoredHash]acceptedLiability{}}
}

// pendingLocked is the liability reserved here and not in the chain state at height, apart from
// ticket's own reservation. Caller holds a.mu.
func (a *acceptedLiabilities) pendingLocked(ticket layout.StoredHash, height uint64, now time.Time) *big.Int {
	total := new(big.Int)
	for k, e := range a.staged {
		switch {
		case now.Sub(e.at) > stagedLiabilityTTL:
			delete(a.staged, k)
		case k != ticket:
			total.Add(total, e.need)
		}
	}
	for k, e := range a.held {
		switch {
		case now.Sub(e.at) > acceptedLiabilityTTL:
			delete(a.held, k)
		case e.recordedHeight != 0 && e.recordedHeight <= height:
			delete(a.held, k) // the chain state at height carries it
		case k != ticket:
			total.Add(total, e.need)
		}
	}
	return total
}

// pending is the liability reserved here and not in the chain state at height.
func (a *acceptedLiabilities) pending(height uint64, now time.Time) *big.Int {
	if a == nil {
		return new(big.Int)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pendingLocked(layout.StoredHash{}, height, now)
}

// reserve stages ticket's liability need when it fits in available together with everything else
// reserved here and not yet in the chain state at height; it reports what was already reserved
// and whether ticket fits. The check and the stage are one step, so concurrent offers cannot both
// pass on the same bond.
func (a *acceptedLiabilities) reserve(ticket layout.StoredHash, need *big.Int, available uint64, height uint64, now time.Time) (*big.Int, bool) {
	if a == nil || need == nil || need.Sign() <= 0 {
		return new(big.Int), true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.pendingLocked(ticket, height, now)
	if new(big.Int).Add(pending, need).Cmp(new(big.Int).SetUint64(available)) > 0 {
		return pending, false
	}
	a.staged[ticket] = acceptedLiability{need: new(big.Int).Set(need), at: now}
	return pending, true
}

// accepted turns the staged liability of ticket into a held one and returns it (nil when there
// was none).
func (a *acceptedLiabilities) accepted(ticket layout.StoredHash, now time.Time) *big.Int {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.staged[ticket]
	delete(a.staged, ticket)
	if !ok {
		return nil
	}
	a.held[ticket] = acceptedLiability{need: e.need, at: now}
	return e.need
}

// stagedNeed is ticket's staged reservation, nil when there is none.
func (a *acceptedLiabilities) stagedNeed(ticket layout.StoredHash) *big.Int {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.staged[ticket]; ok {
		return new(big.Int).Set(e.need)
	}
	return nil
}

// hold counts need for ticket as accepted and unrecorded (a restart's recovery).
func (a *acceptedLiabilities) hold(ticket layout.StoredHash, need *big.Int, now time.Time) {
	if a == nil || need == nil || need.Sign() <= 0 {
		return
	}
	a.mu.Lock()
	a.held[ticket] = acceptedLiability{need: new(big.Int).Set(need), at: now}
	a.mu.Unlock()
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

// unstage gives back ticket's reservation when the offer is refused or dropped; a held entry
// (an accepted ticket) stays until its lease is released.
func (a *acceptedLiabilities) unstage(ticket layout.StoredHash) {
	if a == nil {
		return
	}
	a.mu.Lock()
	delete(a.staged, ticket)
	a.mu.Unlock()
}

// release forgets ticket (its lease went back).
func (a *acceptedLiabilities) release(ticket layout.StoredHash) {
	if a == nil {
		return
	}
	a.mu.Lock()
	delete(a.staged, ticket)
	delete(a.held, ticket)
	a.mu.Unlock()
}

// recoverAcceptedLiabilities counts again, after a restart, the liability of every accepted
// ticket whose record has not been observed, from the amount stored with its record.
func (d *Dispatcher) recoverAcceptedLiabilities(ctx context.Context) error {
	recs, err := layout.AwaitingRecordDispatches(ctx, d.cfg.Store)
	if err != nil {
		return err
	}
	now := d.cfg.Now()
	for _, rec := range recs {
		if rec.State != layout.DispatchAccepted || rec.LiabilityNeed == "" {
			continue
		}
		need, ok := new(big.Int).SetString(rec.LiabilityNeed, 10)
		if !ok {
			continue
		}
		d.liab.hold(rec.TicketHash, need, now)
	}
	return nil
}
