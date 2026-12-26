package daemon

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// rotatingVrfChain serves one Builder's VRF key as the chain does: a rotation
// registered at some height is pending for the next epoch and becomes active
// in the EndBlock of the last block before it.
type rotatingVrfChain struct {
	DispatchChainView
	registered uint64 // 0: no rotation
	reads      int
}

const vrfEpochLen = 100

func (c *rotatingVrfChain) BuilderVrfKeyAt(_ context.Context, _ string, height uint64) (chainclient.VrfKeySnapshot, error) {
	c.reads++
	old, next := []byte{1}, []byte{2}
	key := chainclient.VrfKeySnapshot{ActivePubkey: old, ActiveFromEpoch: 1}
	if c.registered == 0 || height < c.registered {
		return key, nil
	}
	from := c.registered/vrfEpochLen + 1
	if height >= from*vrfEpochLen-1 {
		return chainclient.VrfKeySnapshot{ActivePubkey: next, ActiveFromEpoch: from}, nil
	}
	key.PendingPubkey, key.PendingFromEpoch = next, from
	return key, nil
}

// orderKey is the key ticketContext takes from a snapshot for an order of
// epoch, nil when it refuses the snapshot.
func orderKey(v chainclient.VrfKeySnapshot, epoch uint64) []byte {
	if v.PendingPubkey != nil && epoch >= v.PendingFromEpoch {
		return v.PendingPubkey
	}
	if epoch < v.ActiveFromEpoch {
		return nil
	}
	return v.ActivePubkey
}

// At every height across two epoch boundaries and a rotation, an order of the
// previous, the current or the next epoch gets the key a read at that height
// gives, whatever is held.
func TestOrderVrfKeyIsTheOneReadAtTheHeight(t *testing.T) {
	ctx := context.Background()
	for _, registered := range []uint64{0, 300, 301, 350, 385, 398, 399} {
		chain, truth := &rotatingVrfChain{registered: registered}, &rotatingVrfChain{registered: registered}
		f := newDispatchFacts(chain)
		f.epochLen.Store(vrfEpochLen)
		for height := uint64(290); height < 520; height++ {
			f.Warm(height, []func(*dispatchFacts) error{func(g *dispatchFacts) error { return f.warmVrfKey(ctx, g, "b", height) }})
			for _, epoch := range []uint64{height/vrfEpochLen - 1, height / vrfEpochLen, height/vrfEpochLen + 1} {
				got, err := f.OrderVrfKeyAt(ctx, "b", epoch*vrfEpochLen+5, height)
				if err != nil {
					t.Fatal(err)
				}
				want, _ := truth.BuilderVrfKeyAt(ctx, "b", height)
				if g, w := orderKey(got, epoch), orderKey(want, epoch); string(g) != string(w) {
					t.Fatalf("rotation registered at %d, height %d, order of epoch %d: key %v, want %v", registered, height, epoch, g, w)
				}
			}
		}
	}
}

// Within an epoch the read-ahead reads the key once, and every height again
// near its end.
func TestVrfKeyIsReadAheadOncePerEpoch(t *testing.T) {
	ctx := context.Background()
	chain := &rotatingVrfChain{}
	f := newDispatchFacts(chain)
	f.epochLen.Store(vrfEpochLen)
	warm := func(from, to uint64) int {
		before := chain.reads
		for height := from; height < to; height++ {
			if !f.Warm(height, []func(*dispatchFacts) error{func(g *dispatchFacts) error { return f.warmVrfKey(ctx, g, "b", height) }}) {
				t.Fatalf("no set held at %d", height)
			}
		}
		return chain.reads - before
	}
	// The state of height 299 already serves epoch 3.
	if got := warm(299, 379); got != 1 {
		t.Fatalf("%d reads in heights 299-378, want 1", got)
	}
	if got := warm(379, 400); got != 21 {
		t.Fatalf("%d reads in heights 379-399, want one each (21)", got)
	}
	if got := warm(400, 479); got != 0 {
		t.Fatalf("%d reads in heights 400-478, want 0: the key read at 399 serves epoch 4", got)
	}
}

// A key whose rotation is already due, or that serves only from a later
// epoch, is never held.
func TestAnUnsettledVrfKeyIsNotHeld(t *testing.T) {
	for name, key := range map[string]chainclient.VrfKeySnapshot{
		"rotation due":  {ActivePubkey: []byte{1}, ActiveFromEpoch: 1, PendingPubkey: []byte{2}, PendingFromEpoch: 3},
		"not yet valid": {ActivePubkey: []byte{1}, ActiveFromEpoch: 4},
	} {
		chain := &fixedVrfChain{key: key}
		f := newDispatchFacts(chain)
		f.epochLen.Store(vrfEpochLen)
		for height := uint64(320); height < 325; height++ {
			f.Warm(height, []func(*dispatchFacts) error{func(g *dispatchFacts) error { return f.warmVrfKey(context.Background(), g, "b", height) }})
		}
		if chain.reads != 5 || len(f.vrfHeld) != 0 {
			t.Errorf("%s: %d reads over 5 heights, %d held; want 5 and 0", name, chain.reads, len(f.vrfHeld))
		}
	}
}

type fixedVrfChain struct {
	DispatchChainView
	key   chainclient.VrfKeySnapshot
	reads int
}

func (c *fixedVrfChain) BuilderVrfKeyAt(context.Context, string, uint64) (chainclient.VrfKeySnapshot, error) {
	c.reads++
	return c.key, nil
}
