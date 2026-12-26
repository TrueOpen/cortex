package daemon

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// chainTipIdentityEvery is how often the chain id behind the followed
	// height is read again (/status) while reads keep succeeding. A failed
	// read or a height that went back asks at once: either can mean the
	// endpoint now answers for another chain.
	chainTipIdentityEvery = 30 * time.Second
	minChainTipInterval   = 100 * time.Millisecond
	maxChainTipInterval   = time.Second
	// chainTipReadTimeout ends one read, so a request that hangs does not
	// stop the loop for the client's own timeout.
	chainTipReadTimeout = 3 * time.Second
)

// ChainTip is the process's one source of the chain height. Run reads the
// committed height (/abci_info) at a short interval, holds it for every
// reader, and calls the OnNewBlock functions when it grows.
//
// Before it, the event scan, the task runner and the readiness check each
// asked /status on their own timer. That call loads the validator set, which
// makes it the most expensive read a node serves for a height.
//
// A reader never gets an old height: once the last good reading is older than
// MaxAge, or the chain id behind it is not known, ChainStatus asks /status
// itself and CommittedTip answers that it has nothing, as if Run did not exist.
type ChainTip struct {
	cfg ChainTipConfig

	mu         sync.Mutex
	height     uint64
	readAt     time.Time
	network    string
	identityAt time.Time
	onNewBlock []func()
}

type ChainTipConfig struct {
	// Interval spaces the reads of Run; MaxAge is how old a reading may be
	// handed out, three intervals when zero.
	Interval time.Duration
	MaxAge   time.Duration
	// Committed reads the height the application has committed, now.
	Committed func(context.Context) (uint64, error)
	// Status reads the height and the chain id from the node's /status.
	Status ChainStatusReader
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// ChainTipInterval is the read interval for a node that scans the chain every
// poll: half of it, so that a block is seen sooner than by the scan's timer.
func ChainTipInterval(poll time.Duration) time.Duration {
	return min(max(poll/2, minChainTipInterval), maxChainTipInterval)
}

func NewChainTip(cfg ChainTipConfig) *ChainTip {
	if cfg.Interval <= 0 {
		cfg.Interval = maxChainTipInterval / 2
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 3 * cfg.Interval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ChainTip{cfg: cfg}
}

// OnNewBlock registers f to run on Run's goroutine after each new height. f
// must not block.
func (t *ChainTip) OnNewBlock(f func()) {
	t.mu.Lock()
	t.onNewBlock = append(t.onNewBlock, f)
	t.mu.Unlock()
}

// CommittedTip implements chainclient.CommittedTipSource.
func (t *ChainTip) CommittedTip() (uint64, string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.height == 0 || t.identityAt.IsZero() || t.cfg.Now().Sub(t.readAt) > t.cfg.MaxAge {
		return 0, "", false
	}
	return t.height, t.network, true
}

// ChainStatus answers from the held reading, or from /status without one.
func (t *ChainTip) ChainStatus(ctx context.Context) (uint64, string, error) {
	if height, network, ok := t.CommittedTip(); ok {
		return height, network, nil
	}
	return t.cfg.Status.ChainStatus(ctx)
}

// Run follows the chain until ctx ends. A failed read is not reported here:
// the readers fall back to their own and report what they meet.
func (t *ChainTip) Run(ctx context.Context) error {
	tick := time.NewTicker(t.cfg.Interval)
	defer tick.Stop()
	for {
		_ = t.refresh(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (t *ChainTip) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, chainTipReadTimeout)
	defer cancel()
	// The age counts from before the read.
	startedAt := t.cfg.Now()
	height, err := t.cfg.Committed(ctx)
	t.mu.Lock()
	if err != nil {
		t.identityAt = time.Time{}
		t.mu.Unlock()
		return err
	}
	grew := height > t.height
	if height < t.height {
		t.identityAt = time.Time{}
	}
	t.height, t.readAt = height, startedAt
	identify := t.identityAt.IsZero() || startedAt.Sub(t.identityAt) >= chainTipIdentityEvery
	known := !t.identityAt.IsZero()
	notify := t.onNewBlock
	t.mu.Unlock()

	// With the identity still in force the new block goes out first; without
	// it the readers could not use the height yet.
	if grew && known {
		runAll(notify)
	}
	if !identify {
		return nil
	}
	_, network, err := t.cfg.Status.ChainStatus(ctx)
	t.mu.Lock()
	if err != nil || strings.TrimSpace(network) == "" {
		t.identityAt = time.Time{}
		t.mu.Unlock()
		if err == nil {
			err = fmt.Errorf("CometBFT status names no chain id")
		}
		return err
	}
	t.network, t.identityAt = network, startedAt
	t.mu.Unlock()
	if grew && !known {
		runAll(notify)
	}
	return nil
}

func runAll(fs []func()) {
	for _, f := range fs {
		f()
	}
}
