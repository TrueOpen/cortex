package daemon

import (
	"context"
	"fmt"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// MinFastJoinLookbackBlocks is the smallest lookback a fast join accepts; see
// config.MinFastJoinLookbackBlocks for why, and for the recommended value.
const MinFastJoinLookbackBlocks = config.MinFastJoinLookbackBlocks

// Outcomes of FastJoinCursor.
const (
	FastJoinApplied       = "applied"
	FastJoinStoreNotFresh = "store_not_fresh"
	FastJoinChainTooShort = "chain_shorter_than_lookback"
)

// FastJoinResult says what FastJoinCursor did.
type FastJoinResult struct {
	Outcome     string
	ChainHeight uint64
	// CursorHeight is the cursor the store now holds when Outcome is applied:
	// the first event read is the one of block CursorHeight+1.
	CursorHeight uint64
}

// FastJoinCursor lets a node with an empty store join a long-running chain
// without replaying it from genesis: it writes the event cursor lookback
// blocks behind the committed tip, so the first scan starts there.
//
// Why this is safe for an empty store: every task event is reconciled against
// the chain's own snapshot of that task, read when the event is applied, not
// against state accumulated from earlier events (Reconciler.Apply). What a
// skipped block could carry for this node is a responsibility of its own --
// a task it was dispatched or drawn for -- and an empty store holds none.
// Events of the lookback window are still applied, so a task of this
// operator whose life is still running when the node joins is picked up, as
// long as the lookback covers that life (see MinFastJoinLookbackBlocks).
//
// It changes nothing unless the store is fresh: no cursor written, no
// evidence, no infer or verify record. A store that holds any of them keeps
// its cursor, so a restart of a running node is never rewound or advanced.
func FastJoinCursor(ctx context.Context, db *store.Store, chainHeight func(context.Context) (uint64, error), lookback uint64) (FastJoinResult, error) {
	if db == nil || chainHeight == nil {
		return FastJoinResult{}, fmt.Errorf("fast join needs the store and a chain height reader")
	}
	if lookback < MinFastJoinLookbackBlocks {
		return FastJoinResult{}, fmt.Errorf("fast join lookback %d is below the minimum %d blocks", lookback, MinFastJoinLookbackBlocks)
	}
	fresh, err := freshStore(ctx, db)
	if err != nil {
		return FastJoinResult{}, err
	}
	if !fresh {
		return FastJoinResult{Outcome: FastJoinStoreNotFresh}, nil
	}
	tip, err := chainHeight(ctx)
	if err != nil {
		return FastJoinResult{}, fmt.Errorf("fast join: read the chain height: %w", err)
	}
	if tip <= lookback {
		return FastJoinResult{Outcome: FastJoinChainTooShort, ChainHeight: tip}, nil
	}
	cursor := tip - lookback
	if err := db.SetKeeperLastProcessedHeight(ctx, cursor); err != nil {
		return FastJoinResult{}, fmt.Errorf("fast join: write the event cursor: %w", err)
	}
	return FastJoinResult{Outcome: FastJoinApplied, ChainHeight: tip, CursorHeight: cursor}, nil
}

// freshStore reports whether the store has never processed a Keeper event and
// holds no task of this node.
func freshStore(ctx context.Context, db *store.Store) (bool, error) {
	if has, err := db.HasKeeperCursor(ctx); err != nil || has {
		return false, err
	}
	evidence, err := layout.ListEvidence(ctx, db)
	if err != nil {
		return false, fmt.Errorf("fast join: list stored evidence: %w", err)
	}
	if len(evidence) > 0 {
		return false, nil
	}
	infer, _, err := layout.ListInferRecords(ctx, db)
	if err != nil {
		return false, fmt.Errorf("fast join: list infer records: %w", err)
	}
	if len(infer) > 0 {
		return false, nil
	}
	verify, _, err := layout.ListVerifyRecords(ctx, db)
	if err != nil {
		return false, fmt.Errorf("fast join: list verify records: %w", err)
	}
	return len(verify) == 0, nil
}
