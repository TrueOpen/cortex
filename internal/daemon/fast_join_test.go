package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

const fastJoinLookback = 100800

func tipAt(height uint64, calls *int) func(context.Context) (uint64, error) {
	return func(context.Context) (uint64, error) {
		if calls != nil {
			*calls++
		}
		return height, nil
	}
}

// An empty store joins lookback blocks behind the tip: the first block read
// is tip-lookback+1, not 1.
func TestFastJoinStartsAnEmptyStoreBehindTheTip(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	result, err := FastJoinCursor(ctx, db, tipAt(1_950_000, nil), fastJoinLookback)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != FastJoinApplied || result.ChainHeight != 1_950_000 || result.CursorHeight != 1_849_200 {
		t.Fatalf("result %+v", result)
	}
	if cursor, err := db.KeeperLastProcessedHeight(ctx); err != nil || cursor != 1_849_200 {
		t.Fatalf("cursor %d, %v", cursor, err)
	}
}

// A store that has processed events keeps its cursor: a restart is never
// moved, and the chain is not even read.
func TestFastJoinKeepsTheCursorOfARunningStore(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	if _, err := db.AdvanceKeeperLastProcessedHeight(ctx, 10); err != nil {
		t.Fatal(err)
	}
	calls := 0
	result, err := FastJoinCursor(ctx, db, tipAt(1_950_000, &calls), fastJoinLookback)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != FastJoinStoreNotFresh || calls != 0 {
		t.Fatalf("result %+v, chain read %d times", result, calls)
	}
	if cursor, _ := db.KeeperLastProcessedHeight(ctx); cursor != 10 {
		t.Fatalf("cursor moved to %d", cursor)
	}
}

// A store that holds a task of this node is not fresh even without a cursor:
// skipping blocks could drop that task's events.
func TestFastJoinKeepsAStoreThatHoldsATask(t *testing.T) {
	for _, kind := range []string{"infer", "verify"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			db := openPollerTestStore(t)
			taskHash := layout.StoredHash(codec.HashWithDomain("TEST_TASK", []byte(kind)))
			if err := layout.MergeTask(ctx, db, taskHash, layout.TaskRecord{SessionID: "s", OrderSequence: 1}); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "infer" {
				err = layout.MergeInfer(ctx, db, taskHash, layout.InferRecord{TaskID: "t", Stage: layout.StageQueued})
			} else {
				err = layout.MergeVerify(ctx, db, taskHash, layout.VerifyRecord{TaskID: "t", Stage: layout.StageQueued})
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := FastJoinCursor(ctx, db, tipAt(1_950_000, nil), fastJoinLookback)
			if err != nil {
				t.Fatal(err)
			}
			if result.Outcome != FastJoinStoreNotFresh {
				t.Fatalf("result %+v", result)
			}
			if has, _ := db.HasKeeperCursor(ctx); has {
				t.Fatal("a cursor was written into a store that holds a task")
			}
		})
	}
}

// A chain shorter than the lookback is read from genesis, as before.
func TestFastJoinReadsAShortChainFromGenesis(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	result, err := FastJoinCursor(ctx, db, tipAt(5_000, nil), fastJoinLookback)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != FastJoinChainTooShort {
		t.Fatalf("result %+v", result)
	}
	if has, _ := db.HasKeeperCursor(ctx); has {
		t.Fatal("a cursor was written for a chain shorter than the lookback")
	}
}

func TestFastJoinRefusesALookbackBelowTheFloor(t *testing.T) {
	db := openPollerTestStore(t)
	if _, err := FastJoinCursor(context.Background(), db, tipAt(1_950_000, nil), MinFastJoinLookbackBlocks-1); err == nil ||
		!strings.Contains(err.Error(), "below the minimum") {
		t.Fatalf("error %v", err)
	}
}

// A failed chain read is an error of the scan, retried by the poller; nothing
// is written meanwhile.
func TestFastJoinWritesNothingWhenTheChainCannotBeRead(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	_, err := FastJoinCursor(ctx, db, func(context.Context) (uint64, error) { return 0, errors.New("rpc down") }, fastJoinLookback)
	if err == nil {
		t.Fatal("no error")
	}
	if has, _ := db.HasKeeperCursor(ctx); has {
		t.Fatal("a cursor was written without the chain height")
	}
}

// The poller places the cursor before its first scan, so the first read starts
// behind the tip; it decides once per run.
func TestKeeperPollerFastJoinsBeforeItsFirstScan(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	keeper := &scriptedKeeperEvents{}
	calls := 0
	var seen []FastJoinResult
	poller := NewKeeperPoller(db, keeper, NewReconciler(ReconcilerOptions{}), KeeperPollerConfig{
		FastJoinLookback: fastJoinLookback,
		ChainHeight:      tipAt(1_950_000, &calls),
		OnFastJoin:       func(r FastJoinResult) { seen = append(seen, r) },
	})
	if err := poller.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := poller.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	want := chainclient.BlockEndPosition(1_849_200)
	if len(keeper.positions) != 2 || keeper.positions[0] != want {
		t.Fatalf("first scan from %+v, want %+v", keeper.positions, want)
	}
	if calls != 1 || len(seen) != 1 || seen[0].Outcome != FastJoinApplied {
		t.Fatalf("chain read %d times, outcomes %+v", calls, seen)
	}
}

// Without a lookback the poller reads from genesis and never asks for the tip.
func TestKeeperPollerWithoutFastJoinReadsFromGenesis(t *testing.T) {
	ctx := context.Background()
	db := openPollerTestStore(t)
	keeper := &scriptedKeeperEvents{}
	calls := 0
	poller := NewKeeperPoller(db, keeper, NewReconciler(ReconcilerOptions{}), KeeperPollerConfig{ChainHeight: tipAt(1_950_000, &calls)})
	if err := poller.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(keeper.positions) != 1 || keeper.positions[0] != (chainclient.EventPosition{}) || calls != 0 {
		t.Fatalf("positions %+v, chain read %d times", keeper.positions, calls)
	}
}
