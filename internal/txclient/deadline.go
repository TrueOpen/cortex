package txclient

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// A signed transaction carries Request.DeadlineHeight as its timeout_height:
// the chain refuses it (sdk ErrTxTimeoutHeight, code 30) in any block above
// that height. Once the chain has committed that height, the same bytes can
// never be included again, and re-signing them with the same bound only buys
// the same refusal. The Broadcaster therefore reads the chain height before it
// signs and treats a code 30 refusal as final for that bound:
//
//   - when the bound is the protocol window itself (the usual case: a commit's
//     expiry_height, a reveal deadline, a claim window), the message is dropped
//     and Submit returns a *DeadlinePassedError, which a caller ends the duty
//     on instead of retrying it;
//   - when the request says the bound is only a validity bound of the signed
//     transaction (Request.WindowCloseHeight above it) and the window is still
//     open, the transaction is signed again with a later bound, never past the
//     window.

// CodeTxTimeoutHeight is the Cosmos SDK's ErrTxTimeoutHeight: the block height
// is above the transaction's timeout_height.
const CodeTxTimeoutHeight uint32 = 30

// DefaultRenewBlocks is how far past the current height a transaction whose
// validity bound passed is signed again, when its window allows that much.
const DefaultRenewBlocks uint64 = 20

// ErrTxDeadlinePassed is the class of *DeadlinePassedError.
var ErrTxDeadlinePassed = errors.New("the transaction's deadline height has passed")

// HeightReader reads the chain's last committed block height.
type HeightReader interface {
	CommittedHeight(ctx context.Context) (uint64, error)
}

// DeadlinePassedError is a message dropped because the window it had to land
// in is closed: nothing was broadcast (the chain height was already at the
// window), or the chain refused it with code 30. Retrying it cannot succeed.
type DeadlinePassedError struct {
	TaskID string
	Kind   Kind
	// DeadlineHeight is the timeout_height the transaction carried or would
	// have carried; WindowCloseHeight the last height the protocol takes the
	// message at (equal to DeadlineHeight unless the request named a window).
	DeadlineHeight    uint64
	WindowCloseHeight uint64
	// Height is the chain height the window was found closed at.
	Height uint64
	// TxHash is set when the chain refused a broadcast transaction (code 30).
	TxHash string
}

func (e *DeadlinePassedError) Error() string {
	where := "before signing"
	if e.TxHash != "" {
		where = "refused on chain (tx " + e.TxHash + ")"
	}
	return fmt.Sprintf("%s for task %s dropped %s: chain height %d is at or past the deadline height %d (window close %d), so it can no longer be included",
		e.Kind, e.TaskID, where, e.Height, e.DeadlineHeight, e.WindowCloseHeight)
}

func (e *DeadlinePassedError) Unwrap() error { return ErrTxDeadlinePassed }

// IsDeadlinePassed reports a message dropped because its window closed.
func IsDeadlinePassed(err error) bool { return errors.Is(err, ErrTxDeadlinePassed) }

// timeoutHeightLog matches the chain's code 30 log, for example
// "block height: 2430674, timeout height: 2430622: tx timeout height".
var timeoutHeightLog = regexp.MustCompile(`block height:\s*(\d+)`)

// heightFromTimeoutLog is the block height a code 30 refusal names, or 0.
func heightFromTimeoutLog(log string) uint64 {
	m := timeoutHeightLog.FindStringSubmatch(log)
	if len(m) != 2 {
		return 0
	}
	h, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0
	}
	return h
}

// windowClose is the last height the protocol takes the request's message at.
func windowClose(req Request) uint64 {
	if req.WindowCloseHeight > req.DeadlineHeight {
		return req.WindowCloseHeight
	}
	return req.DeadlineHeight
}

// timeoutFor returns the timeout_height to sign the request with at a chain
// height of at least seen (0: unknown). bound is the timeout used by a previous
// attempt of this Submit, 0 on the first. A transaction lands at the earliest
// in the block after the committed one, so a bound at or below the committed
// height is already dead.
func (b *Broadcaster) timeoutFor(ctx context.Context, req Request, bound, seen uint64) (uint64, error) {
	if req.DeadlineHeight == 0 {
		return b.undatedTimeout(ctx, bound, seen), nil
	}
	if bound == 0 {
		bound = req.DeadlineHeight
	}
	height := seen
	if b.cfg.Heights != nil {
		// A failed read is not fatal: the chain enforces the bound anyway,
		// and a code 30 refusal is handled below.
		if h, err := b.cfg.Heights.CommittedHeight(ctx); err == nil && h > height {
			height = h
		}
	}
	if height < bound {
		return bound, nil
	}
	window := windowClose(req)
	if height >= window {
		return 0, &DeadlinePassedError{TaskID: req.TaskID, Kind: req.Kind, DeadlineHeight: bound, WindowCloseHeight: window, Height: height}
	}
	renew := b.cfg.RenewBlocks
	if renew == 0 {
		renew = DefaultRenewBlocks
	}
	return min(height+renew, window), nil
}

// undatedTimeout is the timeout_height of a request without a deadline: none, or, when the
// account's sequences are shared, undatedTimeoutBlocks ahead and renewed for as long as the
// message is sent.
func (b *Broadcaster) undatedTimeout(ctx context.Context, bound, seen uint64) uint64 {
	if b.cfg.Sequences == nil || b.cfg.Heights == nil {
		return 0
	}
	height := seen
	if h, err := b.cfg.Heights.CommittedHeight(ctx); err == nil {
		height = max(height, h)
	}
	if height == 0 || height < bound {
		return bound
	}
	return height + undatedTimeoutBlocks
}

// windowOpen reports whether the protocol still takes the request's message at height.
func windowOpen(req Request, height uint64) bool {
	return req.DeadlineHeight == 0 || height < windowClose(req)
}
