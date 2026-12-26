package txclient

import (
	"context"
	"errors"
	"log/slog"
	"strings"
)

// A node can answer a broadcast with code 0 and still lose the transaction: it stops with the
// transaction in its mempool, all nodes stop for an upgrade, or the mempool evicts it. The
// account sequence is then unused and no node has the transaction, so waiting for its hash alone
// ends only with the poll window (tx.poll_attempts × keeper.poll_interval_ms, minutes), which can
// be longer than the window the message has to land in. While it waits, the Broadcaster therefore
// sends the same signed bytes again every RebroadcastBlocks blocks. The hash and the sequence are
// the same, so the chain can include them once at most, and a node that still holds them, or
// already has them in a block, refuses the copy, which says nothing about the first one.

// DefaultRebroadcastBlocks is RebroadcastBlocks when it is 0.
const DefaultRebroadcastBlocks uint64 = 5

// CodeMempoolFull is the Cosmos SDK's ErrMempoolIsFull: the node does not take the transaction
// now and may take the same bytes later.
const CodeMempoolFull uint32 = 20

// errTxDead is a broadcast transaction that can no longer be included; its message is to be
// signed again.
var errTxDead = errors.New("the broadcast transaction can no longer be included")

// rebroadcaster repeats one pending transaction while its inclusion is waited for.
type rebroadcaster struct {
	b    *Broadcaster
	req  Request
	p    pendingTx
	last uint64 // height of the last round, 0 before the first read
	dead bool   // the last round found the transaction could no longer be included
}

// tick runs after a lookup that did not find the transaction. It returns errTxDead when the
// transaction cannot be included any more.
//
// That needs two rounds in a row, with a lookup by hash before each: a node counts an included
// transaction in the account sequence at once but shows it by hash only when its indexer has
// written it, and in between an included transaction looks like one whose sequence another
// transaction took.
func (r *rebroadcaster) tick(ctx context.Context) error {
	if r == nil || r.b.cfg.Heights == nil || len(r.p.signed) == 0 {
		return nil
	}
	height, err := r.b.cfg.Heights.CommittedHeight(ctx)
	if err != nil {
		return nil
	}
	every := r.b.cfg.RebroadcastBlocks
	if every == 0 {
		every = DefaultRebroadcastBlocks
	}
	if r.last == 0 || height < r.last {
		r.last = height
		return nil
	}
	if height-r.last < every {
		return nil
	}
	r.last = height

	why := ""
	if r.p.obs.DeadlineHeight != 0 && height >= r.p.obs.DeadlineHeight {
		why = "the chain is at or past its timeout height"
	} else if account, err := r.b.cfg.RPC.Account(ctx, r.p.address); err != nil {
		return nil
	} else if account.Sequence > r.p.obs.AccountSequence {
		why = "its account sequence was used by another transaction"
	}
	if why != "" {
		if !r.dead {
			r.dead = true
			return nil
		}
		slog.Warn("broadcast transaction can no longer be included; signing the message again",
			"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "sequence", r.p.obs.AccountSequence, "why", why)
		return errTxDead
	}
	r.dead = false

	result, err := r.b.cfg.RPC.BroadcastTx(ctx, r.p.signed)
	if err != nil {
		return nil
	}
	switch result.Code {
	case CodeOK:
		slog.Warn("broadcast transaction was no longer in the node's mempool; the same bytes were taken again",
			"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "sequence", r.p.obs.AccountSequence, "height", height)
	case CodeTxInMempoolCache, CodeWrongSequence, CodeMempoolFull:
		// Still held, counted by the node's mempool or just included, or not taken right now.
	default:
		// Not an end by itself: the first broadcast may be in another node's mempool.
		slog.Info("the node refuses the broadcast transaction's bytes now; still waiting for it",
			"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "code", result.Code, "log", strings.TrimSpace(result.Log))
	}
	return nil
}
