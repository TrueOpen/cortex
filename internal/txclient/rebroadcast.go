package txclient

import (
	"context"
	"errors"
	"fmt"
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

// errTxRefused is an errTxDead whose bytes the node keeps refusing for another reason than the
// sequence. Another node may still hold them, so the message is signed again at the same sequence:
// the chain takes one of the two.
var errTxRefused = fmt.Errorf("%w: the node keeps refusing it", errTxDead)

// rebroadcaster repeats one pending transaction while its inclusion is waited for.
type rebroadcaster struct {
	b    *Broadcaster
	req  Request
	p    pendingTx
	last uint64 // height of the last round, 0 before the first read
	dead bool   // the last round found the transaction could no longer be included
	gap  bool   // the last round found a sequence before this one that nothing will use
	bad  bool   // the node refused the bytes in the last round, not for the sequence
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
	} else if r.b.cfg.Sequences.of(r.p.address).lower(account.Sequence, height); account.Sequence > r.p.obs.AccountSequence {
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
	gap, bad := r.gap, r.bad
	r.gap, r.bad = false, false

	result, err := r.b.cfg.RPC.BroadcastTx(ctx, r.p.signed)
	if err != nil {
		return nil
	}
	switch result.Code {
	case CodeOK:
		slog.Warn("broadcast transaction was no longer in the node's mempool; the same bytes were taken again",
			"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "sequence", r.p.obs.AccountSequence, "height", height)
	case CodeWrongSequence:
		return r.refused(result.Log, height, every, gap)
	case CodeTxInMempoolCache, CodeMempoolFull:
		// Still held, counted by the node's mempool or just included, or not taken right now.
	default:
		// Not an end by itself: the first broadcast may be in another node's mempool.
		slog.Info("the node refuses the broadcast transaction's bytes now; still waiting for it",
			"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "code", result.Code, "log", strings.TrimSpace(result.Log))
		if r.b.cfg.Sequences != nil {
			if bad {
				return errTxRefused
			}
			r.bad = true
		}
	}
	return nil
}

// refused handles a refusal of the bytes for their sequence. Usually the node's mempool already
// counts it, or it has just been included. With AccountSequences the node may also ask for an
// earlier one: it lost the transactions before this one too. They are sent again by their own
// Submits, and this one follows a block later rather than a whole round. When nothing can use an
// earlier sequence any more, no block will ever take this transaction (nor does another node hold
// it: a mempool drops it with the one before it), and after two rounds the message is signed again
// at a sequence that is free.
func (r *rebroadcaster) refused(log string, height, every uint64, gap bool) error {
	account, expected := r.b.cfg.Sequences.of(r.p.address), expectedSequence(log)
	if account == nil || expected == 0 || expected >= r.p.obs.AccountSequence {
		return nil
	}
	if account.filled(expected, r.p.obs.AccountSequence, height) {
		r.last = height + 1 - min(every, height)
		return nil
	}
	if !gap {
		r.gap = true
		return nil
	}
	slog.Warn("a sequence before the broadcast transaction's is no longer used by any transaction; signing the message again",
		"kind", string(r.req.Kind), "task_id", r.req.TaskID, "tx_hash", r.p.obs.TxHash, "sequence", r.p.obs.AccountSequence, "node_expects", expected)
	return errTxDead
}
