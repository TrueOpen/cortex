package txclient

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/TrueOpen/cortex/internal/codec"
)

// A Submit that broadcast its transaction and then ran out of its poll window does not know how
// the transaction ended. On a node that is behind the chain head (a public full node 30 to 150 s
// behind was seen on testnet) the transaction is usually already in a block the node has not
// executed yet. Signing the message again at that point is wrong twice: the node still answers
// the old account sequence, so the new transaction competes with the first for the same
// sequence, and once the first is visible the second is a duplicate the chain refuses (or, for a
// replayable message, takes and charges again). A V1 Verifier seat did exactly that with its
// commits until its poll window was raised by hand.
//
// So the Broadcaster remembers, per message (task, kind, payload), the transaction it broadcast
// and whose end it has not seen. The next Submit of the same message:
//
//  1. looks the transaction up by hash: found, it goes on from there (inclusion, Keeper
//     confirmation) and nothing is signed or sent;
//  2. not found, and the node's height is at or past the transaction's timeout height, or the
//     signer's account sequence is past the transaction's: it can no longer be included, it is
//     forgotten and the message is signed again as before;
//  3. otherwise the transaction may still land: the same signed bytes are broadcast again (the
//     same hash, so it cannot be included twice; a node that dropped it takes it back) and the
//     Submit waits for that hash for another poll window.
//
// Within one wait the same bytes are sent again every few blocks (rebroadcast.go).
//
// The memory is per process: after a restart the message is signed again, as it always was.

// maxPendingTxs bounds the remembered transactions of one Broadcaster; past it the oldest goes.
const maxPendingTxs = 256

type pendingTx struct {
	signed  []byte
	obs     Observation // as broadcast: hash, sequence, fee, timeout height
	address string      // the signer's account
	order   uint64
}

func (b *Broadcaster) pendingFor(digest codec.Hash) (pendingTx, bool) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	p, ok := b.pending[digest]
	return p, ok
}

func (b *Broadcaster) rememberPending(digest codec.Hash, p pendingTx) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	if b.pending == nil {
		b.pending = map[codec.Hash]pendingTx{}
	}
	b.pendingSeq++
	p.order = b.pendingSeq
	p.signed = append([]byte(nil), p.signed...)
	b.pending[digest] = p
	for len(b.pending) > maxPendingTxs {
		var oldest codec.Hash
		first := true
		for k, v := range b.pending {
			if first || v.order < b.pending[oldest].order {
				oldest, first = k, false
			}
		}
		delete(b.pending, oldest)
	}
}

func (b *Broadcaster) forgetPending(digest codec.Hash) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	delete(b.pending, digest)
}

// outcomeUnknown reports an error of a wait that leaves the broadcast transaction's end open: a
// poll window that ran out, a cancelled wait, or a dependency that did not answer.
func outcomeUnknown(err error) bool {
	return errors.Is(err, ErrInclusionTimeout) || errors.Is(err, ErrConfirmationTimeout) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || retryableDependencyError(err)
}

// awaitPending waits for the remembered transaction of digest and forgets it once its end is
// known.
func (b *Broadcaster) awaitPending(ctx context.Context, req Request, digest codec.Hash, obs Observation) (Observation, error) {
	var again *rebroadcaster
	if p, ok := b.pendingFor(digest); ok {
		again = &rebroadcaster{b: b, req: req, p: p}
	}
	out, err := b.waitForInclusionAndConfirmation(ctx, req, obs, again)
	if again != nil {
		account := b.cfg.Sequences.of(again.p.address)
		var passed *DeadlinePassedError
		switch {
		case errors.Is(err, errTxRefused):
			// Another node may still hold it.
		case errors.Is(err, errTxDead), errors.As(err, &passed):
			account.settle(out.AccountSequence, 0)
		case out.IncludedHeight != 0:
			account.settle(out.AccountSequence, out.IncludedHeight)
		}
	}
	if err == nil || !outcomeUnknown(err) {
		b.forgetPending(digest)
	}
	return out, err
}

// resumePending takes up the transaction an earlier Submit of this message left open. done is
// false when that transaction can no longer be included: it is forgotten and the caller signs
// the message again.
func (b *Broadcaster) resumePending(ctx context.Context, req Request, digest codec.Hash, p pendingTx) (Observation, bool, error) {
	if req.AccountSequence != 0 && req.AccountSequence != p.obs.AccountSequence {
		// The caller names another sequence: its transaction is not this one.
		b.forgetPending(digest)
		return Observation{}, false, nil
	}
	account := b.cfg.Sequences.of(p.address)
	defer account.hold(p.obs.AccountSequence, p.obs.DeadlineHeight)()
	// await is awaitPending, with done false when the message is to be signed again.
	await := func() (Observation, bool, error) {
		out, err := b.awaitPending(ctx, req, digest, p.obs)
		if errors.Is(err, errTxDead) {
			return Observation{}, false, nil
		}
		return out, true, err
	}
	hash := p.obs.TxHash
	visible := func() (bool, error) {
		_, err := b.cfg.RPC.Tx(ctx, hash)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, ErrTxNotFound) || retryableDependencyError(err):
			return false, nil
		default:
			return false, err
		}
	}
	drop := func(why string) (Observation, bool, error) {
		// One more look: the fact that rules the transaction out and the lookup by hash are
		// two reads of a node that may have moved in between.
		if found, err := visible(); err != nil {
			return p.obs, true, err
		} else if found {
			return await()
		}
		slog.Warn("earlier transaction of this message can no longer be included; signing the message again",
			"kind", string(req.Kind), "task_id", req.TaskID, "tx_hash", hash, "sequence", p.obs.AccountSequence, "why", why)
		b.forgetPending(digest)
		account.settle(p.obs.AccountSequence, 0)
		return Observation{}, false, nil
	}

	found, err := visible()
	if err != nil {
		return p.obs, true, err
	}
	if found {
		return await()
	}
	if p.obs.DeadlineHeight != 0 && b.cfg.Heights != nil {
		if h, err := b.cfg.Heights.CommittedHeight(ctx); err == nil && h >= p.obs.DeadlineHeight {
			return drop("the chain is at or past its timeout height")
		}
	}
	if state, err := b.cfg.RPC.Account(ctx, p.address); err == nil && state.Sequence > p.obs.AccountSequence {
		return drop("its account sequence was used by another transaction")
	}
	slog.Info("earlier transaction of this message is not visible on the node yet; broadcasting the same bytes again and waiting for it instead of signing a new one",
		"kind", string(req.Kind), "task_id", req.TaskID, "tx_hash", hash, "sequence", p.obs.AccountSequence)
	if result, err := b.cfg.RPC.BroadcastTx(ctx, p.signed); err == nil {
		switch result.Code {
		case CodeOK, CodeTxInMempoolCache, CodeWrongSequence, CodeMempoolFull:
			// Taken (again), still held, refused for a sequence the node's mempool already
			// counts, or not taken right now: in each case the first transaction may still land. A sequence truly used
			// up shows in the account read of the next Submit.
		default:
			// The node refuses these bytes for good (fee, timeout height, size).
			return drop("the node refuses it now: " + strings.TrimSpace(result.Log))
		}
	}
	return await()
}
