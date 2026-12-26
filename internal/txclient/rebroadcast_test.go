package txclient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// blockNode is a laggingNode whose chain makes one block per height read, so
// a wait of the Broadcaster runs over blocks.
type blockNode struct {
	laggingNode
	onBlock func(height uint64)
}

func (n *blockNode) CommittedHeight(context.Context) (uint64, error) {
	n.height++
	if n.onBlock != nil {
		n.onBlock(n.height)
	}
	return n.height, nil
}

func newBlockBroadcaster(node *blockNode, signer *seqSigner, every uint64) *Broadcaster {
	return NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: 60, PollInterval: time.Nanosecond, Signer: signer, RPC: node, Heights: node,
		Confirmer: confirmAlways(), RebroadcastBlocks: every})
}

// The node takes the transaction and loses it. The same bytes go out again
// within the same Submit, and only every RebroadcastBlocks blocks.
func TestRebroadcastLandsATransactionTheNodeLost(t *testing.T) {
	for name, tc := range map[string]struct{ configured, want uint64 }{
		"default": {0, DefaultRebroadcastBlocks}, "configured": {12, 12},
	} {
		t.Run(name, func(t *testing.T) {
			node, signer := &blockNode{}, &seqSigner{}
			node.sequence, node.height = 5, 100
			var sentAt []uint64
			node.onBroadcast = func(n int, tx []byte) BroadcastResult {
				sentAt = append(sentAt, node.height)
				if n == 3 { // the first and second copies are lost
					node.catchUp(tx, node.height+1)
				}
				return BroadcastResult{Code: CodeOK}
			}
			obs, err := newBlockBroadcaster(node, signer, tc.configured).Submit(context.Background(), pendingCommitRequest(t))
			if err != nil || !obs.Accepted || obs.AccountSequence != 5 {
				t.Fatalf("Submit = %+v, %v; want the transaction accepted at sequence 5", obs, err)
			}
			if len(signer.requests) != 1 || len(node.broadcasts) != 3 {
				t.Fatalf("signed %d, broadcast %d; want 1 and 3", len(signer.requests), len(node.broadcasts))
			}
			for i, tx := range node.broadcasts {
				if string(tx) != string(node.broadcasts[0]) {
					t.Fatalf("broadcast %d sent other bytes: %q", i, tx)
				}
			}
			if got := sentAt[2] - sentAt[1]; got != tc.want {
				t.Fatalf("sent again after %d blocks, want %d (%v)", got, tc.want, sentAt)
			}
		})
	}
}

// The first broadcast is in a block the node does not show by hash yet. The
// copy is refused; the refusal is not the transaction's end.
func TestRebroadcastRefusedForAnIncludedTransactionIsNotAFailure(t *testing.T) {
	for name, code := range map[string]uint32{
		"in the cache": CodeTxInMempoolCache, "sequence used": CodeWrongSequence, "mempool full": CodeMempoolFull, "any other": CodeInsufficientFee,
	} {
		t.Run(name, func(t *testing.T) {
			node, signer := &blockNode{}, &seqSigner{}
			node.sequence = 5
			node.onBroadcast = func(n int, tx []byte) BroadcastResult {
				if n == 1 {
					return BroadcastResult{Code: CodeOK}
				}
				if n == 3 {
					node.catchUp(node.broadcasts[0], 9)
				}
				return BroadcastResult{Code: code, Log: "refused"}
			}
			obs, err := newBlockBroadcaster(node, signer, 0).Submit(context.Background(), pendingCommitRequest(t))
			if err != nil || !obs.Accepted || obs.Rejected || obs.IncludedHeight != 9 {
				t.Fatalf("Submit = %+v, %v; want the first transaction accepted at height 9", obs, err)
			}
			if len(signer.requests) != 1 {
				t.Fatalf("signed %d times, want 1", len(signer.requests))
			}
		})
	}
}

// The account sequence moves with the block, the lookup by hash a little
// later: an included transaction must not be signed again in between.
func TestRebroadcastWaitsForTheIndexerBeforeSigningAgain(t *testing.T) {
	node, signer := &blockNode{}, &seqSigner{}
	node.sequence = 5
	node.onBlock = func(h uint64) {
		switch h {
		case 6: // included: counted, not indexed
			node.sequence = 6
		case 9:
			node.sequence--
			node.catchUp(node.broadcasts[0], 6)
		}
	}
	obs, err := newBlockBroadcaster(node, signer, 0).Submit(context.Background(), pendingCommitRequest(t))
	if err != nil || !obs.Accepted || obs.IncludedHeight != 6 {
		t.Fatalf("Submit = %+v, %v; want the first transaction accepted at height 6", obs, err)
	}
	if len(signer.requests) != 1 || len(node.broadcasts) != 1 {
		t.Fatalf("signed %d, broadcast %d; want 1 and 1", len(signer.requests), len(node.broadcasts))
	}
}

// Another transaction of the account took the lost one's sequence: its bytes
// can never land, and the message is signed once more at the next sequence.
func TestRebroadcastSignsAgainWhenTheSequenceWentToAnotherTransaction(t *testing.T) {
	lose := func(node *blockNode) {
		node.sequence = 5
		node.onBroadcast = func(_ int, tx []byte) BroadcastResult {
			if strings.Contains(string(tx), "seq=6") {
				node.catchUp(tx, 50)
			}
			return BroadcastResult{Code: CodeOK}
		}
	}
	check := func(t *testing.T, signer *seqSigner, obs Observation, err error) {
		t.Helper()
		if err != nil || !obs.Accepted || obs.AccountSequence != 6 {
			t.Fatalf("Submit = %+v, %v; want acceptance at sequence 6", obs, err)
		}
		if len(signer.requests) != 2 || signer.requests[1].AccountSequence != 6 {
			t.Fatalf("sign requests %+v, want a second one at sequence 6", signer.requests)
		}
	}
	t.Run("while waiting", func(t *testing.T) {
		node, signer := &blockNode{}, &seqSigner{}
		lose(node)
		node.onBlock = func(h uint64) {
			if h == 3 {
				node.sequence = 6
			}
		}
		b := newBlockBroadcaster(node, signer, 0)
		obs, err := b.Submit(context.Background(), pendingCommitRequest(t))
		check(t, signer, obs, err)
		if len(b.pending) != 0 {
			t.Fatalf("%d transactions still pending", len(b.pending))
		}
	})
	t.Run("while a later Submit waits", func(t *testing.T) {
		node, signer := &blockNode{}, &seqSigner{}
		lose(node)
		b := newBlockBroadcaster(node, signer, 0)
		b.cfg.PollAttempts = 3
		if _, err := b.Submit(context.Background(), pendingCommitRequest(t)); !errors.Is(err, ErrInclusionTimeout) {
			t.Fatalf("first Submit error = %v", err)
		}
		b.cfg.PollAttempts = 60
		from := node.height
		node.onBlock = func(h uint64) {
			if h == from+2 {
				node.sequence = 6
			}
		}
		obs, err := b.Submit(context.Background(), pendingCommitRequest(t))
		check(t, signer, obs, err)
	})
}

// A node that takes nothing yet (code 20) is asked again; the message is not
// reported as refused while attempts are left.
func TestSubmitAsksAgainWhenTheNodeTakesNothingYet(t *testing.T) {
	node, signer := &blockNode{}, &seqSigner{}
	node.sequence = 5
	node.onBroadcast = func(n int, tx []byte) BroadcastResult {
		if n < 3 {
			return BroadcastResult{Code: CodeMempoolFull, Log: "the node has just started"}
		}
		node.catchUp(tx, 7)
		return BroadcastResult{Code: CodeOK}
	}
	obs, err := newBlockBroadcaster(node, signer, 0).Submit(context.Background(), pendingCommitRequest(t))
	if err != nil || !obs.Accepted || obs.AccountSequence != 5 || len(node.broadcasts) != 3 {
		t.Fatalf("Submit = %+v, %v after %d broadcasts; want acceptance at sequence 5 on the third", obs, err, len(node.broadcasts))
	}
}

// The node the seat reads is far behind the chain, stays behind for a while
// and then catches up many blocks at a time. Until it reaches the block that
// decides, its height, sequence and lookups say nothing: the message is not
// signed again and only the same bytes are repeated, whatever it answers.
func TestRebroadcastThroughALagThatIsCaughtUp(t *testing.T) {
	const start, slow, step = 1000, 30, 20
	answers := []uint32{CodeOK, CodeTxInMempoolCache, CodeWrongSequence, CodeMempoolFull}
	for _, lag := range []uint64{100, 200, 330} {
		for _, taken := range []bool{false, true} {
			t.Run(fmt.Sprintf("lag=%d taken=%v", lag, taken), func(t *testing.T) {
				node, signer := &blockNode{}, &seqSigner{}
				node.sequence, node.height = 5, start
				// The block that uses up sequence 5: with the transaction itself,
				// or (taken) with an earlier one of the account that the node has
				// not executed yet.
				decided := uint64(start) + lag + 1
				if taken {
					decided = start + lag/2
				}
				repeats := 0
				node.onBroadcast = func(n int, tx []byte) BroadcastResult {
					if strings.Contains(string(tx), "seq=6") {
						if node.height < decided {
							t.Errorf("signed again at height %d, before the node reached %d", node.height, decided)
						}
						node.catchUp(tx, node.height+1)
						return BroadcastResult{Code: CodeOK}
					}
					if string(tx) != string(node.broadcasts[0]) {
						t.Errorf("broadcast %d sent other bytes: %q", n, tx)
					}
					if n == 1 {
						return BroadcastResult{Code: CodeOK}
					}
					repeats++
					return BroadcastResult{Code: answers[n%len(answers)], Log: "still behind"}
				}
				node.onBlock = func(h uint64) {
					if h > start+slow && h < start+lag {
						node.height = min(h+step, start+lag)
					}
					switch {
					case node.height < decided:
					case node.sequence == 5:
						node.sequence = 6
					case !taken && len(node.visible) == 0: // the indexer, one block later
						node.sequence--
						node.catchUp(node.broadcasts[0], decided)
					}
				}
				obs, err := newBlockBroadcaster(node, signer, 0).Submit(context.Background(), pendingCommitRequest(t))
				if err != nil || !obs.Accepted || obs.Rejected {
					t.Fatalf("Submit = %+v, %v; want acceptance", obs, err)
				}
				signed, sequence := 1, uint64(5)
				if taken {
					signed, sequence = 2, 6
				}
				if len(signer.requests) != signed || obs.AccountSequence != sequence {
					t.Fatalf("signed %d times, accepted at sequence %d; want %d and %d", len(signer.requests), obs.AccountSequence, signed, sequence)
				}
				if repeats < len(answers) {
					t.Fatalf("only %d repeats while the node was behind", repeats)
				}
			})
		}
	}
}
