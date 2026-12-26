package chainclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// tipNode is a CometBFT RPC whose block store and application heights are set
// apart: results are readable once the block executed, which is the height the
// application committed.
type tipNode struct {
	mu             sync.Mutex
	stored, commit uint64
	results        string
	calls          map[string]int
	srv            *httptest.Server
}

func newTipNode(t *testing.T, stored, commit uint64) *tipNode {
	n := &tipNode{stored: stored, commit: commit, calls: map[string]int{}}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.calls[r.URL.Path]++
		var h uint64
		_, _ = fmt.Sscan(r.URL.Query().Get("height"), &h)
		switch r.URL.Path {
		case "/status":
			fmt.Fprintf(w, `{"result":{"node_info":{"network":"c-1"},"sync_info":{"latest_block_height":"%d"}}}`, n.stored)
		case "/header":
			fmt.Fprintf(w, `{"result":{"header":{"chain_id":"c-1","height":"%d"}}}`, n.stored)
		case "/block_results":
			if h > n.commit {
				http.Error(w, "could not find results", http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(w, `{"result":{"height":"%d","txs_results":[%s]}}`, h, n.results)
		case "/block":
			fmt.Fprintf(w, `{"result":{"block":{"header":{"chain_id":"c-1","height":"%d"},"data":{"txs":["dHg="]}}}}`, h)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(n.srv.Close)
	return n
}

type fixedTip struct {
	height uint64
	ok     bool
}

func (f fixedTip) CommittedTip() (uint64, string, bool) { return f.height, "c-1", f.ok }

// At any instant the followed height lets the scan read at least as far as
// /status did, for every read_behind_blocks.
func TestCommittedTipNeverReadsLessThanStatus(t *testing.T) {
	const stored = 50
	for _, commit := range []uint64{stored, stored - 1} { // executed, or still executing
		for depth := uint64(0); depth <= 3; depth++ {
			n := newTipNode(t, stored, commit)
			scan := func(tip CommittedTipSource) uint64 {
				c := NewCometEventClient(CometEventClientConfig{RPCURL: n.srv.URL, ChainID: "c-1", FinalityDepth: depth})
				if tip != nil {
					c.FollowTip(tip)
				}
				page, err := c.FinalizedEvents(context.Background(), BlockEndPosition(40))
				if err != nil {
					t.Fatalf("commit %d depth %d: %v", commit, depth, err)
				}
				return page.FinalizedHeight
			}
			before, after := scan(nil), scan(fixedTip{commit, true})
			if after < before {
				t.Errorf("committed %d, read_behind %d: scan reached %d, /status reached %d", commit, depth, after, before)
			}
			if depth == 1 && commit == stored && after != before+1 {
				t.Errorf("an executed block waits for the next one: reached %d, want %d", after, before+1)
			}
		}
	}
}

func TestFollowedTipFallsBackToStatus(t *testing.T) {
	n := newTipNode(t, 50, 50)
	c := NewCometEventClient(CometEventClientConfig{RPCURL: n.srv.URL, ChainID: "c-1", FinalityDepth: 1})
	c.FollowTip(fixedTip{})
	page, err := c.FinalizedEvents(context.Background(), BlockEndPosition(48))
	if err != nil || page.FinalizedHeight != 49 || n.calls["/status"] != 1 {
		t.Fatalf("without a held height: finalized %d, %d /status, %v", page.FinalizedHeight, n.calls["/status"], err)
	}
	// A held height below the cursor is not a chain that went back.
	c.FollowTip(fixedTip{45, true})
	if page, err = c.FinalizedEvents(context.Background(), BlockEndPosition(49)); err != nil || len(page.Events) != 0 {
		t.Fatalf("old held height: %+v, %v", page, err)
	}
	// /status below the cursor is.
	var ahead *CursorAheadOfChainError
	if _, err = c.FinalizedEvents(context.Background(), BlockEndPosition(60)); !errors.As(err, &ahead) || ahead.ChainHeight != 50 {
		t.Fatalf("cursor above the chain: %v", err)
	}
}

func TestBlockIsReadOnlyForEventsNamedByTransaction(t *testing.T) {
	for _, tc := range []struct {
		name, results string
		blocks        int
		hash          bool
	}{
		{"fee events only", `{"code":0,"events":[{"type":"tx","attributes":[{"key":"fee","value":""}]},{"type":"message","attributes":[]}]}`, 0, false},
		{"failed transaction", `{"code":5,"events":[{"type":"custom","attributes":[]}]}`, 0, false},
		{"another event", `{"code":0,"events":[{"type":"tx","attributes":[]},{"type":"custom","attributes":[]}]}`, 1, true},
	} {
		n := newTipNode(t, 50, 50)
		n.results = tc.results
		c := NewCometEventClient(CometEventClientConfig{RPCURL: n.srv.URL, ChainID: "c-1"})
		page, err := c.FinalizedEvents(context.Background(), BlockEndPosition(49))
		if err != nil || page.FinalizedHeight != 50 || n.calls["/block"] != tc.blocks {
			t.Errorf("%s: finalized %d, %d /block, %v", tc.name, page.FinalizedHeight, n.calls["/block"], err)
		}
		for _, e := range page.Events {
			if (e.TxHash != "") != tc.hash {
				t.Errorf("%s: event %s has tx hash %q", tc.name, e.RawType, e.TxHash)
			}
		}
	}
}

func TestChainHeightReadsHeaderNotStatus(t *testing.T) {
	n := newTipNode(t, 50, 49)
	h, err := NewKeeperABCIClient(n.srv.URL).ChainHeight(context.Background())
	if err != nil || h != 50 || n.calls["/status"] != 0 {
		t.Fatalf("height %d, %d /status, %v", h, n.calls["/status"], err)
	}
}
