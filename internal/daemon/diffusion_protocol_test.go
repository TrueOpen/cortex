package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// protocolChain is a diffusionChain that answers which protocol a task runs
// under and counts both reads.
type protocolChain struct {
	*diffusionChain
	v1       bool
	err      error
	audits   int
	question int
}

func (c *protocolChain) AnchorAudit(ctx context.Context, taskID string) (*taskv1.AnchorAuditState, error) {
	c.audits++
	return c.diffusionChain.AnchorAudit(ctx, taskID)
}

func (c *protocolChain) TaskV1ProtocolEnabled(context.Context, string) (bool, error) {
	c.question++
	return c.v1, c.err
}

func newProtocolHarness(t *testing.T, chain *protocolChain) *diffusionDaemonHarness {
	t.Helper()
	h := newDiffusionDaemonHarness(t)
	h.generate(t)
	chain.diffusionChain = h.chain
	h.worker.cfg.Chain = chain
	return h
}

// steps runs n audit passes, 3 s apart.
func (h *diffusionDaemonHarness) steps(t *testing.T, n int) {
	t.Helper()
	for range n {
		if err := h.worker.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.now = h.now.Add(3 * time.Second)
	}
}

func (h *diffusionDaemonHarness) records(t *testing.T) int {
	t.Helper()
	records, err := h.worker.tasks.list()
	if err != nil {
		t.Fatal(err)
	}
	return len(records)
}

func TestV1TaskAuditIsNotReadAgain(t *testing.T) {
	chain := &protocolChain{v1: true}
	h := newProtocolHarness(t, chain)
	h.steps(t, 100)
	if chain.audits != 1 || chain.question != 1 {
		t.Fatalf("%d audit reads and %d protocol reads in 100 passes, want 1 and 1", chain.audits, chain.question)
	}
	// The record lives as long as before.
	if h.records(t) != 1 {
		t.Fatal("the V1 task lost its record")
	}
	h.now = h.now.Add(defaultDiffusionRecordTTL + time.Hour)
	h.steps(t, 2)
	if h.records(t) != 0 || len(h.worker.protocols) != 0 {
		t.Fatalf("past the TTL: %d records, %d protocols kept", h.records(t), len(h.worker.protocols))
	}
}

func TestOtherTasksAreReadOnEveryPass(t *testing.T) {
	for _, tc := range []struct {
		name     string
		chain    protocolChain
		question int
	}{
		{"not V1", protocolChain{}, 1},
		// 40 passes are 2 minutes: asked at 0 s and 60 s.
		{"unknown", protocolChain{v1: true, err: chainclient.ErrNotFound}, 2},
		{"read failed", protocolChain{v1: true, err: errors.New("node offline")}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := tc.chain
			h := newProtocolHarness(t, &chain)
			h.steps(t, 40)
			if chain.audits != 40 || chain.question != tc.question {
				t.Fatalf("%d audit reads and %d protocol reads in 40 passes, want 40 and %d", chain.audits, chain.question, tc.question)
			}
			// An audit drawn now is acted on in the next pass.
			h.chain.mu.Lock()
			h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: "trueopen1another"}
			h.chain.mu.Unlock()
			h.steps(t, 1)
			if h.records(t) != 0 {
				t.Fatal("the audit was not acted on")
			}
		})
	}
}

// A chain client that cannot tell the protocol leaves every task read.
func TestTasksAreReadWithoutAProtocolReader(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	h.generate(t)
	h.steps(t, 3)
	if len(h.worker.protocols) != 0 || h.records(t) != 1 {
		t.Fatalf("%d protocols, %d records", len(h.worker.protocols), h.records(t))
	}
}
