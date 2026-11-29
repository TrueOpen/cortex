package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/verifier"
)

// withSelectedVerifiers gives the fixture task a verification round that
// selected Verifiers and has not reached its reveal phase.
func withSelectedVerifiers(snapshot chainclient.TaskSnapshot, round uint64) chainclient.TaskSnapshot {
	n := chainclient.NewUint64String
	a := &snapshot.VerifierAssignment
	a.VerifyRound, a.SessionID, a.TaskID = n(round), snapshot.Assignment.SessionID, snapshot.Assignment.TaskID
	a.FormalVerifierSet = []string{"v1", "v2", "v3"}
	a.OpenVerifyHeight, a.SampleSeedReadyHeight, a.CommitDeadlineHeight, a.VerifyDeadlineHeight = n(10), n(12), n(100), n(200)
	a.SampleSeedStatus, a.ParamVersion = "PENDING", "1"
	a.VerifierCandidateWindowHash = chainclient.HexHash{1}
	a.SampleRandomnessAggregationBlocks, a.WorkerRevealWindowBlocks, a.RevealWindowBlocks, a.Stage3BuilderGraceBlocks = n(1), n(1), n(1), n(1)
	return snapshot
}

func panelRevealEvent(round string) chainclient.KeeperEvent {
	return chainclient.KeeperEvent{
		Type: chainclient.KeeperEventRevealPhaseStarted, TaskID: "live-task", SessionID: "session-1", Height: 40,
		Attributes: map[string]string{"reveal_deadline_height": "140", "verify_round": round},
	}
}

// The reveal phase of a Verifier panel round is announced for a task whose own
// verification round selected nobody and so has no reveal deadline. Binding the
// event to that round answered with a retryable error and held the event poller
// on the block for as long as the task was not settled, on every node of the
// chain. It is handed to the audit duty and otherwise passed over.
func TestReconcilerPassesOverTheRevealPhaseOfAPanelRound(t *testing.T) {
	hash := codec.HashWithDomain("TEST_ORDER", []byte("live-task"))
	for name, tc := range map[string]struct {
		round string
		// selected: the task's own verification round selected Verifiers.
		selected bool
	}{
		"panel round 2 of a task whose round 1 selected nobody": {"2", false},
		"late round 3": {"3", false},
		"round 3 of a task with a verifier assignment": {"3", true},
		"round 4": {"4", false},
	} {
		snapshot := validTaskSnapshot("session-1", "live-task", hash)
		snapshot.VerifierAssignment.VerifyRound = chainclient.NewUint64String(1)
		if tc.selected {
			snapshot = withSelectedVerifiers(snapshot, 1)
		} else if len(snapshot.VerifierAssignment.FormalVerifierSet) != 0 {
			t.Fatal("fixture must be a task whose verification round selected nobody")
		}
		if err := snapshot.Validate(); err != nil {
			t.Fatalf("%s: fixture: %v", name, err)
		}
		var quarantined, observed []chainclient.KeeperEvent
		r := NewReconciler(ReconcilerOptions{
			TaskReader:         staticKeeperTaskReader{snapshot: snapshot},
			OnQuarantinedEvent: func(event chainclient.KeeperEvent) { quarantined = append(quarantined, event) },
			OnVerifyRoundEvent: func(_ context.Context, event chainclient.KeeperEvent) error {
				observed = append(observed, event)
				return nil
			},
		})
		effects, err := r.Apply(context.Background(), []chainclient.KeeperEvent{panelRevealEvent(tc.round)})
		if err != nil {
			t.Fatalf("%s: Apply() error = %v; the poller would stay on this block", name, err)
		}
		if len(effects) != 0 || len(quarantined) != 0 {
			t.Fatalf("%s: effects %#v, quarantined %#v; a panel round is not the task runner's", name, effects, quarantined)
		}
		if len(observed) != 1 || observed[0].Attributes["verify_round"] != tc.round {
			t.Fatalf("%s: the audit duty did not see the event: %#v", name, observed)
		}
	}
}

// A logprob round keeps its rule: a reveal-phase event of the round the
// assignment describes, or of a challenge round 2 the queried node has not
// caught up with, is still bound to the chain's reveal deadline.
func TestReconcilerStillBindsTheRevealPhaseOfALogprobRound(t *testing.T) {
	hash := codec.HashWithDomain("TEST_ORDER", []byte("live-task"))
	for name, tc := range map[string]struct {
		assignmentRound uint64
		eventRound      string
	}{
		"the assignment's round":             {1, "1"},
		"challenge round 2, assignment at 2": {2, "2"},
		"challenge round 2, node lagging":    {1, "2"},
	} {
		snapshot := withSelectedVerifiers(validTaskSnapshot("session-1", "live-task", hash), tc.assignmentRound)
		if err := snapshot.Validate(); err != nil {
			t.Fatalf("%s: fixture: %v", name, err)
		}
		r := NewReconciler(ReconcilerOptions{TaskReader: staticKeeperTaskReader{snapshot: snapshot}})
		if _, err := r.Apply(context.Background(), []chainclient.KeeperEvent{panelRevealEvent(tc.eventRound)}); !chainclient.IsRetryable(err) {
			t.Fatalf("%s: Apply() error = %v, want the retryable error of a deadline not readable yet", name, err)
		}
	}
}

// An observer that could not store the event stops the page, so the event is
// delivered again; it also sees accepted commits, and nothing else.
func TestReconcilerVerifyRoundObserver(t *testing.T) {
	failing := NewReconciler(ReconcilerOptions{
		OnVerifyRoundEvent: func(context.Context, chainclient.KeeperEvent) error { return errors.New("disk full") },
	})
	if _, err := failing.Apply(context.Background(), []chainclient.KeeperEvent{panelRevealEvent("2")}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Apply() error = %v", err)
	}
	var seen []chainclient.KeeperEventType
	r := NewReconciler(ReconcilerOptions{
		OnVerifyRoundEvent: func(_ context.Context, event chainclient.KeeperEvent) error {
			seen = append(seen, event.Type)
			return nil
		},
	})
	_, _ = r.Apply(context.Background(), []chainclient.KeeperEvent{
		{Type: chainclient.KeeperEventCommitAccepted, TaskID: "live-task", Height: 40, Verifier: "v1", Attributes: map[string]string{"verify_round": "2"}},
		{Type: chainclient.KeeperEventCommitDeadlineClosed, TaskID: "live-task", Height: 41},
	})
	if len(seen) != 1 || seen[0] != chainclient.KeeperEventCommitAccepted {
		t.Fatalf("observed %v", seen)
	}
}

type panelRelayStub struct {
	answers map[string]error
	asked   []string
}

func (s *panelRelayStub) RelayVerifyCommit(_ context.Context, task store.VerifyTask, _ nodewire.VerifyCommitV1) (builderclient.VerifyRelayAck, error) {
	s.asked = append(s.asked, task.BuilderOperatorAddress)
	return builderclient.VerifyRelayAck{}, s.answers[task.BuilderOperatorAddress]
}
func (s *panelRelayStub) RelayVerifyResult(_ context.Context, task store.VerifyTask, _ nodewire.ResultReceiptV3) (builderclient.VerifyRelayAck, error) {
	s.asked = append(s.asked, task.BuilderOperatorAddress)
	return builderclient.VerifyRelayAck{}, s.answers[task.BuilderOperatorAddress]
}

// A panel round's commit and result are offered to the task's Builders in the
// chain's order, with the error classes of a logprob relay.
func TestPanelRelayOffersTheTaskBuildersInOrder(t *testing.T) {
	builders := func(context.Context, string) ([]string, error) { return []string{"b1", "b2", "b3"}, nil }
	refused := builderclient.Permanent(errors.New("round not carried"))
	ctx := context.Background()

	stub := &panelRelayStub{answers: map[string]error{"b1": refused}}
	if err := PanelCommitRelay(stub, builders).RelayVerifyCommit(ctx, verifier.CommitRelayRequest{TaskID: "t"}); err != nil {
		t.Fatalf("the second Builder took it: %v", err)
	}
	if strings.Join(stub.asked, ",") != "b1,b2" {
		t.Fatalf("asked %v", stub.asked)
	}

	stub = &panelRelayStub{answers: map[string]error{"b1": refused, "b2": refused, "b3": refused}}
	err := PanelCommitRelay(stub, builders).RelayVerifyCommit(ctx, verifier.CommitRelayRequest{TaskID: "t"})
	if !verifier.CommitRelayNotOffered(err) {
		t.Fatalf("every Builder refused for good, so the node may submit itself: %v", err)
	}

	stub = &panelRelayStub{answers: map[string]error{"b1": refused, "b2": errors.New("unreachable"), "b3": refused}}
	err = PanelResultRelay(stub, builders).RelayVerifyResult(ctx, verifier.ResultRelayRequest{TaskID: "t"})
	if err == nil || verifier.ResultRelayNotOffered(err) {
		t.Fatalf("a Builder that could not be reached may still carry it; a self-submission must not race it: %v", err)
	}

	if PanelCommitRelay(nil, builders) != nil || PanelResultRelay(stub, nil) != nil {
		t.Fatal("without a relay or a Builder reader there is no relay exit")
	}
	var none VerifyCommitRelay
	if relay := PanelCommitRelay(none, builders); relay != nil {
		t.Fatal("a nil relay must stay a nil exit, not a non-nil interface")
	}
}
