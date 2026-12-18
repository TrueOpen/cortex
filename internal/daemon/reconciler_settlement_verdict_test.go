package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
)

// settlementEvent is the EventTaskSettled frame as the chain emits it: the
// verdict attribute carries the protobuf enum's full name, which is the whole
// reason this file exists.
func settlementEvent(taskID, verdict, height string) chainclient.KeeperEvent {
	return chainclient.KeeperEvent{
		Type: chainclient.KeeperEventSettleAccepted, TaskID: taskID, SessionID: "session-1", Height: 30,
		Attributes: map[string]string{"verdict": verdict, "settlement_height": height},
	}
}

// settledSnapshot is terminalTaskSnapshot with the settlement verdict under
// test. chainclient's snapshot constructors normalize, so a snapshot always
// holds the short form; passing a long one here would not be reachable state.
func settledSnapshot(sessionID, taskID string, acceptedTaskHash codec.Hash, verdict string) chainclient.TaskSnapshot {
	snapshot := terminalTaskSnapshot(sessionID, taskID, acceptedTaskHash)
	snapshot.Settlement.TaskVerdict = verdict
	return snapshot
}

// TestSettledEventWithTheEnumNameIsNotQuarantined is the regression test for
// the verdict-encoding bug. The chain event attribute spells the verdict
// "TASK_VERDICT_PASS" and the Keeper snapshot spells it "PASS"; comparing them
// literally quarantined every single EventTaskSettled, so no settlement was
// ever recorded locally (~37.8k occurrences per testnet node). Without this
// case the fix is unverified.
func TestSettledEventWithTheEnumNameIsNotQuarantined(t *testing.T) {
	tests := []struct {
		name      string
		snapshot  string
		eventAttr string
		wantPhase string
	}{
		{
			name:      "event carries the enum name, snapshot the short form",
			snapshot:  "PASS",
			eventAttr: "TASK_VERDICT_PASS",
			wantPhase: "PASS",
		},
		{
			name:      "both sides already short",
			snapshot:  "PASS",
			eventAttr: "PASS",
			wantPhase: "PASS",
		},
		{
			name:      "a multi word verdict survives normalization",
			snapshot:  "NO_CONSENSUS",
			eventAttr: "TASK_VERDICT_NO_CONSENSUS",
			wantPhase: "NO_CONSENSUS",
		},
		{
			name:      "a failing verdict is still a match, not an error",
			snapshot:  "FAIL",
			eventAttr: "TASK_VERDICT_FAIL",
			wantPhase: "FAIL",
		},
		{
			// The comparison is skipped when the event announces nothing, so
			// the snapshot alone decides the phase.
			name:      "event announces no verdict",
			snapshot:  "PASS",
			eventAttr: "",
			wantPhase: "PASS",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hash := codec.HashWithDomain("TEST_ORDER", []byte("settled-task"))
			var quarantined []chainclient.KeeperEvent
			r := NewReconciler(ReconcilerOptions{
				TaskReader:         staticKeeperTaskReader{snapshot: settledSnapshot("session-1", "settled-task", hash, test.snapshot)},
				OnQuarantinedEvent: func(event chainclient.KeeperEvent) { quarantined = append(quarantined, event) },
			})

			effects, err := r.Apply(context.Background(), []chainclient.KeeperEvent{
				settlementEvent("settled-task", test.eventAttr, "30"),
			})
			if err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			if len(quarantined) != 0 {
				t.Fatalf("settled event was quarantined: %q", quarantined[0].QuarantineReason)
			}
			if len(effects) != 1 {
				t.Fatalf("len(effects) = %d, want 1", len(effects))
			}
			if effects[0].Type != ReconcilerEffectTaskTerminal {
				t.Errorf("effect type = %q, want %q", effects[0].Type, ReconcilerEffectTaskTerminal)
			}
			// Phase is set from the authoritative verdict. It must be the short
			// form, the encoding the rest of the repository stores and compares.
			if effects[0].Event.Phase != test.wantPhase {
				t.Errorf("effect event phase = %q, want %q", effects[0].Event.Phase, test.wantPhase)
			}
		})
	}
}

// TestSettledEventThatDisagreesWithTheSnapshotIsStillQuarantined pins the half
// of the check that must keep working. Normalizing the two encodings must not
// turn the comparison into a rubber stamp: an event whose verdict genuinely
// differs from the authoritative Keeper snapshot is exactly what this guard is
// for, and it stays an error whichever way each side is spelled.
func TestSettledEventThatDisagreesWithTheSnapshotIsStillQuarantined(t *testing.T) {
	tests := []struct {
		name      string
		snapshot  string
		eventAttr string
	}{
		{name: "snapshot short, event enum name", snapshot: "PASS", eventAttr: "TASK_VERDICT_FAIL"},
		{name: "both short", snapshot: "PASS", eventAttr: "FAIL"},
		{name: "snapshot short, event short, unrelated verdict", snapshot: "PASS", eventAttr: "NO_CONSENSUS"},
		{name: "timeout against a pass", snapshot: "WORKER_TIMEOUT", eventAttr: "TASK_VERDICT_PASS"},
		{name: "an unknown value is not silently accepted", snapshot: "PASS", eventAttr: "TASK_VERDICT_NOT_A_REAL_VERDICT"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hash := codec.HashWithDomain("TEST_ORDER", []byte("settled-task"))
			var quarantined []chainclient.KeeperEvent
			r := NewReconciler(ReconcilerOptions{
				TaskReader:         staticKeeperTaskReader{snapshot: settledSnapshot("session-1", "settled-task", hash, test.snapshot)},
				OnQuarantinedEvent: func(event chainclient.KeeperEvent) { quarantined = append(quarantined, event) },
			})

			effects, err := r.Apply(context.Background(), []chainclient.KeeperEvent{
				settlementEvent("settled-task", test.eventAttr, "30"),
			})
			if err != nil {
				t.Fatalf("Apply() error = %v", err)
			}
			if len(effects) != 0 {
				t.Fatalf("len(effects) = %d, want 0 for a disagreeing verdict", len(effects))
			}
			if len(quarantined) != 1 {
				t.Fatalf("len(quarantined) = %d, want 1", len(quarantined))
			}
			if !strings.Contains(quarantined[0].QuarantineReason, "does not match event verdict") {
				t.Errorf("quarantine reason = %q, want it to name the verdict mismatch", quarantined[0].QuarantineReason)
			}
		})
	}
}

// TestSettledEventFallbackNormalizesTheVerdictItAdoptsFromTheEvent covers the
// second reader of the attribute. When the Keeper snapshot carries no
// settlement, the reconciler adopts the event's own verdict as the snapshot's.
// That value then flows on as a snapshot field and into Phase, so it has to be
// normalized there too -- fixing only the comparison would leave this path
// writing "TASK_VERDICT_PASS" where every other snapshot holds "PASS".
func TestSettledEventFallbackNormalizesTheVerdictItAdoptsFromTheEvent(t *testing.T) {
	hash := codec.HashWithDomain("TEST_ORDER", []byte("settled-task"))
	// The reachable trigger is a *live* snapshot, not a terminal one:
	// TaskSnapshot.Validate requires a terminal task to carry a verdict, so a
	// terminal snapshot can never have the empty settlement this path reads.
	// What it answers is the settle event arriving while the Keeper still
	// reports the task under the current contract, before compaction into the
	// terminal summary -- so the snapshot holds no settlement yet.
	snapshot := validTaskSnapshot("session-1", "settled-task", hash)
	snapshot.CurrentContract = true
	snapshot.Settlement = chainclient.SettlementSnapshot{}

	var quarantined []chainclient.KeeperEvent
	r := NewReconciler(ReconcilerOptions{
		TaskReader:         staticKeeperTaskReader{snapshot: snapshot},
		OnQuarantinedEvent: func(event chainclient.KeeperEvent) { quarantined = append(quarantined, event) },
	})

	effects, err := r.Apply(context.Background(), []chainclient.KeeperEvent{
		settlementEvent("settled-task", "TASK_VERDICT_PASS", "30"),
	})
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if len(quarantined) != 0 {
		t.Fatalf("fallback settlement was quarantined: %q", quarantined[0].QuarantineReason)
	}
	if len(effects) != 1 {
		t.Fatalf("len(effects) = %d, want 1", len(effects))
	}
	if effects[0].Event.Phase != "PASS" {
		t.Fatalf("effect event phase = %q, want %q -- the adopted verdict was not normalized", effects[0].Event.Phase, "PASS")
	}
}
