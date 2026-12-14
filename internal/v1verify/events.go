package v1verify

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// The typed chain events that drive the V1 Verifier path (plan 包 C 第 1
// 条). They are not in the released event table, so the Keeper poller hands
// them over by raw type, from its durable block_results cursor: an event this
// node was down for is read when it comes back, never skipped.
const (
	EventV1PanelAssigned              = "task.v1.EventV1PanelAssigned"
	EventV1PanelBackupActivated       = "task.v1.EventV1PanelBackupActivated"
	EventV1PanelRevealOpened          = "task.v1.EventV1PanelRevealOpened"
	EventV1ReferenceArbRequested      = "task.v1.EventV1ReferenceArbRequested"
	EventV1PanelConcluded             = "task.v1.EventV1PanelConcluded"
	EventV1MaterialLocked             = "task.v1.EventV1MaterialLocked"
	EventV1MaterialDisputeResolved    = "task.v1.EventV1MaterialDisputeResolved"
	EventV1VerifierFault              = "task.v1.EventV1VerifierFault"
	EventV1DataUnavailableReported    = "task.v1.EventV1DataUnavailableReported"
	EventTaskAuditConcluded           = "task.v1.EventTaskAuditConcluded"
	EventV1VerifierPenaltyExecuted    = "task.v1.EventV1VerifierPenaltyExecuted"
	eventV1MaterialWindowExpiredInner = "task.v1.EventV1MaterialWindowExpired"
)

// IsEvent reports whether a raw event type drives this path.
func IsEvent(rawType string) bool {
	switch rawType {
	case EventV1PanelAssigned, EventV1PanelBackupActivated, EventV1PanelRevealOpened, EventV1ReferenceArbRequested,
		EventV1PanelConcluded, EventV1MaterialLocked, EventV1MaterialDisputeResolved, EventV1VerifierFault,
		EventV1DataUnavailableReported, EventTaskAuditConcluded, EventV1VerifierPenaltyExecuted, eventV1MaterialWindowExpiredInner:
		return true
	}
	return false
}

func eventTaskID(event chainclient.KeeperEvent) string {
	text := event.TaskID
	if text == "" {
		text = chainclient.CanonicalEventHash32(event.Attributes["task_id"])
	}
	if _, err := ParseTaskID(text); err != nil {
		return ""
	}
	return text
}

// addressList decodes a repeated address attribute (a JSON array as the
// typed event carries it, or a single address).
func addressList(raw string) []string {
	raw = strings.TrimSpace(raw)
	var out []string
	if strings.HasPrefix(raw, "[") {
		_ = json.Unmarshal([]byte(raw), &out)
		return out
	}
	if raw != "" {
		out = append(out, strings.Trim(raw, `"`))
	}
	return out
}

func eventVerifier(event chainclient.KeeperEvent) string {
	if event.Verifier != "" {
		return event.Verifier
	}
	return strings.Trim(event.Attributes["verifier"], `"`)
}

// ObserveEvent takes one event off the Keeper poller. It only records which
// task to drive and wakes the loop (no chain read); it returns an error only
// when the record cannot be stored, so the poller replays the block.
func (e *Engine) ObserveEvent(ctx context.Context, event chainclient.KeeperEvent) error {
	if !IsEvent(event.RawType) || e.stopped.Load() {
		return nil
	}
	me := e.cfg.Operator
	switch event.RawType {
	case EventV1VerifierFault:
		if eventVerifier(event) == me {
			e.log.Error("ALARM: the chain recorded a Verifier fault of this node", "task", eventTaskID(event),
				"kind", event.Attributes["kind"], "slash_bps", event.Attributes["slash_bps"], "height", event.Height)
		}
		return nil
	case EventV1VerifierPenaltyExecuted:
		if eventVerifier(event) == me {
			e.log.Error("ALARM: a Verifier penalty of this node was executed", "penalty_id", event.Attributes["penalty_id"], "height", event.Height)
		}
		return nil
	}
	taskID := eventTaskID(event)
	if taskID == "" {
		e.log.Warn("V1 event without a task id", "type", event.RawType, "position", event.Position.String())
		return nil
	}
	switch event.RawType {
	case EventV1PanelAssigned:
		named := slices.Contains(addressList(event.Attributes["primary_verifiers"]), me)
		referenceOnly := event.Attributes["reference_only"] == "true"
		if named {
			return e.Track(ctx, taskID, RoleSeat, event.Height, 0)
		}
		if referenceOnly && e.cfg.Reference {
			return e.Track(ctx, taskID, RoleReference, event.Height, 0)
		}
		// A substitute of the panel learns its seat from its activation
		// event; it may prepare (the view names it) but cannot download yet.
		return nil
	case EventV1PanelBackupActivated:
		if eventVerifier(event) != me {
			break
		}
		deadline, _ := strconv.ParseUint(event.Attributes["commit_deadline_height"], 10, 64)
		return e.Track(ctx, taskID, RoleSeat, event.Height, deadline)
	case EventV1ReferenceArbRequested:
		if e.cfg.Reference {
			return e.Track(ctx, taskID, RoleReference, event.Height, 0)
		}
	}
	if e.Known(ctx, taskID) {
		e.Wake()
	}
	return nil
}

// TaskIDHex is a helper for logs.
func TaskIDHex(id [32]byte) string { return hex.EncodeToString(id[:]) }
