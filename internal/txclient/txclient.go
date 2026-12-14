package txclient

import (
	"context"
	"fmt"
	"strings"

	"github.com/TrueOpen/cortex/internal/codec"
)

type Kind string

const (
	MsgRegisterModelProfile     Kind = "/hub.v1.MsgRegisterModelProfile"
	MsgDeclareModelSupport      Kind = "/hub.v1.MsgDeclareModelSupport"
	MsgBatchConfirmModelSupport Kind = "/hub.v1.MsgBatchConfirmModelSupport"
	// Task-domain type URLs are exactly the rpc request names the frozen
	// task.v1.Msg service registers ACTIVE (node
	// proto/task/v1/tx.proto). Cortex emits only these five; the two batch
	// relay entries MsgBatchSubmitVerifyCommit / MsgBatchSubmitVerifyResult are
	// Task Builder messages and have no Cortex producer.
	//
	// MsgSubmitFullResultReveal is deliberately absent. keeper-interface-contract.md §10.9a
	// removed it and msg number 18 is now RESERVED / "must not be reused"; Phase 0
	// registers neither the Msg nor FullResultRevealState/Event/Query, and
	// 04-task-execution-verification-and-settlement.md states that the target protocol "no longer defines the
	// semantically duplicated MsgSubmitFullResultReveal". A Kind here would be a
	// type URL no chain route accepts, so the reveal travels only as the
	// VERIFY_RESULT bus credential the Builder relays.
	MsgSubmitInferReceipt Kind = "/task.v1.MsgSubmitInferReceipt"
	MsgSubmitVerifyCommit Kind = "/task.v1.MsgSubmitVerifyCommit"
	MsgSubmitVerifyResult Kind = "/task.v1.MsgSubmitVerifyResult"
	MsgSettleTask         Kind = "/task.v1.MsgSettleTask"
	MsgSweepDeadline      Kind = "/task.v1.MsgSweepDeadline"
	// MsgSubmitAnchorOpening is the winner Worker's one submission for a
	// sampled task of anchor commitment schema version 3. It records the
	// opening's hash, size and location and where the order input is served,
	// and the chain writes the proof members from it, so the panel starts.
	// MsgSubmitAnchorProof is refused for version 3.
	MsgSubmitAnchorOpening Kind = "/task.v1.MsgSubmitAnchorOpening"
)

// PhaseOneMsgKinds are the Msgs Phase 1 dispatch submits under this node's
// service key (CD §6.2 V9/V14, §8.6, §8.7). The remote signer must register
// each type URL (proto/CHAIN_BINDINGS.md "Phase 1 dispatch").
var PhaseOneMsgKinds = []Kind{
	MsgReportDataUnavailable,
	MsgClaimDispatchCompensation,
	MsgChallengeDispatchOmission,
	MsgReportDispatchRosterUnavailable,
}

type Client interface {
	Submit(context.Context, Request) (Observation, error)
}

type Request struct {
	TaskID string
	// SessionID is local routing context and never a field of any frozen Msg.
	// The frozen Task messages locate a task by task_id alone, while the
	// vendored Keeper Query surface still keys by (session_id, task_id), so the
	// confirmation reader takes the session from the request envelope.
	SessionID       string
	Kind            Kind
	Payload         []byte
	GasPayer        string
	FeeCap          Coin
	FeeGrant        string
	Memo            string
	AccountSequence uint64
	// DeadlineHeight is the signed transaction's timeout_height. Callers set
	// it to the last height the protocol takes the message at, so a message
	// that missed its window is never included late at this node's expense.
	DeadlineHeight uint64
	// WindowCloseHeight, when above DeadlineHeight, says DeadlineHeight is
	// only a validity bound of the signed transaction and the protocol takes
	// the message until WindowCloseHeight: a transaction whose bound passed
	// while the window is open is signed again with a later bound. Zero:
	// DeadlineHeight is the window.
	WindowCloseHeight uint64
	MaterialDigest    codec.Hash
	// V1Panel marks a commit of a V1 panel seat (v1verify): its reserve beyond the simulation is
	// the one measured for V1 panel commits, not the D9 commit reserve (I5 item 3). It is never
	// signed or sent.
	V1Panel bool
}

type Observation struct {
	TaskID          string
	Kind            Kind
	Accepted        bool
	Rejected        bool
	TxHash          string
	RejectReason    string
	PayloadDigest   codec.Hash
	AccountSequence uint64
	Fee             Coin
	GasPayer        string
	DeadlineHeight  uint64
	MaterialDigest  codec.Hash
	Status          LifecycleState
	IncludedHeight  uint64
}

type Coin struct {
	Amount uint64
	Denom  string
}

func (k Kind) String() string {
	return string(k)
}

func (k Kind) Valid() bool {
	switch k {
	case MsgRegisterModelProfile,
		MsgDeclareModelSupport,
		MsgBatchConfirmModelSupport,
		MsgSubmitInferReceipt,
		MsgSubmitVerifyCommit,
		MsgSubmitVerifyResult,
		MsgReportDataUnavailable,
		MsgSettleTask,
		MsgSweepDeadline,
		MsgSubmitAnchorOpening:
		return true
	default:
		return isDispatchKind(k)
	}
}

func ValidateRequest(req Request) error {
	if strings.TrimSpace(req.TaskID) == "" {
		return fmt.Errorf("task id is required")
	}
	if !req.Kind.Valid() {
		return fmt.Errorf("unsupported tx kind %q", req.Kind)
	}
	return ValidateMessagePayload(req.Kind, req.Payload)
}
