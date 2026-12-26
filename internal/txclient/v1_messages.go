package txclient

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// V1 Verifier Msgs (off-chain wiring package C). They travel as ProtoJSON of
// the generated types, like the Phase 1 dispatch Msgs, and a code-0 inclusion
// is their confirmation. MsgSubmitReferenceVerdict is signed by a reference
// Verifier's operator address; the five operator Msgs by the operator key
// (cortexctl operator, never the running daemon's service key).
const (
	MsgSubmitReferenceVerdict  Kind = "/task.v1.MsgSubmitReferenceVerdict"
	MsgDeclareOperatorEnvClass Kind = "/task.v1.MsgDeclareOperatorEnvClass"
	MsgSwitchServiceRoleLock   Kind = "/hub.v1.MsgSwitchServiceRoleLock"
	MsgSetVerifierCapacity     Kind = "/hub.v1.MsgSetVerifierCapacity"
	MsgSetVerifierServicePause Kind = "/hub.v1.MsgSetVerifierServicePause"
	MsgReactivateVerifier      Kind = "/hub.v1.MsgReactivateVerifier"
	// MsgWithdrawModelSupport is signed by the operator or its current
	// Cortex service address (CHAINFIX1 K): a V1 Verifier withdraws support
	// for a model it cannot judge (package C round 3 R1).
	MsgWithdrawModelSupport Kind = "/hub.v1.MsgWithdrawModelSupport"
)

// V1ServiceMsgKinds are the Msgs a V1 Verifier submits under its service
// address besides PhaseOneMsgKinds.
var V1ServiceMsgKinds = []Kind{MsgWithdrawModelSupport, MsgSubmitReferenceVerdict}

// V1OperatorMsgKinds are the operator Msgs a remote signer must register
// besides PhaseOneMsgKinds for a V1 Verifier.
var V1OperatorMsgKinds = []Kind{
	MsgSubmitReferenceVerdict, MsgDeclareOperatorEnvClass, MsgSwitchServiceRoleLock,
	MsgSetVerifierCapacity, MsgSetVerifierServicePause, MsgReactivateVerifier,
}

func init() {
	dispatchKinds[MsgSubmitReferenceVerdict] = func() proto.Message { return &taskv1.MsgSubmitReferenceVerdict{} }
	dispatchKinds[MsgDeclareOperatorEnvClass] = func() proto.Message { return &taskv1.MsgDeclareOperatorEnvClass{} }
	dispatchKinds[MsgSwitchServiceRoleLock] = func() proto.Message { return &hubv1.MsgSwitchServiceRoleLock{} }
	dispatchKinds[MsgSetVerifierCapacity] = func() proto.Message { return &hubv1.MsgSetVerifierCapacity{} }
	dispatchKinds[MsgSetVerifierServicePause] = func() proto.Message { return &hubv1.MsgSetVerifierServicePause{} }
	dispatchKinds[MsgReactivateVerifier] = func() proto.Message { return &hubv1.MsgReactivateVerifier{} }
	dispatchKinds[MsgWithdrawModelSupport] = func() proto.Message { return &hubv1.MsgWithdrawModelSupport{} }
}

// validateV1Message checks the V1 Msgs; ok is false for any other message.
func validateV1Message(msg proto.Message) (bool, error) {
	switch m := msg.(type) {
	case *taskv1.MsgSubmitReferenceVerdict:
		if len(m.GetTaskId()) != 32 || m.GetReferenceOperator() == "" {
			return true, fmt.Errorf("reference verdict needs task_id and reference_operator")
		}
		if v := m.GetBillingCheckVerdict(); v == taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_UNSPECIFIED {
			return true, fmt.Errorf("reference verdict needs a billing_check_verdict")
		}
		if d := m.GetEvidenceDigest(); len(d) != 0 && len(d) != 32 {
			return true, fmt.Errorf("reference verdict evidence_digest must be empty or 32 bytes")
		}
		return true, nil
	case *taskv1.MsgDeclareOperatorEnvClass:
		if m.GetOperatorAddress() == "" || m.GetEnvClassId() == "" || len(m.GetModelId()) != 32 {
			return true, fmt.Errorf("environment class declaration needs operator_address, env_class_id and a 32-byte model_id")
		}
		return true, nil
	case *hubv1.MsgSwitchServiceRoleLock:
		if m.GetOperatorAddress() == "" || m.GetNewRole() == hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED {
			return true, fmt.Errorf("role lock switch needs operator_address and a role")
		}
		return true, nil
	case *hubv1.MsgSetVerifierCapacity:
		if m.GetOperatorAddress() == "" || m.GetMaxConcurrentVerifications() == 0 {
			return true, fmt.Errorf("verifier capacity needs operator_address and a positive max_concurrent_verifications")
		}
		return true, nil
	case *hubv1.MsgSetVerifierServicePause:
		if m.GetOperatorAddress() == "" {
			return true, fmt.Errorf("verifier service pause needs operator_address")
		}
		return true, nil
	case *hubv1.MsgReactivateVerifier:
		if m.GetOperatorAddress() == "" {
			return true, fmt.Errorf("verifier reactivation needs operator_address")
		}
		return true, nil
	case *hubv1.MsgWithdrawModelSupport:
		if m.GetSubmitterAddress() == "" || m.GetOperatorAddress() == "" || len(m.GetModelId()) != 32 {
			return true, fmt.Errorf("model support withdrawal needs submitter_address, operator_address and a 32-byte model_id")
		}
		return true, nil
	}
	return false, nil
}
