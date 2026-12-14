package chainclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Reads of the V1 Verifier path (off-chain wiring package C). Each is a
// committed-height ABCI query of the generated type; nothing is cached, since
// the Verifier decides on what the chain says now.

// V1TaskFacts reads a sampled task's core (accepted input and task hashes,
// task type, model and profile) and its accepted InferReceipt. ErrNotFound
// when either is gone.
func (c *KeeperABCIClient) V1TaskFacts(ctx context.Context, taskID []byte) (*taskv1.TaskCoreState, *taskv1.InferReceiptState, error) {
	if len(taskID) != 32 {
		return nil, nil, fmt.Errorf("V1TaskFacts task_id must be 32 bytes")
	}
	var task taskv1.QueryTaskResponse
	if err := c.query(ctx, taskQuery+"Task", 0, &taskv1.QueryTaskRequest{TaskId: bytes.Clone(taskID)}, &task); err != nil {
		return nil, nil, err
	}
	core := task.GetTask().GetActive().GetCore()
	if core == nil || !bytes.Equal(core.GetTaskId(), taskID) {
		return nil, nil, fmt.Errorf("%w: the task is compacted or absent", ErrNotFound)
	}
	var receipt taskv1.QueryInferReceiptResponse
	if err := c.query(ctx, taskQuery+"InferReceipt", 0, &taskv1.QueryInferReceiptRequest{TaskId: bytes.Clone(taskID)}, &receipt); err != nil {
		return nil, nil, err
	}
	r := receipt.GetReceipt()
	if r == nil || !bytes.Equal(r.GetTaskId(), taskID) {
		return nil, nil, fmt.Errorf("%w: no accepted receipt", ErrNotFound)
	}
	return core, r, nil
}

// TaskBillingAttestation reads the task's public V1 billing check
// attestation (C6). ErrNotFound when the task has none.
func (c *KeeperABCIClient) TaskBillingAttestation(ctx context.Context, taskID []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	if len(taskID) != 32 {
		return nil, fmt.Errorf("TaskBillingAttestation task_id must be 32 bytes")
	}
	var out taskv1.QueryTaskBillingAttestationResponse
	if err := c.query(ctx, taskQuery+"TaskBillingAttestation", 0, &taskv1.QueryTaskBillingAttestationRequest{TaskId: bytes.Clone(taskID)}, &out); err != nil {
		// A chain without the C6 billing check has no such query: no task
		// carries a billing attestation there (found on the package B
		// node in the package C real-chain run, where every seat missed).
		if IsUnknownQueryPath(err) {
			return nil, fmt.Errorf("%w: the chain serves no TaskBillingAttestation query", ErrBillingQueryMissing)
		}
		return nil, err
	}
	return &out, nil
}

// ErrBillingQueryMissing: the chain does not serve TaskBillingAttestation.
// It means "no billing record" only on a chain whose task params declare the
// C6 billing check off (BillingCheckDeclared); anywhere else it is an error
// (package C round 1, 问题 13).
var ErrBillingQueryMissing = errors.New("the chain serves no TaskBillingAttestation query")

// BillingCheckFieldName is the task params field (bool, in TaskParamsV1 or
// one of its direct sub-messages) by which a chain declares whether the C6
// billing check runs: verification.v1_protocol_enabled (VerificationParamsV1
// 44). With V1 on every receipt carries the billing check fields and the
// TaskBillingAttestation query exists (CHAINFIX1 G4).
const BillingCheckFieldName = "v1_protocol_enabled"

// BillingCheckDeclared reads BillingCheckFieldName from the task params:
// declared is false when the chain's params carry no such field.
func (c *KeeperABCIClient) BillingCheckDeclared(ctx context.Context) (enabled, declared bool, err error) {
	var response taskv1.QueryTaskParamsResponse
	if err := c.query(ctx, taskQuery+"Params", 0, &taskv1.QueryTaskParamsRequest{}, &response); err != nil {
		return false, false, err
	}
	enabled, declared = BillingCheckFlag(response.GetParams())
	return enabled, declared, nil
}

// BillingCheckFlag finds BillingCheckFieldName in m or one of its direct
// sub-messages.
func BillingCheckFlag(m proto.Message) (enabled, declared bool) {
	if m == nil {
		return false, false
	}
	r := m.ProtoReflect()
	if !r.IsValid() {
		return false, false
	}
	fields := r.Descriptor().Fields()
	if fd := fields.ByName(BillingCheckFieldName); fd != nil && fd.Kind() == protoreflect.BoolKind && !fd.IsList() {
		return r.Get(fd).Bool(), true
	}
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() || !r.Has(fd) {
			continue
		}
		sub := r.Get(fd).Message()
		if inner := sub.Descriptor().Fields().ByName(BillingCheckFieldName); inner != nil && inner.Kind() == protoreflect.BoolKind && !inner.IsList() {
			return sub.Get(inner).Bool(), true
		}
	}
	return false, false
}

// V1DrawHeightSeed reads the draw seed row of an anchor height.
func (c *KeeperABCIClient) V1DrawHeightSeed(ctx context.Context, anchorHeight uint64) (*taskv1.DrawHeightSeedState, error) {
	var out taskv1.QueryV1DrawHeightSeedResponse
	if err := c.query(ctx, taskQuery+"V1DrawHeightSeed", 0, &taskv1.QueryV1DrawHeightSeedRequest{AnchorHeight: anchorHeight}, &out); err != nil {
		return nil, err
	}
	if out.GetSeed() == nil {
		return nil, fmt.Errorf("%w: no draw seed at anchor height %d", ErrNotFound, anchorHeight)
	}
	return out.GetSeed(), nil
}

// ServiceRoleLock reads the operator's V1 one-way role (UNSPECIFIED when it
// never locked one).
func (c *KeeperABCIClient) ServiceRoleLock(ctx context.Context, operatorAddress string) (hubv1.ServiceRoleLockV1, error) {
	var out hubv1.QueryServiceBondResponse
	if err := c.query(ctx, hubQuery+"ServiceBond", 0, &hubv1.QueryServiceBondRequest{OperatorAddress: operatorAddress}, &out); err != nil {
		return hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED, err
	}
	if out.GetBond() == nil {
		return hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED, fmt.Errorf("%w: no service bond of %s", ErrNotFound, operatorAddress)
	}
	return out.GetBond().GetRoleLock(), nil
}

// VerifierCapacity reads the operator's registered max_concurrent_verifications
// (ServiceBond field 24; 0 when none is set).
func (c *KeeperABCIClient) VerifierCapacity(ctx context.Context, operatorAddress string) (uint32, error) {
	var out hubv1.QueryServiceBondResponse
	if err := c.query(ctx, hubQuery+"ServiceBond", 0, &hubv1.QueryServiceBondRequest{OperatorAddress: operatorAddress}, &out); err != nil {
		return 0, err
	}
	if out.GetBond() == nil {
		return 0, fmt.Errorf("%w: no service bond of %s", ErrNotFound, operatorAddress)
	}
	return out.GetBond().GetMaxConcurrentVerifications(), nil
}

// V1VerifierTasks lists the V1 tasks the chain names verifier for: its seats
// and standing substitute places, and the reference-stage tasks of the
// reference groups it covers (CHAINFIX1 G2). The reference scan is paged:
// every page is read.
//
// truncated is the chain's seats_truncated (the seat scan stopped at its
// bound): the caller must not take the list as complete.
func (c *KeeperABCIClient) V1VerifierTasks(ctx context.Context, verifier string) ([]*taskv1.V1VerifierTaskEntryV1, bool, error) {
	var out []*taskv1.V1VerifierTaskEntryV1
	truncated := false
	seen := map[string]bool{}
	var after []byte
	for page := 0; page < 64; page++ {
		var resp taskv1.QueryV1VerifierTasksResponse
		if err := c.query(ctx, taskQuery+"V1VerifierTasks", 0, &taskv1.QueryV1VerifierTasksRequest{Verifier: verifier, ReferenceScanAfter: after}, &resp); err != nil {
			return nil, false, err
		}
		truncated = truncated || resp.GetSeatsTruncated()
		for _, t := range resp.GetTasks() {
			key := string(t.GetTaskId()) + map[bool]string{true: "r", false: "s"}[t.GetIsReference()]
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, t)
		}
		if len(resp.GetReferenceScanNext()) == 0 {
			return out, truncated, nil
		}
		after = resp.GetReferenceScanNext()
	}
	return out, true, fmt.Errorf("V1VerifierTasks: the reference scan did not end within 64 pages")
}

// V1PanelVote reads verifier's vote row on the task's panel (CHAINFIX1 G3);
// found is false when there is none.
func (c *KeeperABCIClient) V1PanelVote(ctx context.Context, taskID []byte, verifier string) (*taskv1.V1PanelVoteState, bool, error) {
	var resp taskv1.QueryV1PanelVoteResponse
	if err := c.query(ctx, taskQuery+"V1PanelVote", 0, &taskv1.QueryV1PanelVoteRequest{TaskId: bytes.Clone(taskID), Verifier: verifier}, &resp); err != nil {
		return nil, false, err
	}
	return resp.GetVote(), resp.GetFound(), nil
}

// V1TaskBillingInputs reads a task's billed input token count (when the
// order attested one) and its W (CHAINFIX1 G5, G6).
func (c *KeeperABCIClient) V1TaskBillingInputs(ctx context.Context, taskID []byte) (*taskv1.QueryV1TaskBillingInputsResponse, error) {
	var resp taskv1.QueryV1TaskBillingInputsResponse
	if err := c.query(ctx, taskQuery+"V1TaskBillingInputs", 0, &taskv1.QueryV1TaskBillingInputsRequest{TaskId: bytes.Clone(taskID)}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// IsUnknownQueryPath reports whether the chain refused a query because it does
// not register the path (codespace sdk code 6, "unknown query path").
func IsUnknownQueryPath(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unknown query path")
}

// Hub params schema versions Cortex reads. Schema 2 is the pre-V1 layout;
// schema 3 adds the V1 fields (role lock, Verifier pause and capacity) and is
// required on a chain with the V1 protocol on. A later schema keeps every
// field 2 and 3 carry (the Hub only appends), so it is read too.
const (
	HubParamsSchemaVersionBase = uint32(2)
	HubParamsSchemaVersionV1   = uint32(3)
)

// HubParamsSchemaSupported reports whether Cortex reads Hub params of this
// schema (package A real-chain run: three reads required exactly 2 and a
// Cortex on a V1 chain, which runs schema 3, did not start).
func HubParamsSchemaSupported(version uint32) bool { return version >= HubParamsSchemaVersionBase }

// HubParamsSchemaVersion reads the Hub params schema version.
func (c *KeeperABCIClient) HubParamsSchemaVersion(ctx context.Context) (uint32, error) {
	var response hubv1.QueryHubParamsResponse
	if err := c.query(ctx, hubQuery+"Params", 0, &hubv1.QueryHubParamsRequest{}, &response); err != nil {
		return 0, err
	}
	return response.GetParams().GetSchemaVersion(), nil
}
