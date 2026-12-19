package chainclient

import (
	"context"
	"fmt"
	"strings"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// OperatorEnvClassReader queries an operator's declared environment class and
// whether a model's audit configuration allows it (task.v1.Query/OperatorEnvClass, E-8).
type OperatorEnvClassReader interface {
	OperatorEnvClass(ctx context.Context, operatorAddress string, modelID []byte) (*taskv1.QueryOperatorEnvClassResponse, error)
}

// OperatorEnvClass reads task.v1.Query/OperatorEnvClass without adding any new
// chain RPC or protobuf field (E-8).
func (c *KeeperABCIClient) OperatorEnvClass(ctx context.Context, operatorAddress string, modelID []byte) (*taskv1.QueryOperatorEnvClassResponse, error) {
	op := strings.TrimSpace(operatorAddress)
	if op == "" {
		return nil, fmt.Errorf("OperatorEnvClass operator_address must not be empty")
	}
	if len(modelID) != 0 && len(modelID) != 32 {
		return nil, fmt.Errorf("OperatorEnvClass model_id must be 32 bytes when provided")
	}
	req := &taskv1.QueryOperatorEnvClassRequest{
		OperatorAddress: op,
		ModelId:         append([]byte(nil), modelID...),
	}
	resp := &taskv1.QueryOperatorEnvClassResponse{}
	if err := c.query(ctx, "/task.v1.Query/OperatorEnvClass", 0, req, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// EnvClassMismatchError is VerifyOperatorEnvClassOnChain's verdict that the
// chain does not hold the environment class this node is registered for
// locally. It carries both values, so a caller that leaves a model out over
// it can name them: an operator sees which side to change.
type EnvClassMismatchError struct {
	Operator string
	ModelID  []byte
	// Local is the env_class_id of the local registry file; OnChain is the
	// one the operator declared on chain, "" when Declared is false.
	Local, OnChain string
	Declared       bool
	// AllowedForModel is meaningful only when the two ids are equal.
	AllowedForModel bool
}

func (e *EnvClassMismatchError) Error() string {
	switch {
	case !e.Declared:
		return fmt.Sprintf("operator %q has not declared an env_class_id on chain (local registry env_class_id %q)", e.Operator, e.Local)
	case e.OnChain != e.Local:
		return fmt.Sprintf("operator %q on-chain env_class_id %q != local registry env_class_id %q", e.Operator, e.OnChain, e.Local)
	default:
		return fmt.Sprintf("operator %q env_class_id %q is not allowed_for_model %x on chain", e.Operator, e.OnChain, e.ModelID)
	}
}

// VerifyOperatorEnvClassOnChain verifies via task.v1.Query/OperatorEnvClass that
// operatorAddress has declared wantEnvClassID on chain and that modelID (32 bytes)
// allows that environment class (Declared && State.EnvClassId == want && AllowedForModel, E-8).
// A chain that answers something else is an *EnvClassMismatchError.
func VerifyOperatorEnvClassOnChain(ctx context.Context, reader OperatorEnvClassReader, operatorAddress string, modelID []byte, wantEnvClassID string) error {
	if reader == nil {
		return fmt.Errorf("OperatorEnvClass reader is nil")
	}
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(wantEnvClassID), "0x"))
	if want == "" {
		return fmt.Errorf("expected env_class_id is empty")
	}
	if len(modelID) != 32 {
		return fmt.Errorf("VerifyOperatorEnvClassOnChain requires 32-byte model_id, got %d bytes", len(modelID))
	}
	resp, err := reader.OperatorEnvClass(ctx, operatorAddress, modelID)
	if err != nil {
		return fmt.Errorf("query OperatorEnvClass for %q: %w", operatorAddress, err)
	}
	mismatch := &EnvClassMismatchError{Operator: operatorAddress, ModelID: append([]byte(nil), modelID...), Local: want}
	if !resp.GetDeclared() || resp.GetState() == nil {
		return mismatch
	}
	mismatch.Declared = true
	mismatch.OnChain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(resp.GetState().GetEnvClassId()), "0x"))
	if mismatch.OnChain != want {
		return mismatch
	}
	if !resp.GetAllowedForModel() {
		return mismatch
	}
	return nil
}

// V1AuditMaterial reads the material view of one task's V1 audit
// (task.v1.Query/V1AuditMaterial, C4). It is read only by the audit material
// plane, which is off unless audit_material.enabled is set. An unknown task is
// ErrNotFound.
func (c *KeeperABCIClient) V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	if len(taskID) != 32 {
		return nil, fmt.Errorf("V1AuditMaterial task_id must be 32 bytes")
	}
	response := &taskv1.QueryV1AuditMaterialResponse{}
	if err := c.query(ctx, "/task.v1.Query/V1AuditMaterial", 0, &taskv1.QueryV1AuditMaterialRequest{TaskId: append([]byte(nil), taskID...)}, response); err != nil {
		return nil, err
	}
	view := response.GetView()
	if view == nil {
		return nil, fmt.Errorf("V1AuditMaterial answered without a view")
	}
	return view, nil
}
