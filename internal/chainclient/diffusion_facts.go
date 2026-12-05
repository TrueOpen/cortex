package chainclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// DiffusionOrderFacts are the chain's facts about an audited image or video
// task that a panel member judges the fetched material against (wire
// ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 7): the order's task type and
// input_hash from the task core, and the accepted receipt's W, output_hash and
// anchor root. Every one is read from the chain, never from a Builder or the
// Worker, since a source that could choose them could choose the verdict.
type DiffusionOrderFacts struct {
	TaskID           string
	SessionID        string
	ModelID          string
	ProfileVersion   uint32
	TaskType         uint32
	AcceptedTaskHash [32]byte
	InputHash        [32]byte
	// WorkUnits is the receipt's generated_token_count, which equals the
	// order's W (the Task Builders check it before submitting the receipt).
	WorkUnits       uint64
	OutputHash      [32]byte
	OutputSizeBytes uint64
	// AnchorRoot is the receipt's single WORKER_ANCHOR_OPENING commitment.
	AnchorRoot [32]byte
}

// DiffusionOrderFacts reads the task core and the accepted receipt of one
// task at one committed height.
func (c *KeeperABCIClient) DiffusionOrderFacts(ctx context.Context, taskID string) (DiffusionOrderFacts, error) {
	_, key, err := canonicalTaskKey(taskID)
	if err != nil {
		return DiffusionOrderFacts{}, err
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return DiffusionOrderFacts{}, err
	}
	var task taskv1.QueryTaskResponse
	if err := c.query(ctx, taskQuery+"Task", height, &taskv1.QueryTaskRequest{TaskId: key}, &task); err != nil {
		return DiffusionOrderFacts{}, err
	}
	var receipt taskv1.QueryInferReceiptResponse
	if err := c.query(ctx, taskQuery+"InferReceipt", height, &taskv1.QueryInferReceiptRequest{TaskId: key}, &receipt); err != nil {
		return DiffusionOrderFacts{}, err
	}
	return diffusionOrderFactsFromWire(key, &task, &receipt)
}

func diffusionOrderFactsFromWire(taskID []byte, task *taskv1.QueryTaskResponse, receipt *taskv1.QueryInferReceiptResponse) (DiffusionOrderFacts, error) {
	core := task.GetTask().GetActive().GetCore()
	if core == nil {
		// A compacted task keeps no input hash or task type; an audit of
		// version 3 holds settlement, so its task is still active.
		return DiffusionOrderFacts{}, fmt.Errorf("Keeper holds no active task core for %x", taskID)
	}
	if !bytes.Equal(core.GetTaskId(), taskID) {
		return DiffusionOrderFacts{}, fmt.Errorf("Keeper answered for task %x, not %x", core.GetTaskId(), taskID)
	}
	if core.GetReceiptStatus() != taskv1.ReceiptStatus_RECEIPT_STATUS_RECEIPT_ACCEPTED {
		return DiffusionOrderFacts{}, fmt.Errorf("task %x has no accepted receipt", taskID)
	}
	r := receipt.GetReceipt()
	if r == nil || !bytes.Equal(r.GetTaskId(), taskID) {
		return DiffusionOrderFacts{}, fmt.Errorf("Keeper holds no receipt for task %x", taskID)
	}
	commitments := r.GetRequiredEvidenceCommitments()
	if len(commitments) != 1 || commitments[0].GetEvidenceKind() != sharedv1.EvidenceKind(5) {
		return DiffusionOrderFacts{}, fmt.Errorf("the receipt of task %x is not a diffusion receipt: %d commitments", taskID, len(commitments))
	}
	facts := DiffusionOrderFacts{
		TaskID: hex.EncodeToString(taskID), SessionID: hex.EncodeToString(core.GetSessionId()),
		ModelID: hex.EncodeToString(core.GetModelId()), ProfileVersion: core.GetProfileVersion(),
		TaskType: uint32(core.GetTaskType()), WorkUnits: r.GetGeneratedTokenCount(), OutputSizeBytes: r.GetOutputSizeBytes(),
	}
	for _, field := range []struct {
		name string
		raw  []byte
		into *[32]byte
	}{
		{"accepted_task_hash", core.GetAcceptedTaskHash(), &facts.AcceptedTaskHash},
		{"accepted_input_hash", core.GetAcceptedInputHash(), &facts.InputHash},
		{"output_hash", r.GetOutputHash(), &facts.OutputHash},
		{"anchor root", commitments[0].GetEvidenceHashOrRoot(), &facts.AnchorRoot},
	} {
		if len(field.raw) != 32 {
			return DiffusionOrderFacts{}, fmt.Errorf("Keeper %s of task %x is not 32 bytes", field.name, taskID)
		}
		copy(field.into[:], field.raw)
	}
	if len(core.GetSessionId()) != 32 || facts.WorkUnits == 0 {
		return DiffusionOrderFacts{}, fmt.Errorf("Keeper session or W of task %x is missing", taskID)
	}
	return facts, nil
}
