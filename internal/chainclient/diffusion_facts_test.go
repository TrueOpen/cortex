package chainclient

import (
	"bytes"
	"testing"

	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func TestDiffusionOrderFactsFromWire(t *testing.T) {
	id := bytes.Repeat([]byte{0x11}, 32)
	task := func() *taskv1.QueryTaskResponse {
		return &taskv1.QueryTaskResponse{Task: &taskv1.TaskViewV1{Value: &taskv1.TaskViewV1_Active{Active: &taskv1.TaskActiveBundleV1{Core: &taskv1.TaskCoreState{
			TaskId: id, SessionId: bytes.Repeat([]byte{0x22}, 32), ModelId: bytes.Repeat([]byte{0x33}, 32), ProfileVersion: 2,
			TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, AcceptedTaskHash: bytes.Repeat([]byte{0x44}, 32),
			AcceptedInputHash: bytes.Repeat([]byte{0x55}, 32), ReceiptStatus: taskv1.ReceiptStatus_RECEIPT_STATUS_RECEIPT_ACCEPTED,
		}}}}}
	}
	receipt := func() *taskv1.QueryInferReceiptResponse {
		return &taskv1.QueryInferReceiptResponse{Receipt: &taskv1.InferReceiptState{
			TaskId: id, OutputHash: bytes.Repeat([]byte{0x66}, 32), OutputSizeBytes: 900, GeneratedTokenCount: 420,
			RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{EvidenceKind: 5, EvidenceHashOrRoot: bytes.Repeat([]byte{0x77}, 32), EncodedSizeBytes: 4096}},
		}}
	}
	facts, err := diffusionOrderFactsFromWire(id, task(), receipt())
	if err != nil {
		t.Fatal(err)
	}
	if facts.TaskType != 5 || facts.WorkUnits != 420 || facts.InputHash[0] != 0x55 || facts.OutputHash[0] != 0x66 ||
		facts.AnchorRoot[0] != 0x77 || facts.AcceptedTaskHash[0] != 0x44 || facts.ProfileVersion != 2 || facts.OutputSizeBytes != 900 {
		t.Fatalf("facts = %+v", facts)
	}
	for name, mutate := range map[string]func(*taskv1.QueryTaskResponse, *taskv1.QueryInferReceiptResponse){
		"no receipt accepted": func(q *taskv1.QueryTaskResponse, _ *taskv1.QueryInferReceiptResponse) {
			q.GetTask().GetActive().Core.ReceiptStatus = 0
		},
		"a text receipt": func(_ *taskv1.QueryTaskResponse, r *taskv1.QueryInferReceiptResponse) {
			r.Receipt.RequiredEvidenceCommitments = append(r.Receipt.RequiredEvidenceCommitments, r.Receipt.RequiredEvidenceCommitments[0])
		},
		"another task's receipt": func(_ *taskv1.QueryTaskResponse, r *taskv1.QueryInferReceiptResponse) {
			r.Receipt.TaskId = bytes.Repeat([]byte{9}, 32)
		},
		"a short input hash": func(q *taskv1.QueryTaskResponse, _ *taskv1.QueryInferReceiptResponse) {
			q.GetTask().GetActive().Core.AcceptedInputHash = []byte{1}
		},
		"a compacted task": func(q *taskv1.QueryTaskResponse, _ *taskv1.QueryInferReceiptResponse) { q.Task = &taskv1.TaskViewV1{} },
		"no W": func(_ *taskv1.QueryTaskResponse, r *taskv1.QueryInferReceiptResponse) {
			r.Receipt.GeneratedTokenCount = 0
		},
	} {
		q, r := task(), receipt()
		mutate(q, r)
		if _, err := diffusionOrderFactsFromWire(id, q, r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
