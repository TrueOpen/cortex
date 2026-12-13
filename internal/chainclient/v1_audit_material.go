package chainclient

import (
	"context"
	"fmt"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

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
