package nodewire

// The V1 panel reveal of C3 (wire testdata/v1/task/v1_panel_result_v1.json):
// a ResultReceiptV3 of schema_version 4 whose verifier_value_root is
// TRUEOPEN_V1_PANEL_RESULT_V1 over the revealed metrics, the billing verdict
// and the measured units. The commitment (TRUEOPEN_RESULT_COMMITMENT_V3) is
// unchanged and binds them through the root.

import (
	"fmt"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/codec"
)

const (
	DomainV1PanelResultV1                    = dispatch.DomainV1PanelResultV1
	ResultReceiptSchemaVersionV1Panel uint32 = dispatch.V1PanelResultSchemaVersion
	// V1PanelVerifyRound is the only round of a V1 panel.
	V1PanelVerifyRound uint32 = 1
)

// BillingCheckVerdictV1 values (task.v1.BillingCheckVerdictV1).
const (
	BillingCheckVerdictPassed             = dispatch.BillingCheckVerdictPassed
	BillingCheckVerdictMismatch           = dispatch.BillingCheckVerdictMismatch
	BillingCheckVerdictDigestClueReferArb = dispatch.BillingCheckVerdictDigestClueReferArb
)

// V1PanelResult is what a V1 panel reveal binds into verifier_value_root.
type V1PanelResult struct {
	ChainID                 string
	TaskID                  []byte // Hash32
	VerifyRound             uint32
	VerifierOperatorAddress string
	MetricSummary           MetricSummaryV1
	PrimaryMetrics          []uint32
	IsolatedPositionBreach  bool
	BillingCheckVerdict     uint32
	VerifiedBillingUnits    uint64
}

// V1PanelValueRoot derives verifier_value_root of a V1 panel reveal through
// the shared wire implementation (dispatch.V1PanelValueRoot); the metric
// summary enters as its TRUEOPEN_METRIC_SUMMARY_V1 digest.
func V1PanelValueRoot(in V1PanelResult) (codec.Hash, error) {
	if _, err := CanonicalOperatorAddressBytes("verifier_operator_address", in.VerifierOperatorAddress); err != nil {
		return codec.Hash{}, err
	}
	if _, err := canonicalHash32("task_id", in.TaskID); err != nil {
		return codec.Hash{}, err
	}
	summaryHash, err := MetricSummaryHash(in.MetricSummary)
	if err != nil {
		return codec.Hash{}, err
	}
	var taskID [32]byte
	copy(taskID[:], in.TaskID)
	root, err := dispatch.V1PanelValueRoot(dispatch.V1PanelResult{
		ChainID: in.ChainID, TaskID: taskID, VerifyRound: in.VerifyRound, VerifierOperatorAddress: in.VerifierOperatorAddress,
		MetricSummaryHash: summaryHash, PrimaryMetrics: in.PrimaryMetrics, IsolatedPositionBreach: in.IsolatedPositionBreach,
		BillingCheckVerdict: in.BillingCheckVerdict, VerifiedBillingUnits: in.VerifiedBillingUnits,
	})
	if err != nil {
		return codec.Hash{}, fmt.Errorf("V1 panel value root: %w", err)
	}
	return codec.Hash(root), nil
}
