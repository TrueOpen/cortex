package chainclient

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// OutputStreamLimitsSnapshot reports current governed stream limits at one
// committed height. These are not immutable task assignment facts.
type OutputStreamLimitsSnapshot struct {
	MaxOutputMMRLeaves        uint64
	MinOutputStreamFrameBytes uint32
	SnapshotHeight            uint64
}

type OutputStreamLimitsReader interface {
	OutputStreamLimits(context.Context) (OutputStreamLimitsSnapshot, error)
}

// OutputStreamLimits reports the governed stream limits, reading them from the
// chain once and retaining them for as long as this client lives.
//
// Both limits are genesis-only, so a second read can only return what the first
// one did. It is not free, though: the read is a committed-height query and a
// params query, one after the other, and it sits between a task being admitted
// and its generation starting. On devnet that pair measured 291ms, which was 7%
// of the first frame the caller waited for, paid again on every task.
//
// Retaining it for the life of the client is the same contract Nexus holds for
// the same two parameters, which it reads once at startup: a chain relaunch
// means restarting the node. The exposure if that is skipped is bounded and
// loud in the direction that matters -- a stale minimum that is too small makes
// the Builder reject the frames, which fails the stream rather than weakening
// the floor.
//
// A failed read is not retained, so a chain that is briefly unreachable does
// not leave this node serving that error for the rest of its life.
func (c *KeeperABCIClient) OutputStreamLimits(ctx context.Context) (OutputStreamLimitsSnapshot, error) {
	// Held across the read so that tasks admitted together collapse into one
	// query instead of one each. After the first success it is a pointer read.
	c.outputStreamLimitsMu.Lock()
	defer c.outputStreamLimitsMu.Unlock()
	if c.outputStreamLimits != nil {
		return *c.outputStreamLimits, nil
	}
	snapshot, err := c.readOutputStreamLimits(ctx)
	if err != nil {
		return OutputStreamLimitsSnapshot{}, err
	}
	c.outputStreamLimits = &snapshot
	return snapshot, nil
}

func (c *KeeperABCIClient) readOutputStreamLimits(ctx context.Context) (OutputStreamLimitsSnapshot, error) {
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return OutputStreamLimitsSnapshot{}, err
	}
	var response taskv1.QueryTaskParamsResponse
	if err := c.query(ctx, taskQuery+"Params", height, &taskv1.QueryTaskParamsRequest{}, &response); err != nil {
		return OutputStreamLimitsSnapshot{}, err
	}
	params := response.GetParams()
	evidence := params.GetEvidence()
	if params.GetSchemaVersion() != 1 || evidence.GetMaxOutputMmrLeaves() == 0 || evidence.GetMinOutputStreamFrameBytes() == 0 {
		return OutputStreamLimitsSnapshot{}, fmt.Errorf("Keeper output stream limits require current Task params and positive leaf/frame limits")
	}
	return OutputStreamLimitsSnapshot{
		MaxOutputMMRLeaves:        evidence.MaxOutputMmrLeaves,
		MinOutputStreamFrameBytes: evidence.MinOutputStreamFrameBytes,
		SnapshotHeight:            height,
	}, nil
}

// TaskV1ProtocolReader reports whether one task runs under the V1 protocol. The chain decides
// that from the parameters frozen when the task was accepted (TaskFrozenParams), not from the
// current switch: a task accepted before V1 was switched on stays pre-V1 to its end (D5 round 3,
// second revision).
type TaskV1ProtocolReader interface {
	TaskV1ProtocolEnabled(ctx context.Context, taskID string) (bool, error)
}

// verificationV1ProtocolEnabledField is VerificationParamsV1.v1_protocol_enabled. This node's
// generated params predate the V1 fields, so the value is read from the message's unknown fields.
//
// REGENERATION HAZARD: when cortex's proto bindings are regenerated from a node proto that
// declares field 44, protobuf decodes it into the generated field and it is no longer among the
// unknown fields. v1ProtocolEnabledIn would then read "off" for every task, silently, and V1
// speech receipts would be filled with the pre-V1 unit. Whoever regenerates the bindings must, in
// the same change, replace v1ProtocolEnabledIn's unknown-field scan with the generated getter
// (verification.GetV1ProtocolEnabled()) and keep the tests in v1_protocol_test.go passing
// (TestV1ProtocolEnabledFromUnknownField44 must then build the message through the generated
// field); this is also on the merge checklist.
const verificationV1ProtocolEnabledField = 44

// taskParamsSchemaVersionV3 is the first task params schema that carries the V1 fields.
const taskParamsSchemaVersionV3 = 3

// TaskV1ProtocolEnabled reads the task's frozen parameters at the committed height and applies the
// chain's rule: schema_version >= 3 and verification.v1_protocol_enabled.
func (c *KeeperABCIClient) TaskV1ProtocolEnabled(ctx context.Context, taskID string) (bool, error) {
	id, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(taskID)), "0x"))
	if err != nil || len(id) != 32 {
		return false, fmt.Errorf("task id %q is not 32 bytes of hex", taskID)
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return false, err
	}
	var response taskv1.QueryTaskFrozenParamsResponse
	if err := c.query(ctx, taskQuery+"TaskFrozenParams", height, &taskv1.QueryTaskFrozenParamsRequest{TaskId: id}, &response); err != nil {
		return false, err
	}
	return taskV1Enabled(response.GetParams()), nil
}

func taskV1Enabled(params *taskv1.TaskParamsV1) bool {
	return params.GetSchemaVersion() >= taskParamsSchemaVersionV3 && v1ProtocolEnabledIn(params.GetVerification())
}

func v1ProtocolEnabledIn(verification *taskv1.VerificationParamsV1) bool {
	if verification == nil {
		return false
	}
	// Field 44 is read as an UNKNOWN field. Regenerating cortex's proto bindings with field 44
	// declared moves it out of GetUnknown(), and this then silently reads "off": switch to the
	// generated getter in the same change (see verificationV1ProtocolEnabledField).
	raw := verification.ProtoReflect().GetUnknown()
	enabled := false
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return false
		}
		raw = raw[n:]
		if num == verificationV1ProtocolEnabledField && typ == protowire.VarintType {
			v, vn := protowire.ConsumeVarint(raw)
			if vn < 0 {
				return false
			}
			enabled = v != 0
			raw = raw[vn:]
			continue
		}
		skip := protowire.ConsumeFieldValue(num, typ, raw)
		if skip < 0 {
			return false
		}
		raw = raw[skip:]
	}
	return enabled
}
