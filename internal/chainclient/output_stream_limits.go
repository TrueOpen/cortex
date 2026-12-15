package chainclient

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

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
	// The evidence group is framed alike in every Task params schema (1-3).
	if params.GetSchemaVersion() < 1 || evidence.GetMaxOutputMmrLeaves() == 0 || evidence.GetMinOutputStreamFrameBytes() == 0 {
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

// verificationV1ProtocolEnabledField is VerificationParamsV1.v1_protocol_enabled. It is read
// through the message's descriptor when the generated bindings declare it (bindings regenerated
// from the V1 wire protos), and otherwise from the unknown fields the decoder kept (this node's
// bindings, which predate the V1 fields). Reading only the unknown fields would read every task
// as pre-V1 once the bindings declare the field: protobuf then decodes it into the declared
// field and GetUnknown() no longer has it. The merge checklist keeps a line on it so the
// fallback is dropped only together with the old bindings.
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
	return v1ProtocolEnabledInMessage(verification.ProtoReflect())
}

// v1ProtocolEnabledInMessage reads v1_protocol_enabled from a VerificationParamsV1 decoded by any
// generation of the bindings: the declared field when the descriptor has field 44, else field 44
// among the unknown fields.
func v1ProtocolEnabledInMessage(m protoreflect.Message) bool {
	if m == nil || !m.IsValid() {
		return false
	}
	if fd := m.Descriptor().Fields().ByNumber(verificationV1ProtocolEnabledField); fd != nil {
		if fd.Kind() != protoreflect.BoolKind {
			return false
		}
		return m.Get(fd).Bool()
	}
	// Bindings that predate the field: it is among the unknown fields.
	raw := m.GetUnknown()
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
