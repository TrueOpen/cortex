package handraise

import (
	"fmt"
	"sync"

	"github.com/TrueOpen/wire/dispatch"
)

// VerifierWorkGateStats reports live in-flight verification work units and 60% suppression metrics.
type VerifierWorkGateStats struct {
	InFlightWorkUnits       uint64
	MaxEpochCapacityUnits   uint64
	CapLimitUnits60Pct      uint64
	ActiveDuties            int
	SuppressedBy60PctCap    uint64
	RejectedByCapability    uint64
}

// VerifierWorkGate enforces ADR-0047's 60% in-flight verification work-unit cap
// (dispatch.ShouldVerifierHandraise) combined with ProfileVersion / from_height and
// homogeneous env_class_id capability checks before raising a hand for any verification round.
type VerifierWorkGate struct {
	capGate               *NodeCapabilityGate
	maxEpochCapacityUnits uint64

	mu                   sync.Mutex
	inFlightUnits        uint64
	activeDuties         map[string]uint64 // "taskID/round" -> reserved work units
	suppressedBy60PctCap uint64
	rejectedByCapability uint64
}

// NewVerifierWorkGate constructs a thread-safe 60% work-unit admission controller.
func NewVerifierWorkGate(maxEpochCapacityUnits uint64, capGate *NodeCapabilityGate) *VerifierWorkGate {
	return &VerifierWorkGate{
		capGate:               capGate,
		maxEpochCapacityUnits: maxEpochCapacityUnits,
		activeDuties:          make(map[string]uint64),
	}
}

func dutyKey(taskID string, round uint32) string {
	return fmt.Sprintf("%s/%d", taskID, round)
}

// Stats returns a snapshot of in-flight work units and 60% gate suppression counts.
func (g *VerifierWorkGate) Stats() VerifierWorkGateStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return VerifierWorkGateStats{
		InFlightWorkUnits:     g.inFlightUnits,
		MaxEpochCapacityUnits: g.maxEpochCapacityUnits,
		CapLimitUnits60Pct:    (g.maxEpochCapacityUnits * dispatch.VerifierInFlightCapBps) / 10_000,
		ActiveDuties:          len(g.activeDuties),
		SuppressedBy60PctCap:  g.suppressedBy60PctCap,
		RejectedByCapability:  g.rejectedByCapability,
	}
}

// TryAdmitHandraise checks ProfileVersion / from_height / env_class_id / bf16 KV capabilities
// and atomically reserves candidateVerifyWorkUnits iff dispatch.ShouldVerifierHandraise
// confirms (inFlight + candidate) <= 60% of maxEpochVerifyCapacityUnits.
//
// Returns (admitted, newlyReserved, suppressionReason, capabilityErr).
func (g *VerifierWorkGate) TryAdmitHandraise(
	currentHeight uint64,
	taskID string,
	verifyRound uint32,
	candidateVerifyWorkUnits uint64,
	spec ProfileSpec,
) (bool, bool, string, error) {
	if g.capGate != nil {
		if err := g.capGate.CanHandraiseOrAccept(currentHeight, spec); err != nil {
			g.mu.Lock()
			g.rejectedByCapability++
			g.mu.Unlock()
			return false, false, err.Error(), err
		}
	}

	key := dutyKey(taskID, verifyRound)
	g.mu.Lock()
	defer g.mu.Unlock()

	if _, already := g.activeDuties[key]; already {
		return true, false, "", nil
	}

	if !dispatch.ShouldVerifierHandraise(g.inFlightUnits, candidateVerifyWorkUnits, g.maxEpochCapacityUnits) {
		g.suppressedBy60PctCap++
		reason := fmt.Sprintf("verifier 60%% work-unit gate suppressed handraise: in_flight=%d + candidate=%d exceeds 60%% of max_epoch_capacity=%d",
			g.inFlightUnits, candidateVerifyWorkUnits, g.maxEpochCapacityUnits)
		return false, false, reason, nil
	}

	next, err := dispatch.CheckedAddUint64(g.inFlightUnits, candidateVerifyWorkUnits)
	if err != nil {
		g.suppressedBy60PctCap++
		return false, false, "work-unit sum overflow", nil
	}
	g.inFlightUnits = next
	g.activeDuties[key] = candidateVerifyWorkUnits
	return true, true, "", nil
}

// Release frees the reserved verification work units when a verification round completes,
// closes without drawing this node, or aborts before sending the handraise.
func (g *VerifierWorkGate) Release(taskID string, verifyRound uint32) {
	key := dutyKey(taskID, verifyRound)
	g.mu.Lock()
	defer g.mu.Unlock()
	units, ok := g.activeDuties[key]
	if !ok {
		return
	}
	delete(g.activeDuties, key)
	if g.inFlightUnits >= units {
		g.inFlightUnits -= units
	} else {
		g.inFlightUnits = 0
	}
}

// ScaledDeadlineBlocks computes the 3.5*W scaled verification deadline in blocks.
func ScaledDeadlineBlocks(baseBlocks uint32, workUnits, baselineWorkUnits uint64) uint32 {
	return dispatch.ComputeScaledVerifyDeadlineBlocks(baseBlocks, workUnits, baselineWorkUnits)
}

// FilterHomogeneousPool restricts candidate verifiers to exact requiredEnvClassID match.
func FilterHomogeneousPool(pool []dispatch.EnvClassMember, requiredEnvClassID string) []dispatch.WeightedMember {
	return dispatch.FilterHomogeneousPanelPool(pool, requiredEnvClassID)
}
