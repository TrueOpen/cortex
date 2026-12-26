package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
)

type KeeperIdentityReader interface {
	Params(context.Context) (chainclient.ParamsSnapshot, error)
	CortexNode(context.Context, string) (chainclient.CortexNodeSnapshot, error)
	ServiceBond(context.Context, string) (chainclient.ServiceBondSnapshot, error)
	CurrentServiceKey(context.Context, string, string, uint64) (chainclient.ServiceKeySnapshot, error)
	ModelCapability(context.Context, string, string) (chainclient.ModelCapabilitySnapshot, error)
	ModelSupport(context.Context, string, string) (chainclient.ModelSupportSnapshot, error)
}

// errIdentityEnded marks a refusal that is a fact of the chain and not of this read: the operator
// left the network, or its service key is revoked.
var errIdentityEnded = errors.New("this node's identity on the chain has ended")

// endedBondStatuses are the exits after which the operator owes nothing: an UNBONDING one still
// has its open duties.
var endedBondStatuses = []string{"EXITED", "TOMBSTONED"}

func checkKeeperCoreServiceKey(ctx context.Context, identity config.LocalIdentityConfig, reader KeeperIdentityReader, currentHeight uint64) (chainclient.ServiceKeySnapshot, error) {
	if reader == nil {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper identity query client is required")
	}
	if currentHeight == 0 {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("current chain height is required for service key validation")
	}
	operator := strings.TrimSpace(identity.OperatorAddress)
	params, err := reader.Params(ctx)
	if err != nil {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("query Keeper params: %w", err)
	}
	if params.ServiceUnbondingPeriodBlocks.Uint64() == 0 || params.DailySupportWindowBlocks.Uint64() == 0 {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper params are incomplete")
	}

	node, err := reader.CortexNode(ctx, operator)
	if err != nil {
		if errors.Is(err, chainclient.ErrNotFound) {
			return chainclient.ServiceKeySnapshot{}, fmt.Errorf("query Keeper Cortex node: %w: %w", errIdentityEnded, err)
		}
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("query Keeper Cortex node: %w", err)
	}
	if err := node.Validate(); err != nil {
		return chainclient.ServiceKeySnapshot{}, err
	}
	if node.OperatorAddress != operator {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper Cortex node operator %q does not match configured %q", node.OperatorAddress, operator)
	}
	if node.Status != "ACTIVE" {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper Cortex node status %q is not ACTIVE: %w", node.Status, errIdentityEnded)
	}
	bond, err := reader.ServiceBond(ctx, operator)
	if err != nil {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("query Keeper service bond: %w", err)
	}
	if err := bond.Validate(); err != nil {
		return chainclient.ServiceKeySnapshot{}, err
	}
	if bond.OperatorAddress != operator {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper service bond operator does not match configured operator")
	}
	// Not "is it ACTIVE" but "does the chain admit it as a candidate". A node
	// staked today is REGISTERED, and it reaches ACTIVE only by completing a duty
	// it would never be allowed to start under the stricter test. See
	// chainclient.CandidateEligible.
	if slices.Contains(endedBondStatuses, bond.Status) {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper service bond status %q does not admit work: %w", bond.Status, errIdentityEnded)
	}
	if !bond.CandidateEligible() {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf(
			"Keeper service bond status %q does not admit work (need one of: %s)",
			bond.Status, chainclient.CandidateEligibleBondStatuses())
	}
	if bond.ActiveBond.Uint64() == 0 {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper service bond has no active bond")
	}

	key, err := reader.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator, 0)
	if err != nil {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("query Keeper service key: %w", err)
	}
	if err := key.Validate(); err != nil {
		return chainclient.ServiceKeySnapshot{}, err
	}
	if !strings.EqualFold(key.ParticipantType, "CORTEX_NODE") || key.OperatorAddress != operator {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper current service key participant does not match configured operator")
	}
	// An emergency revoke records a cutoff and the key keeps signing below it,
	// so the cutoff decides before the status does.
	if revoked := key.RevokedHeight.Uint64(); revoked != 0 {
		if revoked <= currentHeight {
			return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper service key was revoked at height %d: %w", revoked, errIdentityEnded)
		}
	} else if !strings.EqualFold(key.Status, "ACTIVE") {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper service key status %q is not ACTIVE", key.Status)
	}
	if key.ServiceAddress != node.CurrentServiceAddress || key.ServicePubkey != node.CurrentServicePubkey || key.AuthorizationNonce.Uint64() != node.AuthorizationNonce.Uint64() || key.CurrentDescriptorVersion != node.CurrentDescriptorVersion {
		return chainclient.ServiceKeySnapshot{}, fmt.Errorf("Keeper Cortex node and current service key binding disagree")
	}
	return key, nil
}

func checkKeeperModelReadiness(ctx context.Context, identity config.LocalIdentityConfig, reader KeeperIdentityReader) error {
	return checkKeeperModelReadinessFor(ctx, identity, reader, false)
}

// modelReadinessRole is which capability declaration this node's role makes,
// and so what its chain record must enable for each configured profile.
type modelReadinessRole int

const (
	// roleWorkerVerifier declares inference and logprob verification: a text
	// node, or a mixed text and diffusion node.
	roleWorkerVerifier modelReadinessRole = iota
	// roleAuditOnly declares the audit capability alone (config.AuditOnly).
	roleAuditOnly
	// roleDiffusionOnly declares inference alone (config.DiffusionOnly): every
	// task of a diffusion profile is audited by anchor only, and round 1 draws
	// no logprob Verifier (wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 1), so
	// verification capability means nothing for its profiles, and requiring it
	// was an artefact of the text-only design.
	roleDiffusionOnly
)

func modelReadinessRoleOf(cfg config.Config) modelReadinessRole {
	switch {
	case cfg.AuditOnly():
		return roleAuditOnly
	case cfg.DiffusionOnly():
		return roleDiffusionOnly
	}
	return roleWorkerVerifier
}

// checkKeeperModelReadinessFor is checkKeeperModelReadiness for a node that may
// be audit-only: such a node declares the audit capability alone, so its chain
// record enables neither inference nor verification, and only the declaration
// itself is required.
func checkKeeperModelReadinessFor(ctx context.Context, identity config.LocalIdentityConfig, reader KeeperIdentityReader, auditOnly bool) error {
	role := roleWorkerVerifier
	if auditOnly {
		role = roleAuditOnly
	}
	return checkKeeperModelReadinessForRole(ctx, identity, reader, role)
}

// diffusionProfileReader is the chain read a diffusion-only node needs to
// confirm each configured profile is one it can serve without a text model
// service.
type diffusionProfileReader interface {
	CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error)
}

func checkKeeperModelReadinessForRole(ctx context.Context, identity config.LocalIdentityConfig, reader KeeperIdentityReader, role modelReadinessRole) error {
	if reader == nil {
		return fmt.Errorf("Keeper identity query client is required")
	}
	operator := strings.TrimSpace(identity.OperatorAddress)
	profiles, err := identity.ModelProfiles()
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		profileVersion := fmt.Sprintf("%d", profile.ProfileVersion)
		if role == roleDiffusionOnly {
			// A text profile on a node with no text model service is never
			// offered (diffusionCapabilityProblem); listing one is a
			// configuration mistake, and saying so here is clearer than a
			// node that is ready and never works.
			profileReader, ok := reader.(diffusionProfileReader)
			if !ok {
				return fmt.Errorf("a diffusion-only node needs a Keeper client that reads model profiles")
			}
			current, err := profileReader.CurrentModelProfile(ctx, profile.ModelID, profileVersion)
			if err != nil {
				return fmt.Errorf("query Keeper model profile %s@%s: %w", profile.ModelID, profileVersion, err)
			}
			if !current.Profile.IsDiffusion() {
				return fmt.Errorf("%s@%s is not a diffusion profile, and this node runs no text model service (model_management.transport is empty: diffusion-only)", profile.ModelID, profileVersion)
			}
		}
		capability, err := reader.ModelCapability(ctx, operator, profile.ModelID)
		if err != nil {
			return fmt.Errorf("query Keeper model capability %s@%s: %w", profile.ModelID, profileVersion, err)
		}
		if err := capability.Validate(); err != nil {
			return err
		}
		if capability.OperatorAddress != operator || capability.ModelID != profile.ModelID {
			return fmt.Errorf("Keeper model capability identity does not match %s@%s", profile.ModelID, profileVersion)
		}
		// Both capabilities are required of a text node now that duty
		// selection is retired: it declares support for a profile as a Worker
		// and as a Verifier, so a Keeper record that enables only one of them
		// describes a declaration this binary can no longer make. An
		// audit-only node declares the audit capability alone, and a
		// diffusion-only node inference alone.
		if role == roleAuditOnly && !capability.AuditCapability {
			return fmt.Errorf("Keeper model capability does not enable the audit capability for %s@%s: declare it (audit_capability) and wait for the next epoch", profile.ModelID, profileVersion)
		}
		if role != roleAuditOnly && !capability.InferenceCapability {
			return fmt.Errorf("Keeper model capability does not enable WORKER inference for %s@%s", profile.ModelID, profileVersion)
		}
		if role == roleWorkerVerifier && !capability.VerificationCapability && !isDiffusionProfile(ctx, reader, profile.ModelID, profileVersion) {
			return fmt.Errorf("Keeper model capability does not enable VERIFIER verification for %s@%s", profile.ModelID, profileVersion)
		}
		support, err := reader.ModelSupport(ctx, operator, profile.ModelID)
		if err != nil {
			return fmt.Errorf("query Keeper model support %s@%s: %w", profile.ModelID, profileVersion, err)
		}
		if support.OperatorAddress != operator || support.ModelID != profile.ModelID {
			return fmt.Errorf("Keeper model support identity does not match %s@%s", profile.ModelID, profileVersion)
		}
		if err := support.Validate(); err != nil {
			return err
		}
		if !support.DeclaredSupport {
			return fmt.Errorf("Keeper model support is not declared for %s@%s", profile.ModelID, profileVersion)
		}
	}
	return nil
}

// isDiffusionProfile reports whether the chain names the profile a diffusion
// profile: on a node that also runs a text engine, such a profile is served
// for inference only (the step checker of the audit is its Verifier side), so
// the Verifier capability is not asked of it. false when it cannot be read.
func isDiffusionProfile(ctx context.Context, reader KeeperIdentityReader, modelID, profileVersion string) bool {
	profiles, ok := reader.(diffusionProfileReader)
	if !ok {
		return false
	}
	current, err := profiles.CurrentModelProfile(ctx, modelID, profileVersion)
	return err == nil && current.Profile.IsDiffusion()
}
