package auditduty

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
)

// DiffusionJudge is this node's Verifier program for an image or video audit.
// Cortex runs the step checker itself for those rounds, so there is no second
// program to wait for: the assignment is read, the material is fetched and
// checked against the chain's hashes, `ivc` decides, and the reveal is written
// into the spool exactly as an external program would write it.
//
// A round it cannot identify as a diffusion audit is left alone, so a node
// that also serves the older anchor audits keeps using whatever program judges
// those.
type DiffusionJudge struct {
	// Order supplies what the chain and the order say about a task, beyond the
	// audit row the assignment carries.
	Order DiffusionOrderReader
	// Registry is the step checker's registration, already checked against the
	// manifest's SHA-256 by whoever loaded it.
	Registry imgvid.Registry
	// Material fetches the input, the opening and the delivered file.
	Material DiffusionMaterialSource
	// Store writes this member's own copies for the checker to read.
	Store imgvid.Store
	// Checker runs `ivc`.
	Checker *imgvid.Checker
	// More holds further registrations this node checks, each with the
	// checker program that reads it (a speech checker next to the image and
	// video one, say). A round is judged with the registration that holds its
	// profile's registration hash; Registry and Checker are tried first.
	More []DiffusionChecker
}

// DiffusionChecker is one registration and the checker program that reads it.
type DiffusionChecker struct {
	Registry imgvid.Registry
	Checker  *imgvid.Checker
}

// checkerFor picks the registration that holds registrationHash: Registry
// and Checker first, then More in order. ok is false when none holds it; the
// round is then not this node's to judge with any of them, and it casts no
// vote rather than refuse the order for a reason that is its own
// configuration.
func (j *DiffusionJudge) checkerFor(registrationHash string) (registry imgvid.Registry, checker *imgvid.Checker, ok bool) {
	if _, err := j.Registry.EntryForRegistration(registrationHash); err == nil {
		return j.Registry, j.Checker, true
	}
	for _, more := range j.More {
		if _, err := more.Registry.EntryForRegistration(registrationHash); err == nil {
			return more.Registry, more.Checker, true
		}
	}
	return imgvid.Registry{}, nil, false
}

// Lane names the checker program that judges a round, so the Runner judges
// the rounds of one program one at a time (each recomputes on the same GPU)
// and the rounds of different programs side by side. A round no registration
// holds gets a lane of its own: it fails at once and must not wait.
func (j *DiffusionJudge) Lane(assignment AssignmentFile) string {
	_, checker, held := j.checkerFor(assignment.RegistrationHash)
	if !held || checker == nil {
		return "unheld\x00" + assignment.RegistrationHash
	}
	return "checker\x00" + checker.Program + "\x00" + checker.RegistryDir + "\x00" + checker.WorkDir
}

var _ JudgeLanes = (*DiffusionJudge)(nil)

// CheckTime is the estimated checker run for an order of the registration,
// task type and W (imgvid.CheckEstimate of the checker that reads the
// registration). held is false when no configured registration holds it: this
// node cannot judge such a round at all.
func (j *DiffusionJudge) CheckTime(registrationHash string, taskType imgvid.TaskType, workUnits uint64) (estimate time.Duration, held bool) {
	_, checker, held := j.checkerFor(registrationHash)
	if !held || checker == nil {
		return 0, false
	}
	return checker.Estimate.For(taskType, workUnits), true
}

// Claims reports a round one of this node's checker registrations holds: no
// external program writes its verdict, so if the node cannot judge it in time
// nobody will.
func (j *DiffusionJudge) Claims(assignment AssignmentFile) bool {
	_, checker, held := j.checkerFor(assignment.RegistrationHash)
	return held && checker != nil
}

var _ JudgeClaims = (*DiffusionJudge)(nil)

// DiffusionOrder is the part of an audited task that does not come from the
// audit row: the order's facts and the receipt's.
type DiffusionOrder struct {
	// CommitmentSchemaVersion tells a diffusion audit from the older ones.
	CommitmentSchemaVersion uint32
	TaskType                imgvid.TaskType
	// WorkUnits is the order's max_output_tokens, which names the spec.
	WorkUnits uint64
	// InputHash and OutputHash are the order's and the receipt's.
	InputHash  [32]byte
	OutputHash [32]byte
	// AnchorRoot is the receipt's evidence commitment.
	AnchorRoot [32]byte
}

// DiffusionOrderReader reads one task's order and receipt facts. Every member
// of DiffusionOrder has to come from the chain rather than from a Builder or
// the Worker: the hashes are what the fetched material is judged against, so a
// source that could choose them could choose the verdict.
//
// Three of the five are already reachable from the Keeper reads this node
// makes. The commitment schema version is the profile's evidence requirement,
// read with CurrentModelProfile; W is the receipt's generated_token_count and
// the delivered file's hash is its output_hash, both read with Task. The
// remaining two are not, and are why there is no production reader here yet:
// the order's input_hash and task_type, and the anchor root, which is the
// receipt's WORKER_ANCHOR_OPENING evidence commitment. internal/chainclient
// exposes no receipt evidence commitments and no order row, so a reader needs
// those two Keeper reads added first; guessing at the query surface would
// produce a reader that looks right and judges the wrong task.
type DiffusionOrderReader interface {
	DiffusionOrder(ctx context.Context, taskID string) (DiffusionOrder, error)
}

// DiffusionMaterialSource builds the fetcher for one task from the locations
// the chain recorded.
type DiffusionMaterialSource interface {
	// Material fetches for one task. worker is the audited Worker (the audit
	// row's winner), whose data endpoint the member's reads are addressed to;
	// openingURI and anchorCommitURI are its addresses from its opening
	// submission.
	Material(taskID, worker, openingURI, anchorCommitURI string) imgvid.Material
}

// Judge decides one round. The second result is false for a round that is not
// a diffusion audit, which is not an error.
func (j *DiffusionJudge) Judge(ctx context.Context, assignment AssignmentFile) (VerdictFile, bool, error) {
	audit, err := DecodeAudit(assignment.AuditB64)
	if err != nil {
		return VerdictFile{}, false, fmt.Errorf("decode the audit row: %w", err)
	}
	order, err := j.Order.DiffusionOrder(ctx, assignment.TaskID)
	if err != nil {
		return VerdictFile{}, false, err
	}
	if order.CommitmentSchemaVersion != DiffusionCommitmentSchemaVersion {
		return VerdictFile{}, false, nil
	}
	positions := audit.GetPositions()
	if len(positions) != 2 {
		return VerdictFile{}, false, fmt.Errorf("the audit recorded %d positions, a diffusion audit records two", len(positions))
	}
	openingHash, err := hash32(audit.GetOpeningHash())
	if err != nil {
		return VerdictFile{}, false, fmt.Errorf("audit opening_hash: %w", err)
	}
	task := imgvid.PanelTask{
		TaskID: assignment.TaskID, RegistrationHash: assignment.RegistrationHash,
		WorkUnits: order.WorkUnits, TaskType: order.TaskType,
		Positions:        [2]uint64{positions[0], positions[1]},
		InputHash:        order.InputHash,
		OpeningHash:      openingHash,
		OpeningSizeBytes: audit.GetOpeningSizeBytes(),
		OutputHash:       order.OutputHash,
		AnchorRoot:       order.AnchorRoot,
	}
	material := j.Material.Material(assignment.TaskID, audit.GetWinnerWorker(), audit.GetOpeningUri(), audit.GetAnchorCommitUri())
	registry, checker, held := j.checkerFor(task.RegistrationHash)
	if !held {
		// No configured registration holds the profile: this node cannot
		// check the model at all, like an environment mismatch. It should not
		// have raised its hand, and it must not vote.
		return VerdictFile{}, false, fmt.Errorf("no configured checker registry (verifier.audit.checker or more_checkers) holds registration %s of %s: "+
			"the round is left without a vote from this node", task.RegistrationHash, assignment.ModelID)
	}
	// The fetch of the material ends early enough to leave the checker its
	// estimated run before the judge's deadline: material the Worker has not
	// served by then is an UNAVAILABLE vote, cast in time to be committed.
	if deadline, ok := ctx.Deadline(); ok {
		task.FetchDeadline = imgvid.FetchDeadline(time.Now(), deadline, checker.Estimate.For(task.TaskType, task.WorkUnits))
	}
	vote, err := imgvid.Decide(ctx, task, registry, material, j.Store, checker)
	if err != nil {
		// An environment mismatch means this node cannot check the model at
		// all. It should not have raised its hand, and it must not vote.
		if errors.Is(err, imgvid.ErrEnvMismatch) {
			return VerdictFile{}, false, fmt.Errorf("this node is not in the registered environment for %s: %w", assignment.ModelID, err)
		}
		if errors.Is(err, imgvid.ErrRegistrationNotHeld) {
			return VerdictFile{}, false, fmt.Errorf("this node cannot judge %s: %w", assignment.ModelID, err)
		}
		return VerdictFile{}, false, err
	}
	// The member's own failure is never revealed: it stays out of the round.
	if vote.Verdict == imgvid.VerifierFailed {
		return VerdictFile{}, false, errors.New("the step checker failed on this node; the round is left without a vote from it")
	}
	verdict, err := NewVerdictFile(assignment.ChainID, assignment.TaskID, assignment.PanelRound,
		assignment.VerifierOperator, openingHash[:], vote)
	if err != nil {
		return VerdictFile{}, false, err
	}
	// The chain refuses a result that names another opening or that does not
	// judge exactly the sampled positions, and a commit to such a verdict
	// could never be opened, so it is checked before it is written.
	if err := verdict.MatchesAudit(openingHash[:], openingHash[:], positions); err != nil {
		return VerdictFile{}, false, err
	}
	return verdict, true, nil
}

func hash32(raw []byte) ([32]byte, error) {
	var out [32]byte
	if len(raw) != 32 {
		return out, fmt.Errorf("%s is not 32 bytes", hex.EncodeToString(raw))
	}
	copy(out[:], raw)
	return out, nil
}
