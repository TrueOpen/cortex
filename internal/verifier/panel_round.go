package verifier

// A Verifier panel round of an anchor audit is the commit-then-reveal round of
// a logprob verification with one difference: the value committed to is the
// Verifier's verdict on the Worker's proof, not a set of logprob metrics.
//
// The round therefore uses the commit and result path of this package as it
// stands: the same VerifyCommitV1 body (verifyCommitWire), the same result
// commitment (nodewire.ResultCommitmentHash), the same service-key signatures
// (signDigest, signResultReceipt), the same messages (commitMessage,
// resultMessage) and the same two exits in the same order (deliverCommit,
// deliverResult: the Task Builder relay first, self-submission when there is
// no relay or it refuses). What this file adds is the two assemblies that
// differ: the value root is the digest of the proof verdict, and the receipt
// carries that verdict with its logprob fields empty.
//
// The judgement is not made here. It comes from the operator's local Verifier
// program (internal/auditduty); this package only commits to it and reveals
// it, and refuses to reveal anything that does not open the commit.

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
)

// PanelRound names one panel round and the chain facts its commit and result
// are built from. Every field is read from the chain by the caller.
type PanelRound struct {
	TaskID      string // 64 lowercase hex
	SessionID   string // optional, for the transaction record only
	VerifyRound uint32 // the round number of the panel round (2 or above)
	// TaskHash is the task's accepted_task_hash.
	TaskHash []byte
	// GenerationParamsDigest is the task assignment's.
	GenerationParamsDigest []byte
	// CommitDeadlineHeight is the last height a commit is accepted at; it is
	// the commit's expiry_height.
	CommitDeadlineHeight uint64
	// VerifyDeadlineHeight is the round's last height; it is the result's
	// expiry_height.
	VerifyDeadlineHeight uint64
}

func (r PanelRound) state() TaskState {
	return TaskState{
		TaskID: r.TaskID, SessionID: r.SessionID, VerifyRound: uint64(r.VerifyRound),
		CommitDeadlineHeight: r.CommitDeadlineHeight,
	}
}

func (r PanelRound) taskID() ([]byte, error) {
	raw, err := hex.DecodeString(r.TaskID)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != r.TaskID {
		return nil, fmt.Errorf("panel round task_id must be canonical 32-byte hex, got %q", r.TaskID)
	}
	if r.VerifyRound < 2 {
		return nil, fmt.Errorf("round %d is not a panel round: round 1 of an anchor task has no Verifier", r.VerifyRound)
	}
	return raw, nil
}

// PanelCommitment derives what a panel Verifier commits to: the value root of
// its proof verdict and the commit_hash that binds the root to the task, the
// round, this Verifier and the salt.
func (v *Verifier) PanelCommitment(round PanelRound, verdict nodewire.ProofVerdictResultV1, salt codec.Hash) (valueRoot, commitHash codec.Hash, err error) {
	taskID, err := round.taskID()
	if err != nil {
		return codec.Hash{}, codec.Hash{}, err
	}
	if salt.IsZero() {
		return codec.Hash{}, codec.Hash{}, fmt.Errorf("panel commit salt must not be zero")
	}
	valueRoot, err = nodewire.ProofVerdictResultDigest(v.cfg.ChainID, taskID, round.VerifyRound, v.cfg.VerifierAddress, verdict)
	if err != nil {
		return codec.Hash{}, codec.Hash{}, fmt.Errorf("derive the proof verdict value root: %w", err)
	}
	commitHash, err = nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{
		ChainID: v.cfg.ChainID, TaskID: taskID, TaskHash: round.TaskHash, VerifyRound: round.VerifyRound,
		VerifierOperatorAddress: v.cfg.VerifierAddress, VerifierValueRoot: valueRoot[:], Salt: salt[:],
	})
	if err != nil {
		return codec.Hash{}, codec.Hash{}, fmt.Errorf("derive the panel commit hash: %w", err)
	}
	return valueRoot, commitHash, nil
}

// NewPanelSalt draws the non-zero commit salt of a panel round. The caller
// stores it durably before the commit is sent: without it the commit cannot be
// opened.
func NewPanelSalt() (codec.Hash, error) { return randomSalt() }

// SignPanelCommit assembles and signs the VerifyCommitV1 of a panel round for
// a commit_hash from PanelCommitment. It is the logprob commit body with
// verify_round = the panel round and expiry_height = the commit deadline.
func (v *Verifier) SignPanelCommit(ctx context.Context, round PanelRound, commitHash codec.Hash) (nodewire.VerifyCommitV1, error) {
	if _, err := round.taskID(); err != nil {
		return nodewire.VerifyCommitV1{}, err
	}
	commit, err := verifyCommitWire(v.cfg, round.state(), commitHash)
	if err != nil {
		return nodewire.VerifyCommitV1{}, err
	}
	digest, err := nodewire.VerifyCommitSigningDigest(commit)
	if err != nil {
		return nodewire.VerifyCommitV1{}, err
	}
	if commit.ServiceSignature, err = v.signDigest(ctx, digest); err != nil {
		return nodewire.VerifyCommitV1{}, err
	}
	return commit, nil
}

// DeliverPanelCommit takes the commit exit for a signed panel commit: the Task
// Builder relay when one is wired, self-submission otherwise.
func (v *Verifier) DeliverPanelCommit(ctx context.Context, round PanelRound, commit nodewire.VerifyCommitV1) (CommitDelivery, error) {
	if len(commit.ServiceSignature) == 0 || len(commit.CommitHash) != 32 || commit.VerifyRound != round.VerifyRound ||
		hex.EncodeToString(commit.TaskID) != round.TaskID || commit.VerifierOperatorAddress != v.cfg.VerifierAddress {
		return CommitDelivery{}, fmt.Errorf("panel commit is not the signed commit of this Verifier for task %s round %d", round.TaskID, round.VerifyRound)
	}
	return v.deliverCommit(ctx, round.state(), VerifyResult{CommitHash: codec.Hash(commit.CommitHash), CommitWire: commit})
}

// SignPanelResult assembles and signs the ResultReceiptV3 that reveals a panel
// commit. committed is the commit_hash this Verifier has on chain for the
// round; a verdict and salt that do not open it are refused, so nothing is
// ever revealed that was not committed.
func (v *Verifier) SignPanelResult(ctx context.Context, round PanelRound, verdict nodewire.ProofVerdictResultV1, salt, committed codec.Hash) (nodewire.ResultReceiptV3, error) {
	taskID, err := round.taskID()
	if err != nil {
		return nodewire.ResultReceiptV3{}, err
	}
	valueRoot, commitHash, err := v.PanelCommitment(round, verdict, salt)
	if err != nil {
		return nodewire.ResultReceiptV3{}, err
	}
	if committed.IsZero() || commitHash != committed {
		return nodewire.ResultReceiptV3{}, fmt.Errorf(
			"the proof verdict and salt held for task %s round %d do not open the commit %s: nothing is revealed that was not committed",
			round.TaskID, round.VerifyRound, committed)
	}
	if v.cfg.ServiceAuthorizationNonce == 0 {
		return nodewire.ResultReceiptV3{}, fmt.Errorf("%w: the panel result needs the current service_authorization_nonce", ErrResultReceiptInputUnavailable)
	}
	if round.VerifyDeadlineHeight == 0 {
		return nodewire.ResultReceiptV3{}, fmt.Errorf("%w: the panel result expiry_height is the round's last height", ErrResultReceiptInputUnavailable)
	}
	if len(round.GenerationParamsDigest) != 32 {
		return nodewire.ResultReceiptV3{}, fmt.Errorf("%w: the panel result carries the task assignment's generation_params_digest", ErrResultReceiptInputUnavailable)
	}
	zero := func() []byte { return make([]byte, 32) }
	revealed := verdict
	revealed.OpeningHash = bytes.Clone(verdict.OpeningHash)
	revealed.ProofHash = bytes.Clone(verdict.ProofHash)
	revealed.Verdicts = append([]nodewire.PositionVerdictV1(nil), verdict.Verdicts...)
	receipt := nodewire.ResultReceiptV3{
		SchemaVersion: nodewire.ResultReceiptSchemaVersionV3, ChainID: v.cfg.ChainID, TaskID: taskID,
		VerifyRound: round.VerifyRound, VerifierOperatorAddress: v.cfg.VerifierAddress,
		ServiceAuthorizationNonce: v.cfg.ServiceAuthorizationNonce,
		GenerationParamsDigest:    bytes.Clone(round.GenerationParamsDigest),
		// The logprob fields carry their empty values.
		MetricRoot: zero(), AggregateProofHash: zero(), VerifierEvidenceBundleHash: zero(), VerifierEvidenceKeyCommitment: zero(),
		Salt: bytes.Clone(salt[:]), ExpiryHeight: round.VerifyDeadlineHeight,
		VerifierValueRoot: bytes.Clone(valueRoot[:]),
		ProofVerdict:      &revealed,
	}
	if err := v.signResultReceipt(ctx, &receipt); err != nil {
		return nodewire.ResultReceiptV3{}, err
	}
	return receipt, nil
}

// DeliverPanelResult takes the result exit for a signed panel result. Unlike a
// fake-output logprob reveal, a panel result with no exit at all is refused:
// a signed verdict that stays local is a missed reveal.
func (v *Verifier) DeliverPanelResult(ctx context.Context, round PanelRound, receipt nodewire.ResultReceiptV3) (ResultDelivery, error) {
	if receipt.ProofVerdict == nil || len(receipt.ServiceSignature) == 0 || receipt.VerifyRound != round.VerifyRound ||
		hex.EncodeToString(receipt.TaskID) != round.TaskID || receipt.VerifierOperatorAddress != v.cfg.VerifierAddress {
		return ResultDelivery{}, fmt.Errorf("panel result is not the signed proof verdict of this Verifier for task %s round %d", round.TaskID, round.VerifyRound)
	}
	if v.cfg.ResultRelay == nil && v.cfg.ResultSubmitter == nil {
		return ResultDelivery{}, fmt.Errorf("%w: neither a Task Builder relay nor a direct transaction path is available for the panel result of task %s",
			ErrResultExitUnavailable, round.TaskID)
	}
	return v.deliverResult(ctx, round.state(), receipt)
}
