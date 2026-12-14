// Package v1verify is the Verifier side of the V1 protocol (off-chain wiring
// package C, plan items 7 and 8): a node locked to the Verifier role, or a
// registered reference Verifier, finds the panel seats it was drawn for on the
// chain itself (never from a Task Builder notice: a Builder that colludes with
// a cheating Worker could simply not tell it), downloads the locked audit
// material from the Task Builder the chain names as its holder, checks it
// against the chain before using it, recomputes, commits and reveals a
// schema_version 4 result, and reports material it cannot get.
//
// Every decision is taken against the chain's current V1AuditMaterial view of
// the task, read on every step; the record kept here only remembers what this
// node already did (the salt and value root before the commit leaves, what was
// sent, what failed), so that a restart never commits twice, never loses a
// committed salt and never misses a reveal.
package v1verify

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/TrueOpen/cortex/internal/nodewire"
)

// Stage is where a task stands for this node. Material bytes are never kept:
// a stage after the download only records what was derived from it.
type Stage string

const (
	// StageAssigned: the chain named this node for the task (a seat, a
	// substitute, or the reference group); nothing fetched yet.
	StageAssigned Stage = "assigned"
	// StageAwaitingMaterial: the panel waits for the Worker's material (or a
	// re-upload after a corrupt ruling).
	StageAwaitingMaterial Stage = "awaiting_material"
	// StageAwaitingSeed: a step-sampled panel with its material locked waits
	// for step_seed (CHAINFIX1 final); its windows start when it is drawn.
	StageAwaitingSeed Stage = "awaiting_seed"
	// StageChecked: the material was downloaded and passed every check
	// against the chain (held in memory only, while the recompute runs).
	StageChecked Stage = "checked"
	// StageComputed: the sample is computed and stored; not committed yet.
	StageComputed Stage = "computed"
	// StageCommitted: salt and value root are stored (fsynced) and the commit
	// was sent; it is re-sent unchanged until the chain has it.
	StageCommitted Stage = "committed"
	// StageRevealReady: the chain opened the reveals.
	StageRevealReady Stage = "reveal_ready"
	// StageRevealed: the chain took the reveal.
	StageRevealed Stage = "revealed"
	// StageReported: a MsgReportDataUnavailable was accepted for the current
	// material; the fetch keeps being retried until the deadline.
	StageReported Stage = "reported_unavailable"
	// StageReferenceSubmitted: the reference verdict was sent and taken.
	StageReferenceSubmitted Stage = "reference_submitted"
	// StageClosed: nothing more to do (concluded, or this node holds no seat
	// any more).
	StageClosed Stage = "closed"
)

// Terminal reports whether the stage needs no more work.
func (s Stage) Terminal() bool { return s == StageClosed }

// Role is how this node takes part in a task.
type Role string

const (
	RoleSeat      Role = "seat"
	RoleReference Role = "reference"
)

// Sample is the recomputed result a seat commits to and reveals, or the
// reference verdict a reference Verifier submits.
type Sample struct {
	MetricSummary          nodewire.MetricSummaryV1 `json:"metric_summary"`
	PrimaryMetrics         []uint32                 `json:"primary_metrics,omitempty"`
	IsolatedPositionBreach bool                     `json:"isolated_position_breach,omitempty"`
	BillingCheckVerdict    uint32                   `json:"billing_check_verdict"`
	VerifiedBillingUnits   uint64                   `json:"verified_billing_units"`
	MetricLeafCount        uint32                   `json:"metric_leaf_count"`
	// MetricRoot and AggregateProofHash are 64-hex; zero for a step-sampled
	// profile.
	MetricRoot         string `json:"metric_root"`
	AggregateProofHash string `json:"aggregate_proof_hash"`
	// GenerationParamsDigest and AcceptedTaskHash are the chain's (64-hex).
	GenerationParamsDigest string `json:"generation_params_digest"`
	AcceptedTaskHash       string `json:"accepted_task_hash"`
	// Forged marks a reference verdict of HARD_REJECT on evidence provably
	// forged (HardRejectSample); never set on a seat's sample.
	Forged bool `json:"forged,omitempty"`
	// BillingNote says why the billing check did not pass (diagnostics only:
	// it is neither committed nor revealed).
	BillingNote string `json:"billing_note,omitempty"`
	// DigestClue is what a reference verdict states about a digest clue
	// (CHAINFIX1 F): DigestClueConfirmed or DigestClueRefuted on a
	// SUSPECTED_MISMATCH task this node recomputed, DigestClueNone elsewhere.
	// Never committed or revealed by a seat.
	DigestClue uint8 `json:"digest_clue,omitempty"`
}

// Digest clue findings of a reference Verifier.
const (
	DigestClueNone      uint8 = 0
	DigestClueConfirmed uint8 = 1
	DigestClueRefuted   uint8 = 2
)

// Record is what this node keeps of one task (key: task id).
type Record struct {
	TaskID string `json:"task_id"`
	Role   Role   `json:"role"`
	Stage  Stage  `json:"stage"`
	// SeatIndex is the panel seat this node holds (RoleSeat).
	SeatIndex int `json:"seat_index"`
	// BackupDeadline / BackupDeadlineLock: the commit deadline an
	// EventV1PanelBackupActivated named for this node, and the material lock
	// it was named under (it is ignored once the material changes).
	BackupDeadline     uint64 `json:"backup_deadline,omitempty"`
	BackupDeadlineLock uint64 `json:"backup_deadline_lock,omitempty"`
	// MaterialLockedHeight and BundleHash name the locked material the sample
	// was computed on; a re-upload makes them stale and the sample is redone.
	MaterialLockedHeight uint64  `json:"material_locked_height,omitempty"`
	BundleHash           string  `json:"bundle_hash,omitempty"`
	Sample               *Sample `json:"sample,omitempty"`
	// Salt, ValueRoot and CommitHash (64-hex) are written and synced before
	// the commit is sent.
	Salt       string `json:"salt,omitempty"`
	ValueRoot  string `json:"value_root,omitempty"`
	CommitHash string `json:"commit_hash,omitempty"`
	// CommitSentHeight / CommitConfirmed: the chain took the commit (a replay
	// of the same commit is taken too).
	CommitSentHeight uint64 `json:"commit_sent_height,omitempty"`
	CommitConfirmed  bool   `json:"commit_confirmed,omitempty"`
	RevealConfirmed  bool   `json:"reveal_confirmed,omitempty"`
	// Fetch failures on the current material.
	FetchFailures   int    `json:"fetch_failures,omitempty"`
	FirstFailHeight uint64 `json:"first_fail_height,omitempty"`
	LastFailHeight  uint64 `json:"last_fail_height,omitempty"`
	LastFailure     string `json:"last_failure,omitempty"`
	// LastFailureKind is FailureUnavailable or FailureEvidence.
	LastFailureKind string `json:"last_failure_kind,omitempty"`
	// Report: the reason sent (wire enum value) and the material it was about.
	ReportedReason     uint32 `json:"reported_reason,omitempty"`
	ReportedLockHeight uint64 `json:"reported_lock_height,omitempty"`
	ReportedStage      string `json:"reported_stage,omitempty"`
	ReportedHeight     uint64 `json:"reported_height,omitempty"`
	CreatedHeight      uint64 `json:"created_height,omitempty"`
	UpdatedHeight      uint64 `json:"updated_height,omitempty"`
	ClosedReason       string `json:"closed_reason,omitempty"`
	// PrevSample / PrevSalt / PrevCommitHash keep the commit made on an
	// earlier material: a commit sent before a re-upload and still pending
	// may land after it, and is then opened with these (round 1, 问题 20).
	PrevSample     *Sample `json:"prev_sample,omitempty"`
	PrevSalt       string  `json:"prev_salt,omitempty"`
	PrevCommitHash string  `json:"prev_commit_hash,omitempty"`
	// Refusals / NextTx: per transaction kind (TxCommit, TxReveal, TxReport,
	// TxReference), how often the chain refused this node's transaction on
	// the current material, and the height before which it is not re-sent
	// (a doubling wait capped at MaxTxBackoffBlocks). A success clears its
	// kind; nothing is given up before the chain's deadline (round 2, N1).
	Refusals    map[string]int    `json:"refusals,omitempty"`
	NextTx      map[string]uint64 `json:"next_tx,omitempty"`
	LastRefusal string            `json:"last_refusal,omitempty"`
	// LocalRetryHeight: after this node's own failure the task is not tried
	// again before this height (not persisted across materials).
	LocalRetryHeight uint64 `json:"local_retry_height,omitempty"`
	// ReferenceReadyHeight: the height at which this reference Verifier's
	// sample on the current material was ready; its verdict goes out
	// ReferenceSubmitHeight blocks after it (I5 item 2).
	ReferenceReadyHeight uint64 `json:"reference_ready_height,omitempty"`
	// CommitBlocked: the chain already holds a commit for this seat that
	// this node cannot open; no commit is sent on this material.
	CommitBlocked bool `json:"commit_blocked,omitempty"`
}

// Transaction kinds of the refusal back-off.
const (
	TxCommit    = "commit"
	TxReveal    = "reveal"
	TxReport    = "report"
	TxReference = "reference"
)

// MaxTxBackoffBlocks caps the wait before a refused transaction is re-sent.
const MaxTxBackoffBlocks = 8

// Failure kinds of a material that could not be used (round 1, 问题 9):
// a transport failure (the holder did not answer, or the download broke) is
// reported only when the seat's deadline is near; a corrupt material (bytes
// that fail a check against the chain) and invalid Worker evidence are
// deterministic and reported at once. A failure of this node itself
// (ErrLocalFault) is never counted.
const (
	FailureUnavailable = "unavailable"
	FailureCorrupt     = "corrupt"
	FailureEvidence    = "evidence_invalid"
)

// TaskBytes decodes the task id.
func (r Record) TaskBytes() ([32]byte, error) { return ParseTaskID(r.TaskID) }

// ParseTaskID decodes a canonical 64-hex task id.
func ParseTaskID(text string) ([32]byte, error) {
	var id [32]byte
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != text {
		return id, fmt.Errorf("task id %q is not canonical 32-byte hex", text)
	}
	copy(id[:], raw)
	return id, nil
}

// KV is the store surface the records live in (internal/store.Store). Writes
// must be durable when they return: the salt is written before the commit is
// sent.
type KV interface {
	GetRaw(ctx context.Context, key []byte) ([]byte, error)
	PutRaw(ctx context.Context, key, value []byte) error
	DeleteRaw(ctx context.Context, key []byte) error
	ScanPrefix(ctx context.Context, prefix []byte, fn func(key, value []byte) error) error
}

// ErrNotFound is returned for a record that does not exist.
var ErrNotFound = errors.New("v1verify: record not found")

// RecordPrefix is the store prefix of the records.
var RecordPrefix = []byte("v1verify/task/")

func recordKey(taskID string) []byte { return append(append([]byte(nil), RecordPrefix...), taskID...) }

// Records reads and writes the records.
type Records struct {
	kv       KV
	notFound func(error) bool
}

// NewRecords wraps kv; notFound tells its not-found error.
func NewRecords(kv KV, notFound func(error) bool) *Records {
	return &Records{kv: kv, notFound: notFound}
}

// Get reads one record.
func (s *Records) Get(ctx context.Context, taskID string) (Record, error) {
	raw, err := s.kv.GetRaw(ctx, recordKey(taskID))
	if err != nil {
		if s.notFound != nil && s.notFound(err) {
			return Record{}, ErrNotFound
		}
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, fmt.Errorf("decode V1 verify record %s: %w", taskID, err)
	}
	return r, nil
}

// Put writes one record durably.
func (s *Records) Put(ctx context.Context, r Record) error {
	if _, err := ParseTaskID(r.TaskID); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.kv.PutRaw(ctx, recordKey(r.TaskID), raw)
}

// Delete drops one record.
func (s *Records) Delete(ctx context.Context, taskID string) error {
	return s.kv.DeleteRaw(ctx, recordKey(taskID))
}

// List reads every record.
func (s *Records) List(ctx context.Context) ([]Record, error) {
	var out []Record
	err := s.kv.ScanPrefix(ctx, RecordPrefix, func(_, value []byte) error {
		var r Record
		if err := json.Unmarshal(value, &r); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	return out, err
}
