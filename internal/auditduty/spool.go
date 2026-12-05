package auditduty

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

// The local protocol between Cortex and the Verifier program is a spool
// directory with two sub-directories:
//
//	assignments/<task_id>-<panel_round>.json   written by Cortex, read by the program
//	votes/<task_id>-<panel_round>.json         written by the program once, read by Cortex
//
// Every file is written under a temporary name and renamed into place, so a
// reader never sees half a file.
//
// The program only judges. Its verdict file says PASS, REJECT or UNAVAILABLE
// for one round; Cortex owns the salt, and signs and sends the commit and the
// result with its service key, as it does for a logprob verification round. A
// verdict file is final: the first valid file read for a round is kept and a
// later, different file for the same round is refused.

// Verdict values of the local protocol; they are the chain's AnchorVerdictV1
// names a panel Verifier may reveal.
const (
	VotePass        = "PASS"
	VoteReject      = "REJECT"
	VoteUnavailable = "UNAVAILABLE"
	// VoteNoVerdict is an abstention as a vote, and an unjudged position
	// inside a REJECT. Only an audit of commitment schema version 3 has it.
	VoteNoVerdict = "NO_VERDICT"
)

// DiffusionCommitmentSchemaVersion is the audit version that may abstain.
const DiffusionCommitmentSchemaVersion uint32 = 3

// The abstain reasons of a NO_VERDICT vote, and whose problem each names:
// nobody's, the Builders', and the dispatch Builder's.
var abstainReasons = map[string]uint32{
	"ENCODING_ENV":    nodewire.AbstainReasonEncodingEnv,
	"GATEWAY_FILE":    nodewire.AbstainReasonGatewayFile,
	"REQUEST_INVALID": nodewire.AbstainReasonRequestInvalid,
}

// ProtocolVersion is written into every assignment file.
const ProtocolVersion = 1

// VerdictFileVersion is the verdict file version Cortex accepts. Version 1 was
// the plain vote the chain no longer takes.
const VerdictFileVersion = 2

// AssignmentFile is assignments/<task_id>-<panel_round>.json.
type AssignmentFile struct {
	Version            int    `json:"version"`
	ChainID            string `json:"chain_id"`
	VerifierOperator   string `json:"verifier_operator"`
	TaskID             string `json:"task_id"`     // 64 lowercase hex
	PanelRound         uint32 `json:"panel_round"` // the verify-round number of the panel round
	Kind               uint32 `json:"kind"`        // AnchorPanelRoundKindV1
	AssignmentHeight   uint64 `json:"assignment_height"`
	VoteDeadlineHeight uint64 `json:"vote_deadline_height"`
	ModelID            string `json:"model_id"`
	ProfileVersion     uint32 `json:"profile_version"`
	RegistrationHash   string `json:"registration_hash"`
	// AuditB64 is the chain's AnchorAuditState row, protobuf, base64.
	AuditB64 string `json:"audit_b64"`
}

// PositionVerdict is one sampled position of a PASS or REJECT verdict. In an
// audit of commitment schema version 3 the position is the raw 64-bit sample
// value the chain recorded, not a step number, and the verdict may be
// NO_VERDICT for a position the program never reached.
type PositionVerdict struct {
	Position uint64 `json:"position"`
	Verdict  string `json:"verdict"` // PASS, REJECT, or NO_VERDICT in a version 3 REJECT
}

// VerdictFile is votes/<task_id>-<panel_round>.json, version 2.
type VerdictFile struct {
	Version          int    `json:"version"`
	ChainID          string `json:"chain_id"`
	TaskID           string `json:"task_id"`
	PanelRound       uint32 `json:"panel_round"`
	VerifierOperator string `json:"verifier_operator"`
	Vote             string `json:"vote"`
	// OpeningHash and ProofHash are the audit row's (64 lowercase hex), for
	// every verdict: the chain refuses a result that names others.
	OpeningHash string `json:"opening_hash"`
	ProofHash   string `json:"proof_hash"`
	// Positions lists exactly the sampled positions, in the audit row's order,
	// for PASS and REJECT and is empty for UNAVAILABLE and for an abstention.
	Positions []PositionVerdict `json:"positions"`
	// CommitmentSchemaVersion is the audit's. 3 is the diffusion step sampling
	// audit, the only one that may abstain or leave a position unjudged;
	// absent means 2, the existing anchor audit. Cortex does not read the
	// version from the chain: the audit row does not carry it, and inventing a
	// verdict shape the audit does not allow is the program's mistake to make,
	// not Cortex's. The recomputed verifier_value_root is the backstop, since
	// a shape the audit does not allow hashes to a root the chain refuses.
	CommitmentSchemaVersion uint32 `json:"commitment_schema_version,omitempty"`
	// AbstainReason is set exactly when the vote is NO_VERDICT: ENCODING_ENV,
	// GATEWAY_FILE or REQUEST_INVALID. It is hashed into the root, so it is
	// fixed at commit time and cannot be chosen at reveal.
	AbstainReason string `json:"abstain_reason,omitempty"`
	// VerifierValueRoot is the digest of the fields above as the chain hashes
	// them. Cortex recomputes it and refuses a file that does not hash to it.
	VerifierValueRoot string `json:"verifier_value_root"`
	// Informational; the chain's answer decides.
	CommitDeadlineHeight uint64 `json:"commit_deadline_height,omitempty"`
	WrittenHeight        uint64 `json:"written_height,omitempty"`
}

var (
	hash32Text = regexp.MustCompile(`^[0-9a-f]{64}$`)
	spoolName  = regexp.MustCompile(`^([0-9a-f]{64})-([0-9]{1,10})\.json$`)
)

// maxVerdictFileBytes bounds what Cortex reads from the program.
const maxVerdictFileBytes = 1 << 20

var verdictNumbers = map[string]uint32{
	VotePass: nodewire.AnchorVerdictPass, VoteReject: nodewire.AnchorVerdictReject,
	VoteUnavailable: nodewire.AnchorVerdictUnavailable, VoteNoVerdict: nodewire.AnchorVerdictNoVerdict,
}

// abstains reports whether the file is an abstention of a version 3 audit.
func (v VerdictFile) abstains() bool {
	return v.Vote == VoteNoVerdict && v.CommitmentSchemaVersion == DiffusionCommitmentSchemaVersion
}

// ProofVerdict is the file's content as the chain message that reveals it.
func (v VerdictFile) ProofVerdict() (nodewire.ProofVerdictResultV1, error) {
	number, ok := verdictNumbers[v.Vote]
	if !ok || (v.Vote == VoteNoVerdict && v.CommitmentSchemaVersion != DiffusionCommitmentSchemaVersion) {
		return nodewire.ProofVerdictResultV1{}, fmt.Errorf("vote %q is not a verdict of a commitment schema version %d audit", v.Vote, v.CommitmentSchemaVersion)
	}
	opening, err1 := hex.DecodeString(v.OpeningHash)
	proof, err2 := hex.DecodeString(v.ProofHash)
	if err1 != nil || err2 != nil || len(opening) != 32 || len(proof) != 32 {
		return nodewire.ProofVerdictResultV1{}, errors.New("opening_hash and proof_hash are 64 lowercase hex characters each")
	}
	out := nodewire.ProofVerdictResultV1{OpeningHash: opening, ProofHash: proof, Verdict: number}
	if v.Vote == VoteNoVerdict {
		reason, ok := abstainReasons[v.AbstainReason]
		if !ok {
			return nodewire.ProofVerdictResultV1{}, fmt.Errorf("abstain_reason %q is not ENCODING_ENV, GATEWAY_FILE or REQUEST_INVALID", v.AbstainReason)
		}
		out.AbstainReason = reason
	} else if v.AbstainReason != "" {
		return nodewire.ProofVerdictResultV1{}, fmt.Errorf("a %s verdict carries no abstain_reason, got %q", v.Vote, v.AbstainReason)
	}
	for _, p := range v.Positions {
		number, ok := verdictNumbers[p.Verdict]
		if !ok || p.Verdict == VoteUnavailable ||
			(p.Verdict == VoteNoVerdict && v.CommitmentSchemaVersion != DiffusionCommitmentSchemaVersion) {
			return nodewire.ProofVerdictResultV1{}, fmt.Errorf("position %d has verdict %q, which this audit does not allow", p.Position, p.Verdict)
		}
		out.Verdicts = append(out.Verdicts, nodewire.PositionVerdictV1{Position: p.Position, Verdict: number})
	}
	return out, nil
}

// Validate checks a verdict file against the protocol for one round of one
// Verifier on one chain. It does not judge the audit.
func (v VerdictFile) Validate(chainID, operator string) error {
	if v.Version != VerdictFileVersion {
		return fmt.Errorf("verdict file version is %d, not %d (a version 1 file is the plain vote the chain no longer takes)", v.Version, VerdictFileVersion)
	}
	if v.ChainID != chainID {
		return fmt.Errorf("verdict file is for chain %q, this node is on %q", v.ChainID, chainID)
	}
	if v.VerifierOperator != operator {
		return fmt.Errorf("verdict file is for Verifier %q, this node is %q", v.VerifierOperator, operator)
	}
	if !hash32Text.MatchString(v.TaskID) {
		return errors.New("task_id is not 64 lowercase hex characters")
	}
	if v.PanelRound < 2 {
		return fmt.Errorf("panel_round %d is not a panel round", v.PanelRound)
	}
	if !hash32Text.MatchString(v.OpeningHash) || !hash32Text.MatchString(v.ProofHash) {
		return errors.New("a verdict names the opening and proof hashes of the audit row")
	}
	version3 := v.CommitmentSchemaVersion == DiffusionCommitmentSchemaVersion
	if v.CommitmentSchemaVersion != 0 && !version3 {
		return fmt.Errorf("commitment_schema_version %d is not a version this verdict file carries", v.CommitmentSchemaVersion)
	}
	switch v.Vote {
	case VotePass, VoteReject:
		if len(v.Positions) == 0 {
			return fmt.Errorf("a %s verdict lists the sampled positions", v.Vote)
		}
		rejects, unjudged := 0, 0
		for _, p := range v.Positions {
			switch p.Verdict {
			case VotePass:
			case VoteReject:
				rejects++
			case VoteNoVerdict:
				// A version 3 REJECT decided by a check before the replay marks both
				// positions NO_VERDICT, and one decided by the replay marks a position
				// it never reached. A version 1 or 2 audit judges every position.
				if !version3 || v.Vote != VoteReject {
					return fmt.Errorf("position %d is NO_VERDICT, which only a version %d REJECT may carry",
						p.Position, DiffusionCommitmentSchemaVersion)
				}
				unjudged++
			default:
				return fmt.Errorf("position %d has verdict %q, not PASS, REJECT or NO_VERDICT", p.Position, p.Verdict)
			}
		}
		if v.Vote == VotePass && (rejects != 0 || unjudged != 0) {
			return errors.New("a PASS verdict has a position it did not pass")
		}
		// In a version 3 REJECT none of the positions needs to be REJECT: the
		// check that decided it may be the opening, the frames or the file.
		if v.Vote == VoteReject && rejects == 0 && !version3 {
			return errors.New("a REJECT verdict has no rejected position")
		}
	case VoteUnavailable:
		if len(v.Positions) != 0 {
			return errors.New("an UNAVAILABLE verdict lists no positions")
		}
	case VoteNoVerdict:
		if !version3 {
			return fmt.Errorf("an abstention is only a verdict of a commitment schema version %d audit", DiffusionCommitmentSchemaVersion)
		}
		if len(v.Positions) != 0 {
			return errors.New("an abstention lists no positions")
		}
		if _, ok := abstainReasons[v.AbstainReason]; !ok {
			return fmt.Errorf("abstain_reason %q is not ENCODING_ENV, GATEWAY_FILE or REQUEST_INVALID", v.AbstainReason)
		}
	default:
		return fmt.Errorf("vote %q is not PASS, REJECT, UNAVAILABLE or NO_VERDICT", v.Vote)
	}
	verdict, err := v.ProofVerdict()
	if err != nil {
		return err
	}
	taskID, _ := hex.DecodeString(v.TaskID)
	root, err := nodewire.ProofVerdictResultDigest(v.ChainID, taskID, v.PanelRound, v.VerifierOperator, verdict)
	if err != nil {
		return err
	}
	if hex.EncodeToString(root[:]) != v.VerifierValueRoot {
		return fmt.Errorf("verdict file does not hash to its verifier_value_root: the content hashes to %x, the file says %q", root, v.VerifierValueRoot)
	}
	return nil
}

// MatchesAudit checks the verdict against the audit row the chain holds: the
// chain refuses a result that names another opening or proof, or that does not
// judge exactly the sampled positions in order, and a commit to such a verdict
// could never be opened.
func (v VerdictFile) MatchesAudit(openingHash, proofHash []byte, positions []uint64) error {
	if hex.EncodeToString(openingHash) != v.OpeningHash || hex.EncodeToString(proofHash) != v.ProofHash {
		return errors.New("verdict names another opening or proof than the chain recorded for the audit")
	}
	// UNAVAILABLE and an abstention name no position, so there is nothing to
	// match; both are still refused if they name another opening or proof.
	if v.Vote == VoteUnavailable || v.abstains() {
		return nil
	}
	if len(v.Positions) != len(positions) {
		return fmt.Errorf("verdict judges %d positions, the audit sampled %d", len(v.Positions), len(positions))
	}
	for i, p := range v.Positions {
		if p.Position != positions[i] {
			return fmt.Errorf("verdict position %d is %d, the audit sampled %d there", i, p.Position, positions[i])
		}
	}
	return nil
}

// Spool is the directory pair.
type Spool struct{ dir string }

// OpenSpool creates the two sub-directories, private to the node's user.
func OpenSpool(dir string) (*Spool, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("verifier.audit.spool_dir is empty")
	}
	for _, sub := range []string{"assignments", "votes"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, fmt.Errorf("audit spool: %w", err)
		}
	}
	return &Spool{dir: dir}, nil
}

func roundKey(taskID string, round uint32) string { return fmt.Sprintf("%s-%d", taskID, round) }

// PutAssignment writes the assignment unless a file for the round is already
// there (the program may be reading it).
func (s *Spool) PutAssignment(a AssignmentFile) (written bool, err error) {
	path := filepath.Join(s.dir, "assignments", roundKey(a.TaskID, a.PanelRound)+".json")
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	body, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return false, fmt.Errorf("audit spool: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, fmt.Errorf("audit spool: %w", err)
	}
	return true, nil
}

// PutVerdict writes a verdict Cortex judged itself, by the same rule the
// Verifier program follows: a file for the round that is already there is
// final and is never replaced, so the first verdict is the one committed to.
func (s *Spool) PutVerdict(v VerdictFile) (written bool, err error) {
	path := filepath.Join(s.dir, "votes", roundKey(v.TaskID, v.PanelRound)+".json")
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	body, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return false, fmt.Errorf("audit spool: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, fmt.Errorf("audit spool: %w", err)
	}
	return true, nil
}

// AssignmentKeys lists the rounds that have an assignment file.
func (s *Spool) AssignmentKeys() ([]string, error) { return s.keys("assignments") }

// RemoveAssignment drops the assignment file of a round that is over.
func (s *Spool) RemoveAssignment(key string) error {
	err := os.Remove(filepath.Join(s.dir, "assignments", key+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Spool) keys(sub string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, sub))
	if err != nil {
		return nil, fmt.Errorf("audit spool: %w", err)
	}
	var out []string
	for _, e := range entries {
		if m := spoolName.FindStringSubmatch(e.Name()); m != nil && !e.IsDir() {
			out = append(out, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	return out, nil
}

// RemoveVerdict drops the verdict file of a round whose audit is final.
func (s *Spool) RemoveVerdict(key string) error {
	err := os.Remove(filepath.Join(s.dir, "votes", key+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// VerdictKeys lists the rounds that have a verdict file.
func (s *Spool) VerdictKeys() ([]string, error) { return s.keys("votes") }

// Verdict reads the verdict file of one round. found is false when there is
// no file. The file's bytes are returned with it: their digest identifies the
// file a commit was made for. A file that is too large, is not JSON or is
// named for another round than it carries is an error; the caller checks the
// content (Validate, MatchesAudit).
func (s *Spool) Verdict(key string) (verdict VerdictFile, raw []byte, found bool, err error) {
	path := filepath.Join(s.dir, "votes", key+".json")
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return VerdictFile{}, nil, false, nil
	}
	if err != nil {
		return VerdictFile{}, nil, false, fmt.Errorf("audit spool: %w", err)
	}
	if info.Size() > maxVerdictFileBytes {
		return VerdictFile{}, nil, true, fmt.Errorf("verdict file is %d bytes, above the %d limit", info.Size(), maxVerdictFileBytes)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		return VerdictFile{}, nil, true, fmt.Errorf("audit spool: %w", err)
	}
	if err := json.Unmarshal(raw, &verdict); err != nil {
		return VerdictFile{}, raw, true, fmt.Errorf("verdict file is not JSON: %w", err)
	}
	if roundKey(verdict.TaskID, verdict.PanelRound) != key {
		return VerdictFile{}, raw, true, errors.New("verdict file is named for another round than it carries")
	}
	return verdict, raw, true, nil
}

// EncodeAudit is the audit_b64 form of an audit row.
func EncodeAudit(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

// NewVerdictFile turns a diffusion panel member's decision into the verdict
// file this package already consumes, so a version 3 audit reaches the
// existing commit and reveal path rather than a second one. The
// verifier_value_root is filled in here and checked again by Validate: the
// member commits to it before it reveals, and a file that does not hash to it
// could never be opened.
func NewVerdictFile(chainID, taskID string, panelRound uint32, operator string, openingHash []byte, vote imgvid.Vote) (VerdictFile, error) {
	file := VerdictFile{
		Version: VerdictFileVersion, ChainID: chainID, TaskID: taskID, PanelRound: panelRound,
		VerifierOperator: operator, Vote: vote.Verdict.String(),
		// For commitment schema version 3 the proof hash is the opening hash.
		OpeningHash: hex.EncodeToString(openingHash), ProofHash: hex.EncodeToString(openingHash),
		CommitmentSchemaVersion: DiffusionCommitmentSchemaVersion,
		AbstainReason:           vote.AbstainReason,
	}
	// A member whose own machinery failed must not reveal at all: it stays out
	// of the round rather than voting either way about the Worker.
	if vote.Verdict == imgvid.VerifierFailed {
		return VerdictFile{}, errors.New("the member's own failure is not revealed: no verdict file is written for the round")
	}
	for _, position := range vote.Positions {
		file.Positions = append(file.Positions, PositionVerdict{Position: position.Position, Verdict: position.Verdict.String()})
	}
	verdict, err := file.ProofVerdict()
	if err != nil {
		return VerdictFile{}, err
	}
	rawTaskID, err := hex.DecodeString(taskID)
	if err != nil || len(rawTaskID) != 32 {
		return VerdictFile{}, fmt.Errorf("task_id is not 64 lowercase hex characters")
	}
	root, err := nodewire.ProofVerdictResultDigest(chainID, rawTaskID, panelRound, operator, verdict)
	if err != nil {
		return VerdictFile{}, err
	}
	file.VerifierValueRoot = hex.EncodeToString(root[:])
	if err := file.Validate(chainID, operator); err != nil {
		return VerdictFile{}, err
	}
	return file, nil
}

// DecodeAudit reads an audit_b64 back into the row it carries, for a reader
// that has the assignment file rather than the chain row it was made from.
func DecodeAudit(encoded string) (*taskv1.AnchorAuditState, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode audit_b64: %w", err)
	}
	var audit taskv1.AnchorAuditState
	if err := proto.Unmarshal(raw, &audit); err != nil {
		return nil, fmt.Errorf("decode the audit row: %w", err)
	}
	return &audit, nil
}
