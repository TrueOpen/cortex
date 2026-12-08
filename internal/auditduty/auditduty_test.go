package auditduty

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/verifier"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

const (
	chainID = "trueopen-test-1"
	taskA   = "aa00000000000000000000000000000000000000000000000000000000000000"
	taskB   = "bb00000000000000000000000000000000000000000000000000000000000000"
	hashO   = "0100000000000000000000000000000000000000000000000000000000000000"
	hashP   = "0200000000000000000000000000000000000000000000000000000000000000"
)

func host(env map[string]string, files ...string) Host {
	set := map[string]bool{}
	for _, f := range files {
		set[f] = true
	}
	return Host{Env: func(k string) string { return env[k] }, Exists: func(p string) bool { return set[p] }}
}

func TestBlockProducerKeyMaterialIsRefused(t *testing.T) {
	for name, h := range map[string]Host{
		"well-known home":  host(map[string]string{"HOME": "/h/u"}, "/h/u/.node/config/priv_validator_key.json"),
		"DAEMON_HOME":      host(map[string]string{"DAEMON_HOME": "/d"}, "/d/config/priv_validator_key.json"),
		"NODE_HOME state":  host(map[string]string{"NODE_HOME": "/n"}, "/n/data/priv_validator_state.json"),
		"key env variable": host(map[string]string{"PRIV_VALIDATOR_KEY_FILE": "/somewhere/key.json"}),
	} {
		if err := RefuseIfBlockProducer(nil, h); err == nil || !strings.Contains(err.Error(), "block producer") {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
	if err := RefuseIfBlockProducer([]string{"/srv/n"}, host(nil, "/srv/n/priv_validator_key.json")); err == nil {
		t.Error("a configured node home with a key must be refused")
	}
	if err := RefuseIfBlockProducer([]string{"/srv/n"}, host(map[string]string{"HOME": "/h/u"}, "/h/u/.node/config/app.toml")); err != nil {
		t.Errorf("a plain full node's files are not key material: %v", err)
	}
}

func address(t testing.TB, b byte) string {
	t.Helper()
	a, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{b}, 20))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeChain is the chain as the Runner reads it: one audit row per task with
// one drawn round, at a height the test moves.
type fakeChain struct {
	t        testing.TB
	operator string
	height   uint64
	window   uint64 // reveal window
	rounds   []fakeRound
	final    map[string]bool
	err      error
	twice    bool // list every round twice
	// commits holds the commit rows the chain serves, by round key and member;
	// commitErr answers every commit read, as a chain that cannot.
	commits   map[string]map[string]uint64
	commitErr error
	// later, when set, are the heights the next height reads return, one per
	// read, before height again: a chain that moves during one poll.
	later []uint64
	// audits overrides the audit row AnchorAudit serves for a task.
	audits map[string]*taskv1.AnchorAuditState
}

type fakeRound struct {
	task       string
	round      uint32
	kind       uint32
	assigned   uint64
	deadline   uint64
	positions  []uint64
	otherVotes []string // operators with a revealed verdict
	ownVote    bool
	closed     uint64 // the chain closed the round at this height
}

func (c *fakeChain) audit(r fakeRound) []byte {
	state := &taskv1.AnchorPanelRoundState{
		PanelRound: r.round, Kind: taskv1.AnchorPanelRoundKindV1(r.kind), AssignmentHeight: r.assigned, VoteDeadlineHeight: r.deadline,
		Members: []string{c.operator, address(c.t, 0x51), address(c.t, 0x52)}, ClosedHeight: r.closed,
	}
	for _, other := range r.otherVotes {
		state.Votes = append(state.Votes, &taskv1.AnchorPanelVoteState{VerifierOperatorAddress: other, Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS})
	}
	if r.ownVote {
		state.Votes = append(state.Votes, &taskv1.AnchorPanelVoteState{VerifierOperatorAddress: c.operator})
	}
	raw, err := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId: unhex(c.t, r.task), OpeningHash: unhex(c.t, hashO), WorkerProofHash: unhex(c.t, hashP),
		Positions: r.positions, PanelRounds: []*taskv1.AnchorPanelRoundState{state},
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return raw
}

func (c *fakeChain) PanelAssignments(context.Context, string) ([]chainclient.PanelAssignment, error) {
	if c.err != nil {
		return nil, c.err
	}
	var out []chainclient.PanelAssignment
	for _, r := range c.rounds {
		row := chainclient.PanelAssignment{TaskID: r.task, PanelRound: r.round, Kind: r.kind, AssignmentHeight: r.assigned,
			VoteDeadlineHeight: r.deadline, Audit: c.audit(r)}
		out = append(out, row)
		if c.twice {
			out = append(out, row)
		}
	}
	return out, nil
}
func (c *fakeChain) CommittedHeight(context.Context) (uint64, error) {
	if len(c.later) > 0 {
		h := c.later[0]
		c.later = c.later[1:]
		return h, nil
	}
	return c.height, nil
}
func (c *fakeChain) PanelRevealWindow(context.Context, string) (uint64, error) { return c.window, nil }
func (c *fakeChain) TaskReceiptFacts(_ context.Context, taskID string) (chainclient.TaskReceiptFactsAnswer, error) {
	return chainclient.TaskReceiptFactsAnswer{TaskID: taskID, TaskReceiptFactsSnapshot: chainclient.TaskReceiptFactsSnapshot{
		AcceptedTaskHash: bytes.Repeat([]byte{0x55}, 32), GenerationParamsDigest: bytes.Repeat([]byte{0x66}, 32),
		ProfileExecutionSnapshotHash: bytes.Repeat([]byte{0x77}, 32),
	}}, nil
}
func (c *fakeChain) VerifyCommit(_ context.Context, taskID string, round uint32, member string) (chainclient.VerifyCommitSnapshot, error) {
	if c.commitErr != nil {
		return chainclient.VerifyCommitSnapshot{}, c.commitErr
	}
	height, ok := c.commits[roundKey(taskID, round)][member]
	if !ok {
		return chainclient.VerifyCommitSnapshot{}, chainclient.ErrNotFound
	}
	return chainclient.VerifyCommitSnapshot{VerifierOperatorAddress: member, VerifyRound: round, CommitHeight: height}, nil
}

// commitAt records a member's commit row at a height.
func (c *fakeChain) commitAt(task string, round uint32, member string, height uint64) {
	if c.commits == nil {
		c.commits = map[string]map[string]uint64{}
	}
	key := roundKey(task, round)
	if c.commits[key] == nil {
		c.commits[key] = map[string]uint64{}
	}
	c.commits[key][member] = height
}

func (c *fakeChain) AnchorAudit(_ context.Context, taskID string) (*taskv1.AnchorAuditState, error) {
	if c.final[taskID] {
		return &taskv1.AnchorAuditState{ResultHeight: 1}, nil
	}
	if audit, ok := c.audits[taskID]; ok {
		if audit == nil {
			return nil, chainclient.ErrNotFound
		}
		return audit, nil
	}
	return &taskv1.AnchorAuditState{}, nil
}

// exits records what the Verifier's two exits were handed.
type exits struct {
	commitCalls int
	resultCalls int
	commits     []txclient.SubmitVerifyCommitMessage
	results     []txclient.SubmitVerifyResultMessage
	commitErr   error
	resultErr   error
	relay       bool // deliver through the Builder relay instead of a transaction
	relayed     []nodewire.VerifyCommitV1
	relayedR    []nodewire.ResultReceiptV3
}

func (x *exits) SubmitVerifyCommitDirect(_ context.Context, in verifier.DirectCommitInput) (verifier.SettlementObservation, error) {
	x.commitCalls++
	if x.commitErr != nil {
		return verifier.SettlementObservation{}, x.commitErr
	}
	if _, err := txclient.MarshalMessage(txclient.MsgSubmitVerifyCommit, in.Message); err != nil {
		return verifier.SettlementObservation{}, err
	}
	x.commits = append(x.commits, in.Message)
	return verifier.SettlementObservation{Submitted: true, Tx: txclient.Observation{Accepted: true, TxHash: "C"}}, nil
}
func (x *exits) SubmitVerifyResultDirect(_ context.Context, in verifier.DirectResultInput) (verifier.SettlementObservation, error) {
	x.resultCalls++
	if x.resultErr != nil {
		return verifier.SettlementObservation{}, x.resultErr
	}
	if _, err := txclient.MarshalMessage(txclient.MsgSubmitVerifyResult, in.Message); err != nil {
		return verifier.SettlementObservation{}, err
	}
	x.results = append(x.results, in.Message)
	return verifier.SettlementObservation{Submitted: true, Tx: txclient.Observation{Accepted: true, TxHash: "R"}}, nil
}
func (x *exits) RelayVerifyCommit(_ context.Context, req verifier.CommitRelayRequest) error {
	x.relayed = append(x.relayed, req.Commit)
	return nil
}
func (x *exits) RelayVerifyResult(_ context.Context, req verifier.ResultRelayRequest) error {
	x.relayedR = append(x.relayedR, req.Receipt)
	return nil
}

// sign is a stand-in service key: a 64-byte value that is a function of the
// digest, so a signature can be checked against the digest it was made over.
func sign(digest codec.Hash) []byte {
	a := sha256.Sum256(append([]byte("sig-a"), digest[:]...))
	b := sha256.Sum256(append([]byte("sig-b"), digest[:]...))
	return append(a[:], b[:]...)
}

type rig struct {
	t        *testing.T
	dir      string
	operator string
	chain    *fakeChain
	exits    *exits
	nonce    uint64
	clock    time.Time
	runner   *Runner
}

func newRig(t *testing.T) *rig {
	t.Helper()
	operator := address(t, 0x22)
	g := &rig{t: t, dir: t.TempDir(), operator: operator, exits: &exits{}, nonce: 7, clock: time.Unix(1_000_000, 0)}
	g.chain = &fakeChain{t: t, operator: operator, height: 100, window: 10, final: map[string]bool{}}
	g.start()
	return g
}

// start builds a Runner on the rig's spool, as a restarted node would.
func (g *rig) start() {
	g.t.Helper()
	spool, err := OpenSpool(g.dir)
	if err != nil {
		g.t.Fatal(err)
	}
	r, err := NewRunner(Config{ChainID: chainID, Operator: g.operator, Chain: g.chain, Spool: spool,
		PollEvery: time.Second,
		Verifier: func(context.Context) (*verifier.Verifier, uint64, error) {
			cfg := verifier.Config{
				VerifierAddress: g.operator, ChainID: chainID, SignerAddress: "trueopen1service", SignerKeyRef: "k",
				Signer: signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
					return sign(req.Digest), nil
				}),
				ServiceAuthorizationNonce: g.nonce,
			}
			if g.exits.relay {
				cfg.CommitRelay, cfg.ResultRelay = g.exits, g.exits
			} else {
				cfg.CommitSubmitter, cfg.ResultSubmitter = g.exits, g.exits
			}
			return verifier.New(cfg), g.nonce, nil
		}})
	if err != nil {
		g.t.Fatal(err)
	}
	r.now = func() time.Time { return g.clock }
	g.runner = r
}

func (g *rig) step() {
	g.t.Helper()
	if err := g.runner.Step(context.Background()); err != nil {
		g.t.Fatalf("step: %v", err)
	}
}

// round adds a drawn round: assigned at 100, last height 160, so with the
// reveal window of 10 the commit deadline is 150.
func (g *rig) round(task string, round uint32) {
	g.chain.rounds = append(g.chain.rounds, fakeRound{task: task, round: round, kind: 1, assigned: 100, deadline: 160, positions: []uint64{5, 9}})
}

func (g *rig) verdict(task string, round uint32, vote string) VerdictFile {
	g.t.Helper()
	v := VerdictFile{Version: 2, ChainID: chainID, TaskID: task, PanelRound: round, VerifierOperator: g.operator,
		Vote: vote, OpeningHash: hashO, ProofHash: hashP, Positions: []PositionVerdict{}}
	switch vote {
	case VotePass:
		v.Positions = []PositionVerdict{{5, VotePass}, {9, VotePass}}
	case VoteReject:
		v.Positions = []PositionVerdict{{5, VotePass}, {9, VoteReject}}
	}
	return g.root(v)
}

// root fills in the value root of a verdict file's content.
func (g *rig) root(v VerdictFile) VerdictFile {
	g.t.Helper()
	pv, err := v.ProofVerdict()
	if err != nil {
		g.t.Fatal(err)
	}
	root, err := nodewire.ProofVerdictResultDigest(v.ChainID, unhex(g.t, v.TaskID), v.PanelRound, v.VerifierOperator, pv)
	if err != nil {
		g.t.Fatal(err)
	}
	v.VerifierValueRoot = hex.EncodeToString(root[:])
	return v
}

func (g *rig) write(v VerdictFile) {
	g.t.Helper()
	body, _ := json.Marshal(v)
	path := filepath.Join(g.dir, "votes", roundKey(v.TaskID, v.PanelRound)+".json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) state(task string, round uint32) RoundState {
	s, _ := g.runner.Recorded(task, round)
	return s
}

func (g *rig) event(kind chainclient.KeeperEventType, task string, round uint32, attrs map[string]string) {
	g.t.Helper()
	if attrs == nil {
		attrs = map[string]string{}
	}
	attrs["verify_round"] = fmt.Sprint(round)
	if err := g.runner.ObserveEvent(context.Background(), chainclient.KeeperEvent{Type: kind, TaskID: task, Verifier: attrs["verifier"], Attributes: attrs}); err != nil {
		g.t.Fatal(err)
	}
}

// checkCommit checks a sent commit against the ledger's salt and the verdict.
func (g *rig) checkCommit(msg txclient.SubmitVerifyCommitMessage, v VerdictFile, deadline uint64) codec.Hash {
	g.t.Helper()
	pv, _ := v.ProofVerdict()
	root, _ := nodewire.ProofVerdictResultDigest(chainID, unhex(g.t, v.TaskID), v.PanelRound, g.operator, pv)
	salt := g.salt(v.TaskID, v.PanelRound)
	want, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{
		ChainID: chainID, TaskID: unhex(g.t, v.TaskID), TaskHash: bytes.Repeat([]byte{0x55}, 32), VerifyRound: v.PanelRound,
		VerifierOperatorAddress: g.operator, VerifierValueRoot: root[:], Salt: salt,
	})
	if err != nil {
		g.t.Fatal(err)
	}
	c := msg.Commit
	if c.CommitHash.Hex() != want.String() {
		g.t.Fatalf("commit_hash %s is not the result commitment of the verdict and the stored salt %s", c.CommitHash.Hex(), want)
	}
	if uint32(c.VerifyRound) != v.PanelRound || c.TaskID.Hex() != v.TaskID || c.VerifierOperatorAddress != g.operator ||
		uint64(c.ExpiryHeight) != deadline || uint64(c.ServiceAuthorizationNonce) != g.nonce || c.ChainID != chainID || c.SchemaVersion != 1 {
		g.t.Fatalf("commit body: %+v", c)
	}
	digest, err := nodewire.VerifyCommitSigningDigest(nodewire.VerifyCommitV1{
		SchemaVersion: 1, ChainID: chainID, TaskID: unhex(g.t, v.TaskID), VerifyRound: v.PanelRound, VerifierOperatorAddress: g.operator,
		ServiceAuthorizationNonce: g.nonce, CommitHash: want[:], ExpiryHeight: deadline,
	})
	if err != nil {
		g.t.Fatal(err)
	}
	if c.ServiceSignature.Hex() != hex.EncodeToString(sign(digest)) {
		g.t.Fatal("the commit is not signed over the commit signing digest")
	}
	if msg.SubmitterAddress != "trueopen1service" {
		g.t.Fatalf("submitter %q is not the service address", msg.SubmitterAddress)
	}
	return want
}

func (g *rig) salt(task string, round uint32) []byte {
	g.t.Helper()
	body, err := os.ReadFile(filepath.Join(g.dir, "ledger.json"))
	if err != nil {
		g.t.Fatal(err)
	}
	var l ledger
	if err := json.Unmarshal(body, &l); err != nil {
		g.t.Fatal(err)
	}
	e := l.Rounds[roundKey(task, round)]
	if e == nil || len(e.Salt) != 64 {
		g.t.Fatalf("no salt on disk for %s round %d", task, round)
	}
	return unhex(g.t, e.Salt)
}

// checkResult checks a sent result: it reveals exactly the verdict file and
// opens the commit.
func (g *rig) checkResult(msg txclient.SubmitVerifyResultMessage, v VerdictFile, commit codec.Hash, lastHeight uint64) {
	g.t.Helper()
	r := msg.Receipt
	if r.ProofVerdict == nil {
		g.t.Fatal("the result carries no proof verdict")
	}
	names := map[string]string{VotePass: txclient.AnchorVerdictPass, VoteReject: txclient.AnchorVerdictReject, VoteUnavailable: txclient.AnchorVerdictUnavailable}
	if r.ProofVerdict.Verdict != names[v.Vote] || r.ProofVerdict.OpeningHash.Hex() != hashO || r.ProofVerdict.ProofHash.Hex() != hashP ||
		len(r.ProofVerdict.Verdicts) != len(v.Positions) {
		g.t.Fatalf("revealed verdict %+v is not the file's %+v", r.ProofVerdict, v)
	}
	for i, p := range v.Positions {
		if uint64(r.ProofVerdict.Verdicts[i].Position) != p.Position || r.ProofVerdict.Verdicts[i].Verdict != names[p.Verdict] {
			g.t.Fatalf("position %d: %+v", i, r.ProofVerdict.Verdicts[i])
		}
	}
	if r.VerifierValueRoot.Hex() != v.VerifierValueRoot {
		g.t.Fatal("verifier_value_root is not the verdict file's")
	}
	opened, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{
		ChainID: chainID, TaskID: unhex(g.t, v.TaskID), TaskHash: bytes.Repeat([]byte{0x55}, 32), VerifyRound: v.PanelRound,
		VerifierOperatorAddress: g.operator, VerifierValueRoot: unhex(g.t, r.VerifierValueRoot.Hex()), Salt: unhex(g.t, r.Salt.Hex()),
	})
	if err != nil || opened != commit {
		g.t.Fatalf("the result does not open the commit: %v %s != %s", err, opened, commit)
	}
	zero := strings.Repeat("00", 32)
	if r.MetricRoot.Hex() != zero || r.AggregateProofHash.Hex() != zero || r.VerifierEvidenceBundleHash.Hex() != zero ||
		r.VerifierEvidenceKeyCommitment.Hex() != zero || r.MetricLeafCount != 0 || r.VerifierEvidenceManifestSizeBytes != 0 ||
		r.MetricSummary != (txclient.MetricSummaryMessage{}) {
		g.t.Fatalf("the logprob fields are not empty: %+v", r)
	}
	if uint32(r.VerifyRound) != v.PanelRound || uint64(r.ExpiryHeight) != lastHeight || r.SchemaVersion != 3 ||
		r.GenerationParamsDigest.Hex() != strings.Repeat("66", 32) || uint64(r.ServiceAuthorizationNonce) != g.nonce {
		g.t.Fatalf("result body: %+v", r)
	}
	digest, err := nodewire.ResultReceiptSigningDigest(nodewire.ResultReceiptV3{
		SchemaVersion: 3, ChainID: chainID, TaskID: unhex(g.t, v.TaskID), VerifyRound: v.PanelRound, VerifierOperatorAddress: g.operator,
		ServiceAuthorizationNonce: g.nonce, GenerationParamsDigest: bytes.Repeat([]byte{0x66}, 32),
		MetricRoot: make([]byte, 32), AggregateProofHash: make([]byte, 32), VerifierEvidenceBundleHash: make([]byte, 32),
		VerifierEvidenceKeyCommitment: make([]byte, 32), Salt: unhex(g.t, r.Salt.Hex()), ExpiryHeight: lastHeight,
		VerifierValueRoot: unhex(g.t, v.VerifierValueRoot),
	})
	if err != nil {
		g.t.Fatal(err)
	}
	if r.ServiceSignature.Hex() != hex.EncodeToString(sign(digest)) {
		g.t.Fatal("the result is not signed over the unchanged result signing digest")
	}
}

func TestVerdictFileValidation(t *testing.T) {
	g := newRig(t)
	good := g.verdict(taskA, 2, VoteReject)
	if err := good.Validate(chainID, g.operator); err != nil {
		t.Fatalf("good file: %v", err)
	}
	if err := good.MatchesAudit(unhex(t, hashO), unhex(t, hashP), []uint64{5, 9}); err != nil {
		t.Fatalf("good file against its audit: %v", err)
	}
	unavailable := g.verdict(taskA, 2, VoteUnavailable)
	if err := unavailable.Validate(chainID, g.operator); err != nil {
		t.Fatalf("UNAVAILABLE: %v", err)
	}
	if err := unavailable.MatchesAudit(unhex(t, hashO), unhex(t, hashP), []uint64{5, 9}); err != nil {
		t.Fatalf("UNAVAILABLE against its audit: %v", err)
	}
	for name, mutate := range map[string]func(*VerdictFile){
		"version 1":           func(v *VerdictFile) { v.Version = 1 },
		"other chain":         func(v *VerdictFile) { v.ChainID = "other" },
		"other Verifier":      func(v *VerdictFile) { v.VerifierOperator = address(t, 0x51) },
		"round 1":             func(v *VerdictFile) { v.PanelRound = 1 },
		"unknown vote":        func(v *VerdictFile) { v.Vote = "NO_VERDICT" },
		"pass with a reject":  func(v *VerdictFile) { v.Vote = VotePass },
		"no positions":        func(v *VerdictFile) { v.Positions = nil },
		"no opening hash":     func(v *VerdictFile) { v.OpeningHash = "" },
		"position not judged": func(v *VerdictFile) { v.Positions[0].Verdict = VoteUnavailable },
	} {
		bad := good
		bad.Positions = append([]PositionVerdict(nil), good.Positions...)
		mutate(&bad)
		if bad.Vote == "NO_VERDICT" || bad.OpeningHash == "" || bad.Positions == nil || bad.Positions[0].Verdict == VoteUnavailable {
			// content that cannot be hashed at all
		} else if name != "other chain" && name != "other Verifier" && name != "round 1" && name != "version 1" {
			bad = g.root(bad)
		}
		if err := bad.Validate(chainID, g.operator); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A file whose content was changed after its root was computed.
	tampered := good
	tampered.Positions = []PositionVerdict{{5, VoteReject}, {9, VoteReject}}
	if err := tampered.Validate(chainID, g.operator); err == nil || !strings.Contains(err.Error(), "does not hash") {
		t.Errorf("a file that does not hash to its own root: %v", err)
	}
	// A consistent file about another opening, or other positions, than the chain's.
	for name, err := range map[string]error{
		"opening":   good.MatchesAudit(unhex(t, hashP), unhex(t, hashP), []uint64{5, 9}),
		"proof":     good.MatchesAudit(unhex(t, hashO), unhex(t, hashO), []uint64{5, 9}),
		"positions": good.MatchesAudit(unhex(t, hashO), unhex(t, hashP), []uint64{5, 10}),
		"count":     good.MatchesAudit(unhex(t, hashO), unhex(t, hashP), []uint64{5, 9, 11}),
		"order":     good.MatchesAudit(unhex(t, hashO), unhex(t, hashP), []uint64{9, 5}),
	} {
		if err == nil {
			t.Errorf("%s: a verdict that the chain would refuse was accepted", name)
		}
	}
}

func TestCommitBeforeTheDeadlineThenRevealInTheRevealPhase(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.step()
	if _, err := os.Stat(filepath.Join(g.dir, "assignments", taskA+"-2.json")); err != nil {
		t.Fatalf("assignment file: %v", err)
	}
	g.chain.height = 120
	g.step()
	if len(g.exits.commits) != 0 {
		t.Fatal("a commit was sent without a verdict file")
	}
	v := g.verdict(taskA, 2, VoteReject)
	g.write(v)
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatalf("commits sent: %d", len(g.exits.commits))
	}
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	// Still in the commit phase: nothing is revealed, however often it polls.
	g.chain.height = 149
	g.step()
	g.step()
	if len(g.exits.results) != 0 || len(g.exits.commits) != 1 {
		t.Fatalf("commit phase: %d commits, %d results", len(g.exits.commits), len(g.exits.results))
	}
	// The last member committed: the chain opens the reveal phase early.
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskA, 2, map[string]string{"reveal_deadline_height": "159"})
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatalf("results sent: %d", len(g.exits.results))
	}
	g.checkResult(g.exits.results[0], v, commit, 160)
	g.step()
	g.step()
	if len(g.exits.results) != 1 || len(g.exits.commits) != 1 {
		t.Fatal("a commit or a result was sent twice")
	}
	if s := g.state(taskA, 2); !s.CommitAccepted || !s.RevealAccepted || s.Vote != VoteReject || s.Closed != "" {
		t.Fatalf("state: %+v", s)
	}
}

func TestRevealAfterTheCommitDeadlineWithoutAnEvent(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VotePass)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	g.chain.height = 150
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("revealed at the commit deadline itself, before the reveal phase")
	}
	g.chain.height = 151
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatal("not revealed after the commit deadline")
	}
	g.checkResult(g.exits.results[0], v, commit, 160)
}

func TestRevealOnceAnotherMembersResultIsOnChain(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	g.chain.rounds[0].otherVotes = []string{address(t, 0x51)}
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatal("another member's result shows the reveal phase is open")
	}
}

func TestARestartBetweenCommitAndRevealStillReveals(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VoteReject)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	salt := g.salt(taskA, 2)

	g.start() // the node restarts; the program's file is gone too
	if err := os.Remove(filepath.Join(g.dir, "votes", taskA+"-2.json")); err != nil {
		t.Fatal(err)
	}
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatal("the commit was sent again after a restart")
	}
	g.chain.height = 151
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatal("no result after the restart")
	}
	g.checkResult(g.exits.results[0], v, commit, 160)
	if !bytes.Equal(unhex(t, g.exits.results[0].Receipt.Salt.Hex()), salt) {
		t.Fatal("the result does not carry the salt stored before the commit")
	}
}

func TestTheSaltIsOnDiskBeforeTheCommitLeaves(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VotePass)
	g.write(v)
	g.exits.commitErr = errors.New("node unreachable")
	if err := g.runner.Step(context.Background()); err == nil {
		t.Fatal("a failed send is reported")
	}
	salt := g.salt(taskA, 2) // stored although nothing was accepted
	// The node dies and comes back: the same commit, byte for byte, is sent.
	g.exits.commitErr = nil
	g.start()
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatalf("commits: %d", len(g.exits.commits))
	}
	g.checkCommit(g.exits.commits[0], v, 150)
	if !bytes.Equal(g.salt(taskA, 2), salt) {
		t.Fatal("a second salt was drawn for the same round")
	}
}

func TestNoVerdictFileMeansNothingIsSent(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	for _, h := range []uint64{100, 149, 150, 151, 160} {
		g.chain.height = h
		g.step()
	}
	if len(g.exits.commits)+len(g.exits.results) != 0 {
		t.Fatal("something was sent without a verdict file")
	}
	if s := g.state(taskA, 2); s.Closed != closedNoVerdict || s.Vote != "" {
		t.Fatalf("state: %+v", s)
	}
	// A file that turns up now changes nothing.
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	if len(g.exits.commits)+len(g.exits.results) != 0 {
		t.Fatal("a verdict file after the round was given up was used")
	}
}

func TestAVerdictFileAfterTheCommitDeadlineIsNotUsed(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.chain.height = 150
	g.step() // at the deadline: still open
	g.chain.height = 151
	g.write(g.verdict(taskA, 2, VotePass)) // first seen one block late
	g.step()
	g.chain.height = 155
	g.step()
	if len(g.exits.commits)+len(g.exits.results) != 0 {
		t.Fatal("a late verdict file was committed or revealed")
	}
	if s := g.state(taskA, 2); s.Closed != closedLateVerdict {
		t.Fatalf("state: %+v", s)
	}
}

func TestAVerdictFileAtTheCommitDeadlineIsStillCommitted(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.chain.height = 150
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatal("the commit deadline is the last height a commit is accepted at")
	}
}

func TestDuplicateAssignmentsCommitOnce(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.chain.twice = true
	g.write(g.verdict(taskA, 2, VotePass))
	for i := 0; i < 4; i++ {
		g.step()
	}
	g.chain.height = 151
	for i := 0; i < 4; i++ {
		g.step()
	}
	if len(g.exits.commits) != 1 || len(g.exits.results) != 1 {
		t.Fatalf("%d commits and %d results for one round", len(g.exits.commits), len(g.exits.results))
	}
}

func TestTheFirstVerdictIsFinal(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	first := g.verdict(taskA, 2, VotePass)
	g.write(first)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], first, 150)
	g.write(g.verdict(taskA, 2, VoteReject)) // the program changes its mind
	g.step()
	g.chain.height = 151
	g.step()
	if len(g.exits.commits) != 1 || len(g.exits.results) != 1 {
		t.Fatalf("%d commits and %d results", len(g.exits.commits), len(g.exits.results))
	}
	g.checkResult(g.exits.results[0], first, commit, 160) // what was committed is what is revealed
}

func TestRefusedVerdictFilesAreNeverCommitted(t *testing.T) {
	for name, make := range map[string]func(g *rig) VerdictFile{
		"another Verifier's": func(g *rig) VerdictFile {
			v := g.verdict(taskA, 2, VotePass)
			v.VerifierOperator = address(g.t, 0x51)
			return g.root(v)
		},
		"another chain's": func(g *rig) VerdictFile { v := g.verdict(taskA, 2, VotePass); v.ChainID = "other"; return g.root(v) },
		"wrong root":      func(g *rig) VerdictFile { v := g.verdict(taskA, 2, VotePass); v.VerifierValueRoot = hashO; return v },
		"version 1":       func(g *rig) VerdictFile { v := g.verdict(taskA, 2, VotePass); v.Version = 1; return v },
		"other positions": func(g *rig) VerdictFile {
			v := g.verdict(taskA, 2, VotePass)
			v.Positions = []PositionVerdict{{5, VotePass}, {10, VotePass}}
			return g.root(v)
		},
		"another opening": func(g *rig) VerdictFile { v := g.verdict(taskA, 2, VotePass); v.OpeningHash = hashP; return g.root(v) },
	} {
		g := newRig(t)
		g.round(taskA, 2)
		g.write(make(g))
		g.step()
		g.chain.height = 151
		g.step()
		if len(g.exits.commits)+len(g.exits.results) != 0 {
			t.Errorf("%s verdict file was sent", name)
		}
	}
	// A file named for another round than it carries, and a file for a round
	// this node was never assigned.
	g := newRig(t)
	g.round(taskA, 2)
	body, _ := json.Marshal(g.verdict(taskB, 2, VotePass))
	os.WriteFile(filepath.Join(g.dir, "votes", taskA+"-2.json"), body, 0o600)
	g.write(g.verdict(taskB, 3, VotePass))
	g.step()
	if len(g.exits.commits) != 0 {
		t.Error("a misnamed or unassigned verdict file was committed")
	}
}

func TestAnUnavailableVerdictIsCommittedAndRevealedAsWritten(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VoteUnavailable)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	g.chain.height = 151
	g.step()
	g.checkResult(g.exits.results[0], v, commit, 160)
}

func TestTheChallengeRoundRunsTheSameWay(t *testing.T) {
	g := newRig(t)
	// Round 3 of the task, kind REAUDIT: the challenge of the published verdict.
	g.chain.rounds = append(g.chain.rounds, fakeRound{task: taskB, round: 3, kind: 3, assigned: 300, deadline: 360, positions: []uint64{5, 9}})
	g.chain.height = 300
	g.step()
	var file AssignmentFile
	body, err := os.ReadFile(filepath.Join(g.dir, "assignments", taskB+"-3.json"))
	if err != nil || json.Unmarshal(body, &file) != nil || file.PanelRound != 3 || file.Kind != 3 {
		t.Fatalf("challenge round assignment: %v %+v", err, file)
	}
	g.chain.height = 310
	g.step()
	if len(g.exits.commits) != 0 {
		t.Fatal("sent without a verdict file")
	}
	v := g.verdict(taskB, 3, VoteReject)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 350)
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("revealed in the commit phase")
	}
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskB, 3, map[string]string{"reveal_deadline_height": "330"})
	g.step()
	g.checkResult(g.exits.results[0], v, commit, 360)

	// A challenge round without a verdict file: nothing, as in any round.
	g2 := newRig(t)
	g2.chain.rounds = append(g2.chain.rounds, fakeRound{task: taskB, round: 3, kind: 3, assigned: 300, deadline: 360, positions: []uint64{5, 9}})
	g2.chain.height = 361
	g2.step()
	if len(g2.exits.commits)+len(g2.exits.results) != 0 {
		t.Fatal("a challenge round without a verdict file sent something")
	}
}

func TestARefusedSendIsNotRepeatedAtEveryPoll(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	calls := 0
	g.exits.commitErr = errors.New("rejected on chain")
	for i := 0; i < 5; i++ {
		if err := g.runner.Step(context.Background()); err != nil {
			calls++
		}
	}
	if calls != 1 {
		t.Fatalf("a failing commit was attempted %d times within its back-off", calls)
	}
	g.exits.commitErr = nil
	g.clock = g.clock.Add(2 * time.Second)
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatal("the commit is sent again once the back-off is over")
	}
}

func TestACommitThatMissesItsDeadlineEndsTheRound(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.exits.commitErr = errors.New("node unreachable")
	_ = g.runner.Step(context.Background())
	g.exits.commitErr = nil
	g.chain.height = 151
	g.clock = g.clock.Add(time.Hour)
	g.step()
	g.step()
	if len(g.exits.commits)+len(g.exits.results) != 0 {
		t.Fatal("a commit after the commit deadline, or a result without an accepted commit, was sent")
	}
	if s := g.state(taskA, 2); s.Closed != closedCommitMissed {
		t.Fatalf("state: %+v", s)
	}
}

func TestARelayedCommitIsConfirmedByTheChainsEvent(t *testing.T) {
	g := newRig(t)
	g.exits.relay = true
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VotePass)
	g.write(v)
	g.step()
	if len(g.exits.relayed) != 1 {
		t.Fatalf("relayed commits: %d", len(g.exits.relayed))
	}
	if s := g.state(taskA, 2); !s.CommitSent || s.CommitAccepted {
		t.Fatalf("a relay's acceptance is not the chain's: %+v", s)
	}
	g.step() // within the recheck time: not handed to the relay again
	if len(g.exits.relayed) != 1 {
		t.Fatal("the commit was relayed again at the next poll")
	}
	// Another Verifier's commit does not confirm this node's.
	g.event(chainclient.KeeperEventCommitAccepted, taskA, 2, map[string]string{"verifier": address(t, 0x51)})
	if s := g.state(taskA, 2); s.CommitAccepted {
		t.Fatal("another member's commit confirmed this node's")
	}
	g.event(chainclient.KeeperEventCommitAccepted, taskA, 2, map[string]string{"verifier": g.operator})
	if s := g.state(taskA, 2); !s.CommitAccepted {
		t.Fatal("the chain's event did not confirm the commit")
	}
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskA, 2, nil)
	g.step()
	if len(g.exits.relayedR) != 1 || g.exits.relayedR[0].ProofVerdict == nil || !bytes.Equal(g.exits.relayedR[0].Salt, g.salt(taskA, 2)) {
		t.Fatalf("relayed results: %+v", g.exits.relayedR)
	}
	// The result is on chain once the audit row lists this node's vote.
	g.chain.rounds[0].ownVote = true
	g.clock = g.clock.Add(time.Minute)
	g.step()
	if s := g.state(taskA, 2); !s.RevealAccepted || len(g.exits.relayedR) != 1 {
		t.Fatalf("state %+v, relayed results %d", s, len(g.exits.relayedR))
	}
}

func TestEventsOfRoundsWithoutAVerdictChangeNothing(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.step()
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskA, 2, nil)
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskB, 2, nil)
	g.event(chainclient.KeeperEventRevealPhaseStarted, taskA, 1, nil) // a task's own verification round
	g.step()
	if len(g.exits.commits)+len(g.exits.results) != 0 {
		t.Fatal("an event made the node send something")
	}
}

func TestSpoolFilesStayUntilTheAuditIsFinal(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	g.chain.rounds = nil // the round closed; the audit is in its publication window
	g.step()
	for _, sub := range []string{"assignments", "votes"} {
		if _, err := os.Stat(filepath.Join(g.dir, sub, taskA+"-2.json")); err != nil {
			t.Fatalf("%s file removed before the audit is final: %v", sub, err)
		}
	}
	g.chain.final[taskA] = true
	g.step()
	for _, sub := range []string{"assignments", "votes"} {
		if _, err := os.Stat(filepath.Join(g.dir, sub, taskA+"-2.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s file kept after the audit is final: %v", sub, err)
		}
	}
	if s := g.state(taskA, 2); s.Vote != VotePass {
		t.Fatal("the ledger keeps the round")
	}
}

func TestAChainWithoutPanelsLeavesTheSpoolAlone(t *testing.T) {
	g := newRig(t)
	g.chain.err = chainclient.ErrQueryUnsupported
	g.step()
	g.step()
	if entries, _ := os.ReadDir(filepath.Join(g.dir, "assignments")); len(entries) != 0 {
		t.Fatal("assignments written for a chain without panels")
	}
}

func TestAnUnreadableLedgerStopsTheNode(t *testing.T) {
	dir := t.TempDir()
	spool, _ := OpenSpool(dir)
	os.WriteFile(filepath.Join(dir, "ledger.json"), []byte("{not json"), 0o600)
	_, err := NewRunner(Config{ChainID: chainID, Operator: "op", Chain: &fakeChain{}, Spool: spool,
		Verifier: func(context.Context) (*verifier.Verifier, uint64, error) { return nil, 0, nil }})
	if err == nil {
		t.Fatal("a ledger that cannot be read holds salts of committed rounds; it must not be replaced silently")
	}
}

// A version 3 audit reveals two shapes no earlier audit has: an abstention,
// which counts toward no side and names whose problem it was, and a REJECT
// decided before the replay, whose positions are both unjudged. Cortex refuses
// a verdict file it cannot turn into a reveal, so each has to be accepted here
// or the operator's round is lost as its own miss.
func TestVersion3VerdictShapes(t *testing.T) {
	const chainID, taskID = "trueopen-test-1", "11111111111111111111111111111111111111111111111111111111111111aa"
	operator := testOperator(t)
	positions := []uint64{0x174577600d9bf64d, 0xfa0920fc525f5502}
	base := VerdictFile{
		Version: VerdictFileVersion, ChainID: chainID, TaskID: taskID, PanelRound: 2,
		VerifierOperator: operator, OpeningHash: strings.Repeat("33", 32), ProofHash: strings.Repeat("33", 32),
		CommitmentSchemaVersion: DiffusionCommitmentSchemaVersion,
	}
	reject := base
	reject.Vote = VoteReject
	reject.Positions = []PositionVerdict{
		{Position: positions[0], Verdict: VoteNoVerdict}, {Position: positions[1], Verdict: VoteNoVerdict},
	}
	abstain := base
	abstain.Vote, abstain.AbstainReason = VoteNoVerdict, "GATEWAY_FILE"

	for name, file := range map[string]VerdictFile{"reject with both positions unjudged": reject, "abstention": abstain} {
		signed := sealVerdict(t, file)
		if err := signed.Validate(chainID, operator); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		opening, _ := hex.DecodeString(signed.OpeningHash)
		if err := signed.MatchesAudit(opening, opening, positions); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		verdict, err := signed.ProofVerdict()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if verdict.Verdict != nodewire.AnchorVerdictReject && verdict.Verdict != nodewire.AnchorVerdictNoVerdict {
			t.Errorf("%s: verdict = %d", name, verdict.Verdict)
		}
	}
	if got, _ := sealVerdict(t, abstain).ProofVerdict(); got.AbstainReason != nodewire.AbstainReasonGatewayFile {
		t.Errorf("abstain reason = %d, want %d", got.AbstainReason, nodewire.AbstainReasonGatewayFile)
	}

	// None of these shapes may pass: each would commit this node to a reveal
	// the chain refuses, or invent an abstention on an audit that has none.
	for name, mutate := range map[string]func(*VerdictFile){
		"abstention on a version 2 audit": func(v *VerdictFile) { *v = abstain; v.CommitmentSchemaVersion = 0 },
		"abstention without a reason":     func(v *VerdictFile) { *v = abstain; v.AbstainReason = "" },
		"abstention with an unknown reason": func(v *VerdictFile) {
			*v = abstain
			v.AbstainReason = "BUILDER_SLOW"
		},
		"abstention that judges positions": func(v *VerdictFile) { *v = abstain; v.Positions = reject.Positions },
		"unjudged position on a version 2 audit": func(v *VerdictFile) {
			*v = reject
			v.CommitmentSchemaVersion = 0
		},
		"reason on a REJECT":             func(v *VerdictFile) { *v = reject; v.AbstainReason = "GATEWAY_FILE" },
		"PASS with an unjudged position": func(v *VerdictFile) { *v = reject; v.Vote = VotePass },
		"unknown commitment version":     func(v *VerdictFile) { *v = abstain; v.CommitmentSchemaVersion = 4 },
	} {
		var bad VerdictFile
		mutate(&bad)
		if err := sealVerdict(t, bad).Validate(chainID, operator); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// sealVerdict fills in the verifier_value_root the file must hash to, the way
// the Verifier program does, so that Validate checks the shape rather than a
// stale digest. A file whose shape cannot be hashed is returned unsealed and
// Validate refuses it for that reason.
func sealVerdict(t *testing.T, file VerdictFile) VerdictFile {
	t.Helper()
	verdict, err := file.ProofVerdict()
	if err != nil {
		return file
	}
	taskID, err := hex.DecodeString(file.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := nodewire.ProofVerdictResultDigest(file.ChainID, taskID, file.PanelRound, file.VerifierOperator, verdict)
	if err != nil {
		return file
	}
	file.VerifierValueRoot = hex.EncodeToString(root[:])
	return file
}

func testOperator(t *testing.T) string {
	t.Helper()
	operator, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	if err != nil {
		t.Fatal(err)
	}
	return operator
}

// The diffusion member's decision has to reach the existing commit and reveal
// path: Cortex runs the checker itself for a version 3 audit, so it is the
// Verifier program, and a decision it cannot turn into a verdict file is a
// round lost as this operator's own miss.
func TestNewVerdictFileFromAPanelDecision(t *testing.T) {
	const chainID, taskID = "trueopen-test-1", "11111111111111111111111111111111111111111111111111111111111111aa"
	operator := testOperator(t)
	opening := bytes.Repeat([]byte{0x33}, 32)
	positions := []imgvid.PositionVerdict{
		{Position: 0x174577600d9bf64d, Verdict: imgvid.Passed},
		{Position: 0xfa0920fc525f5502, Verdict: imgvid.NoConsensus},
	}
	for name, c := range map[string]struct {
		vote       imgvid.Vote
		wantVote   string
		wantReason string
	}{
		"pass": {
			imgvid.Vote{Verdict: imgvid.Passed, Positions: []imgvid.PositionVerdict{
				{Position: 5, Verdict: imgvid.Passed}, {Position: 9, Verdict: imgvid.Passed}}},
			VotePass, "",
		},
		"reject with an unjudged position": {
			imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: positions}, VoteReject, "",
		},
		"the opening was not available": {
			imgvid.Vote{Verdict: imgvid.OpeningUnavailable}, VoteUnavailable, "",
		},
		"abstention": {
			imgvid.Vote{Verdict: imgvid.NoConsensus, AbstainReason: "GATEWAY_FILE"}, VoteNoVerdict, "GATEWAY_FILE",
		},
	} {
		t.Run(name, func(t *testing.T) {
			file, err := NewVerdictFile(chainID, taskID, 2, operator, opening, c.vote)
			if err != nil {
				t.Fatal(err)
			}
			if file.Vote != c.wantVote || file.AbstainReason != c.wantReason {
				t.Fatalf("vote = %q/%q, want %q/%q", file.Vote, file.AbstainReason, c.wantVote, c.wantReason)
			}
			// Version 3 reveals the opening hash as the proof hash.
			if file.ProofHash != file.OpeningHash || file.CommitmentSchemaVersion != DiffusionCommitmentSchemaVersion {
				t.Fatalf("file = %+v", file)
			}
			// The file has to survive the same reading the spool gives it.
			if err := file.Validate(chainID, operator); err != nil {
				t.Fatalf("the file this node wrote is one it would refuse: %v", err)
			}
			if len(file.Positions) != 0 {
				if err := file.MatchesAudit(opening, opening, []uint64{file.Positions[0].Position, file.Positions[1].Position}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}

	// A member whose own machinery failed stays out of the round: it must not
	// write a verdict file at all, because every value it could write is a
	// claim about the Worker it cannot back.
	if _, err := NewVerdictFile(chainID, taskID, 2, operator, opening, imgvid.Vote{Verdict: imgvid.VerifierFailed}); err == nil {
		t.Error("the member's own failure was turned into a vote")
	}
}
