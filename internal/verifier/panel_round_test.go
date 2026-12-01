package verifier

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/wirevectors"
)

type panelExits struct {
	commits     []txclient.SubmitVerifyCommitMessage
	results     []txclient.SubmitVerifyResultMessage
	relayErr    error
	relayed     int
	rejectedMsg string
}

func (x *panelExits) SubmitVerifyCommitDirect(_ context.Context, in DirectCommitInput) (SettlementObservation, error) {
	x.commits = append(x.commits, in.Message)
	if x.rejectedMsg != "" {
		return SettlementObservation{Submitted: true, Tx: txclient.Observation{Rejected: true, RejectReason: x.rejectedMsg}}, nil
	}
	return SettlementObservation{Submitted: true, Tx: txclient.Observation{Accepted: true}}, nil
}
func (x *panelExits) SubmitVerifyResultDirect(_ context.Context, in DirectResultInput) (SettlementObservation, error) {
	x.results = append(x.results, in.Message)
	return SettlementObservation{Submitted: true, Tx: txclient.Observation{Accepted: true}}, nil
}
func (x *panelExits) RelayVerifyCommit(context.Context, CommitRelayRequest) error {
	x.relayed++
	return x.relayErr
}
func (x *panelExits) RelayVerifyResult(context.Context, ResultRelayRequest) error {
	x.relayed++
	return x.relayErr
}

func panelVerifier(t *testing.T, mutate func(*Config)) (*Verifier, PanelRound, nodewire.ProofVerdictResultV1) {
	t.Helper()
	operator, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		VerifierAddress: operator, ChainID: "trueopen-test-1", SignerAddress: "trueopen1service", SignerKeyRef: "k",
		Signer: signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
			return append(bytes.Clone(req.Digest[:]), req.Digest[:]...), nil
		}),
		ServiceAuthorizationNonce: 9,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	round := PanelRound{
		TaskID: strings.Repeat("11", 32), VerifyRound: 2, TaskHash: bytes.Repeat([]byte{0x55}, 32),
		GenerationParamsDigest: bytes.Repeat([]byte{0x66}, 32), CommitDeadlineHeight: 150, VerifyDeadlineHeight: 160,
	}
	verdict := nodewire.ProofVerdictResultV1{
		OpeningHash: bytes.Repeat([]byte{0x33}, 32), ProofHash: bytes.Repeat([]byte{0x44}, 32), Verdict: nodewire.AnchorVerdictReject,
		Verdicts: []nodewire.PositionVerdictV1{{Position: 5, Verdict: nodewire.AnchorVerdictPass}, {Position: 9, Verdict: nodewire.AnchorVerdictReject}},
	}
	return New(cfg), round, verdict
}

// The value root a panel commit binds is the node's published vector, and the
// commit hash is the unchanged result commitment over it.
func TestPanelCommitmentBindsTheProofVerdict(t *testing.T) {
	v, round, verdict := panelVerifier(t, nil)
	salt := codec.Hash(bytes.Repeat([]byte{0x01}, 32))
	root, commit, err := v.PanelCommitment(round, verdict, salt)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(root[:]); got != "0a3d9ef67e6be4b621cc3d40980f0e4d4b3ad44e91a4c1243f5d5771d4db2817" {
		t.Fatalf("value root %s is not the node's vector", got)
	}
	want, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{
		ChainID: "trueopen-test-1", TaskID: bytes.Repeat([]byte{0x11}, 32), TaskHash: round.TaskHash, VerifyRound: 2,
		VerifierOperatorAddress: v.cfg.VerifierAddress, VerifierValueRoot: root[:], Salt: salt[:],
	})
	if err != nil || commit != want {
		t.Fatalf("commit hash %s, want %s (%v)", commit, want, err)
	}
	if _, _, err := v.PanelCommitment(round, verdict, codec.Hash{}); err == nil {
		t.Fatal("a zero salt was accepted")
	}
	round.VerifyRound = 1
	if _, _, err := v.PanelCommitment(round, verdict, salt); err == nil {
		t.Fatal("round 1 is not a panel round")
	}
}

func TestPanelResultOnlyOpensWhatWasCommitted(t *testing.T) {
	x := &panelExits{}
	v, round, verdict := panelVerifier(t, func(c *Config) { c.CommitSubmitter, c.ResultSubmitter = x, x })
	ctx := context.Background()
	salt, err := NewPanelSalt()
	if err != nil || salt.IsZero() {
		t.Fatalf("salt: %v", err)
	}
	_, commitHash, _ := v.PanelCommitment(round, verdict, salt)
	commit, err := v.SignPanelCommit(ctx, round, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	if commit.VerifyRound != 2 || commit.ExpiryHeight != 150 || commit.ServiceAuthorizationNonce != 9 || len(commit.ServiceSignature) != 64 {
		t.Fatalf("commit: %+v", commit)
	}
	if delivery, err := v.DeliverPanelCommit(ctx, round, commit); err != nil || !delivery.ChainAccepted || len(x.commits) != 1 {
		t.Fatalf("deliver commit: %+v %v", delivery, err)
	}

	// Another verdict, another salt, or no commit at all: refused before signing.
	other := verdict
	other.Verdict = nodewire.AnchorVerdictPass
	other.Verdicts = []nodewire.PositionVerdictV1{{Position: 5, Verdict: nodewire.AnchorVerdictPass}, {Position: 9, Verdict: nodewire.AnchorVerdictPass}}
	otherSalt, _ := NewPanelSalt()
	for name, call := range map[string]func() error{
		"another verdict": func() error { _, err := v.SignPanelResult(ctx, round, other, salt, commitHash); return err },
		"another salt":    func() error { _, err := v.SignPanelResult(ctx, round, verdict, otherSalt, commitHash); return err },
		"no commit":       func() error { _, err := v.SignPanelResult(ctx, round, verdict, salt, codec.Hash{}); return err },
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "nothing is revealed that was not committed") {
			t.Fatalf("%s: %v", name, err)
		}
	}

	receipt, err := v.SignPanelResult(ctx, round, verdict, salt, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ExpiryHeight != 160 || receipt.ProofVerdict == nil || !bytes.Equal(receipt.Salt, salt[:]) {
		t.Fatalf("receipt: %+v", receipt)
	}
	delivery, err := v.DeliverPanelResult(ctx, round, receipt)
	if err != nil || !delivery.ChainAccepted || len(x.results) != 1 {
		t.Fatalf("deliver result: %+v %v", delivery, err)
	}
	// The message the chain receives passes the transaction client's checks
	// and carries the verdict.
	payload, err := txclient.MarshalMessage(txclient.MsgSubmitVerifyResult, x.results[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := txclient.ValidateMessagePayload(txclient.MsgSubmitVerifyResult, payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"proof_verdict"`) || !strings.Contains(string(payload), `"ANCHOR_VERDICT_V1_REJECT"`) {
		t.Fatalf("payload: %s", payload)
	}
	// A receipt of this shape without a proof verdict is not a panel result.
	plain := receipt
	plain.ProofVerdict = nil
	if _, err := v.DeliverPanelResult(ctx, round, plain); err == nil {
		t.Fatal("a result without a proof verdict was delivered as a panel result")
	}
}

func TestPanelExitsAreTheLogprobExits(t *testing.T) {
	ctx := context.Background()
	// A relay that carries it: nothing is self-submitted.
	x := &panelExits{}
	v, round, verdict := panelVerifier(t, func(c *Config) {
		c.CommitRelay, c.ResultRelay, c.CommitSubmitter, c.ResultSubmitter = x, x, x, x
	})
	salt, _ := NewPanelSalt()
	_, commitHash, _ := v.PanelCommitment(round, verdict, salt)
	commit, _ := v.SignPanelCommit(ctx, round, commitHash)
	if delivery, err := v.DeliverPanelCommit(ctx, round, commit); err != nil || !delivery.Relayed || delivery.ChainAccepted || len(x.commits) != 0 {
		t.Fatalf("relayed commit: %+v %v", delivery, err)
	}
	// A relay that refuses for good: the node submits itself.
	x.relayErr = ErrCommitRelayNotOffered
	if delivery, err := v.DeliverPanelCommit(ctx, round, commit); err != nil || !delivery.SelfSubmitted || len(x.commits) != 1 {
		t.Fatalf("self-submitted commit: %+v %v", delivery, err)
	}
	// Once the chain confirmed it, the same Verifier does not send it again.
	if delivery, err := v.DeliverPanelCommit(ctx, round, commit); err != nil || !delivery.Duplicate || len(x.commits) != 1 {
		t.Fatalf("repeat of a confirmed commit: %+v %v", delivery, err)
	}
	// A relay that could not be reached: an error, and no self-submission.
	z := &panelExits{relayErr: errors.New("builder unreachable")}
	unreachable, round, verdict := panelVerifier(t, func(c *Config) { c.CommitRelay, c.CommitSubmitter = z, z })
	_, commitHash, _ = unreachable.PanelCommitment(round, verdict, salt)
	commit, _ = unreachable.SignPanelCommit(ctx, round, commitHash)
	if _, err := unreachable.DeliverPanelCommit(ctx, round, commit); err == nil || len(z.commits) != 0 {
		t.Fatalf("transient relay failure: %v, %d self-submissions", err, len(z.commits))
	}
	// No exit at all.
	bare, round, verdict := panelVerifier(t, nil)
	_, commitHash, _ = bare.PanelCommitment(round, verdict, salt)
	commit, _ = bare.SignPanelCommit(ctx, round, commitHash)
	if _, err := bare.DeliverPanelCommit(ctx, round, commit); !errors.Is(err, ErrCommitExitUnavailable) {
		t.Fatalf("commit with no exit: %v", err)
	}
	receipt, err := bare.SignPanelResult(ctx, round, verdict, salt, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.DeliverPanelResult(ctx, round, receipt); !errors.Is(err, ErrResultExitUnavailable) {
		t.Fatalf("result with no exit: %v", err)
	}
	// A commit the chain refuses is an error, not an accepted commit.
	y := &panelExits{rejectedMsg: "commit deadline has passed"}
	late, round, verdict := panelVerifier(t, func(c *Config) { c.CommitSubmitter = y })
	_, commitHash, _ = late.PanelCommitment(round, verdict, salt)
	commit, _ = late.SignPanelCommit(ctx, round, commitHash)
	if delivery, err := late.DeliverPanelCommit(ctx, round, commit); err == nil || delivery.ChainAccepted {
		t.Fatalf("refused commit: %+v %v", delivery, err)
	}
}

// The vectors published with the chain's panel round rule (interface contract
// 20.13a-V): commit hash, commit signing digest and result signing digest.
func TestPanelRoundMatchesThePublishedVectors(t *testing.T) {
	var digests []codec.Hash
	v, round, verdict := panelVerifier(t, func(c *Config) {
		c.ServiceAuthorizationNonce = 7
		c.Signer = signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
			digests = append(digests, req.Digest)
			return make([]byte, 64), nil
		})
	})
	if v.cfg.VerifierAddress != "trueopen1yg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zvdrad2" {
		t.Fatalf("verifier address %s", v.cfg.VerifierAddress)
	}
	round.CommitDeadlineHeight, round.VerifyDeadlineHeight = 1000, 1000
	var salt codec.Hash
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	_, commitHash, err := v.PanelCommitment(round, verdict, salt)
	if err != nil {
		t.Fatal(err)
	}
	published := func(name string) string {
		t.Helper()
		digest, err := wirevectors.PanelRoundDigest(name)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	if got := commitHash.String(); got != published("result_commitment") {
		t.Fatalf("commit hash %s", got)
	}
	ctx := context.Background()
	if _, err := v.SignPanelCommit(ctx, round, commitHash); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SignPanelResult(ctx, round, verdict, salt, commitHash); err != nil {
		t.Fatal(err)
	}
	if len(digests) != 2 ||
		digests[0].String() != published("commit_signing_digest") ||
		digests[1].String() != published("reveal_signing_digest") {
		t.Fatalf("signed digests %v", digests)
	}
}
