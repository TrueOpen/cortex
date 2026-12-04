package nodewire

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/TrueOpen/cortex/internal/wirevectors"
)

// The vector published with the node's panel commit-reveal rule (interface
// contract 20.13a): chain trueopen-test-1, task 32x0x11, round 2, verifier
// address bytes 20x0x22, opening 32x0x33, proof 32x0x44, REJECT, positions
// (5, PASS), (9, REJECT).
func TestProofVerdictResultDigestMatchesTheNodeVector(t *testing.T) {
	verifier, err := CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	if err != nil {
		t.Fatal(err)
	}
	result := ProofVerdictResultV1{
		OpeningHash: bytes.Repeat([]byte{0x33}, 32), ProofHash: bytes.Repeat([]byte{0x44}, 32),
		Verdict:  AnchorVerdictReject,
		Verdicts: []PositionVerdictV1{{Position: 5, Verdict: AnchorVerdictPass}, {Position: 9, Verdict: AnchorVerdictReject}},
	}
	got, err := ProofVerdictResultDigest("trueopen-test-1", bytes.Repeat([]byte{0x11}, 32), 2, verifier, result)
	if err != nil {
		t.Fatal(err)
	}
	want, err := wirevectors.PanelRoundDigest("proof_verdict_result")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("verifier_value_root = %x, wire's vector is %s", got, want)
	}

	// Every hashed member moves the digest; the order of positions is hashed.
	for name, mutate := range map[string]func(*ProofVerdictResultV1){
		"verdict":  func(r *ProofVerdictResultV1) { r.Verdict = AnchorVerdictPass },
		"opening":  func(r *ProofVerdictResultV1) { r.OpeningHash = bytes.Repeat([]byte{0x34}, 32) },
		"proof":    func(r *ProofVerdictResultV1) { r.ProofHash = bytes.Repeat([]byte{0x45}, 32) },
		"position": func(r *ProofVerdictResultV1) { r.Verdicts[0].Position = 6 },
		"order":    func(r *ProofVerdictResultV1) { r.Verdicts[0], r.Verdicts[1] = r.Verdicts[1], r.Verdicts[0] },
		"dropped":  func(r *ProofVerdictResultV1) { r.Verdicts = r.Verdicts[:1] },
	} {
		changed := result
		changed.Verdicts = append([]PositionVerdictV1(nil), result.Verdicts...)
		mutate(&changed)
		other, err := ProofVerdictResultDigest("trueopen-test-1", bytes.Repeat([]byte{0x11}, 32), 2, verifier, changed)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other == got {
			t.Fatalf("%s does not move the digest", name)
		}
	}
	if other, _ := ProofVerdictResultDigest("trueopen-test-1", bytes.Repeat([]byte{0x11}, 32), 3, verifier, result); other == got {
		t.Fatal("the round does not move the digest")
	}
}

func TestProofVerdictResultDigestRefusesMalformedInput(t *testing.T) {
	verifier, _ := CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	good := ProofVerdictResultV1{OpeningHash: make([]byte, 32), ProofHash: make([]byte, 32), Verdict: AnchorVerdictUnavailable}
	task := bytes.Repeat([]byte{0x11}, 32)
	if _, err := ProofVerdictResultDigest("c", task, 2, verifier, good); err != nil {
		t.Fatalf("an UNAVAILABLE verdict without positions is a legal value: %v", err)
	}
	short := good
	short.OpeningHash = make([]byte, 31)
	for name, call := range map[string]func() error{
		"chain":    func() error { _, err := ProofVerdictResultDigest("", task, 2, verifier, good); return err },
		"task":     func() error { _, err := ProofVerdictResultDigest("c", task[:31], 2, verifier, good); return err },
		"verifier": func() error { _, err := ProofVerdictResultDigest("c", task, 2, "not-an-address", good); return err },
		"opening":  func() error { _, err := ProofVerdictResultDigest("c", task, 2, verifier, short); return err },
	} {
		if call() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// Commitment schema version 3 adds two reveals a version 1 or 2 audit never
// produces: a REJECT whose second position the member never reached, and an
// abstention, which appends the reason as a ninth preimage field. Both come
// from wire's own vectors, because the member commits to this digest before it
// reveals: a Cortex that hashed either differently would commit to a value the
// chain refuses to open, and the round would look like the operator's own miss.
func TestProofVerdictResultDigestMatchesTheVersion3Vectors(t *testing.T) {
	verifier, err := CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	if err != nil {
		t.Fatal(err)
	}
	task, opening := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x33}, 32)
	for _, c := range []struct {
		vector string
		result ProofVerdictResultV1
	}{
		{"proof_verdict_result_v3_reject_unjudged_position", ProofVerdictResultV1{
			OpeningHash: opening, ProofHash: opening, Verdict: AnchorVerdictReject,
			Verdicts: []PositionVerdictV1{
				{Position: 0x174577600d9bf64d, Verdict: AnchorVerdictReject},
				{Position: 0xfa0920fc525f5502, Verdict: AnchorVerdictNoVerdict},
			},
		}},
		{"proof_verdict_result_v3_abstain", ProofVerdictResultV1{
			OpeningHash: opening, ProofHash: opening, Verdict: AnchorVerdictNoVerdict,
			AbstainReason: AbstainReasonGatewayFile,
		}},
	} {
		t.Run(c.vector, func(t *testing.T) {
			got, err := ProofVerdictResultDigest("trueopen-test-1", task, 2, verifier, c.result)
			if err != nil {
				t.Fatal(err)
			}
			want, err := wirevectors.PrereleasePanelRoundDigest(c.vector)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got[:]) != want {
				t.Fatalf("verifier_value_root = %x, wire's vector is %s", got, want)
			}
		})
	}
}

// The reason is hashed, so it belongs to exactly the verdict that may carry
// one. A reason smuggled onto a PASS, or an abstention without one, would
// otherwise produce a digest the chain cannot reproduce.
func TestAbstainReasonBelongsToAnAbstention(t *testing.T) {
	verifier, _ := CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	task := bytes.Repeat([]byte{0x11}, 32)
	base := ProofVerdictResultV1{OpeningHash: make([]byte, 32), ProofHash: make([]byte, 32)}
	for name, result := range map[string]ProofVerdictResultV1{
		"abstention without a reason": withVerdict(base, AnchorVerdictNoVerdict, AbstainReasonUnspecified),
		"abstention with reason 4":    withVerdict(base, AnchorVerdictNoVerdict, 4),
		"pass with a reason":          withVerdict(base, AnchorVerdictPass, AbstainReasonGatewayFile),
		"reject with a reason":        withVerdict(base, AnchorVerdictReject, AbstainReasonEncodingEnv),
		"unavailable with a reason":   withVerdict(base, AnchorVerdictUnavailable, AbstainReasonRequestInvalid),
	} {
		if _, err := ProofVerdictResultDigest("c", task, 2, verifier, result); err == nil {
			t.Errorf("%s was hashed", name)
		}
	}
	// Each of the three reasons hashes to its own digest.
	seen := map[string]string{}
	for _, reason := range []uint32{AbstainReasonEncodingEnv, AbstainReasonGatewayFile, AbstainReasonRequestInvalid} {
		digest, err := ProofVerdictResultDigest("c", task, 2, verifier, withVerdict(base, AnchorVerdictNoVerdict, reason))
		if err != nil {
			t.Fatal(err)
		}
		if other, clash := seen[hex.EncodeToString(digest[:])]; clash {
			t.Fatalf("reason %d hashes like %s", reason, other)
		}
		seen[hex.EncodeToString(digest[:])] = string(rune('0' + reason))
	}
}

func withVerdict(base ProofVerdictResultV1, verdict, reason uint32) ProofVerdictResultV1 {
	base.Verdict, base.AbstainReason = verdict, reason
	return base
}
