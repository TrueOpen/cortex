package nodewire_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/wirevectors"
)

type v1RevealVector struct {
	Name                    string   `json:"name"`
	ChainID                 string   `json:"chain_id"`
	TaskIDHex               string   `json:"task_id_hex"`
	VerifyRound             uint32   `json:"verify_round"`
	VerifierOperatorAddress string   `json:"verifier_operator_address"`
	MetricSummaryHashHex    string   `json:"metric_summary_hash_hex"`
	PrimaryMetrics          []uint32 `json:"primary_metrics"`
	IsolatedPositionBreach  bool     `json:"isolated_position_breach"`
	BillingCheckVerdict     uint32   `json:"billing_check_verdict"`
	VerifiedBillingUnits    uint64   `json:"verified_billing_units"`
	ValueRootHex            string   `json:"verifier_value_root_hex"`
	MetricSummary           struct {
		FiniteCount          uint32  `json:"finite_count"`
		MissingComparedCount uint32  `json:"missing_compared_count"`
		MeanAbs              uint32  `json:"mean_abs_logprob_diff_fp_1e6"`
		P95                  uint32  `json:"abs_logprob_diff_p95_fp_1e6"`
		P99                  uint32  `json:"abs_logprob_diff_p99_fp_1e6"`
		RankRate             uint32  `json:"rank_delta_nonzero_rate_fp_1e6"`
		TopkJaccard          *uint32 `json:"topk_jaccard_mean_fp_1e6"`
		UnionJS              *uint32 `json:"union_js_p99_fp_1e6"`
		ComparedTopk         uint32  `json:"compared_topk_count"`
		ComparedRank         uint32  `json:"compared_rank_count"`
	} `json:"metric_summary"`
	Receipt struct {
		ServiceAuthorizationNonce uint64 `json:"service_authorization_nonce"`
		GenerationParamsDigestHex string `json:"generation_params_digest_hex"`
		MetricRootHex             string `json:"metric_root_hex"`
		AggregateProofHashHex     string `json:"aggregate_proof_hash_hex"`
		EvidenceBundleHashHex     string `json:"verifier_evidence_bundle_hash_hex"`
		EvidenceManifestSize      uint64 `json:"verifier_evidence_manifest_size_bytes"`
		SaltHex                   string `json:"salt_hex"`
		ExpiryHeight              uint64 `json:"expiry_height"`
		MetricLeafCount           uint32 `json:"metric_leaf_count"`
		EvidenceKeyCommitmentHex  string `json:"verifier_evidence_key_commitment_hex"`
		AcceptedTaskHashHex       string `json:"accepted_task_hash_hex"`
		SigningDigestHex          string `json:"signing_digest_hex"`
		CommitHashHex             string `json:"commit_hash_hex"`
		SchemaV3SigningDigestHex  string `json:"schema_v3_signing_digest_hex"`
	} `json:"receipt"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The Task Keeper computed these (node x/task/types); Cortex must frame the
// V1 panel value root, the schema 4 signing digest and the commitment the same.
func TestV1PanelRevealMatchesTheKeeperVectors(t *testing.T) {
	raw, err := wirevectors.V1PCFile("task/v1_panel_reveal_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []v1RevealVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 5 {
		t.Fatalf("%d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		s := v.MetricSummary
		summary := nodewire.MetricSummaryV1{FiniteCount: s.FiniteCount, MissingComparedCount: s.MissingComparedCount,
			MeanAbsLogprobDiffFP1e6: s.MeanAbs, AbsLogprobDiffP95FP1e6: s.P95, AbsLogprobDiffP99FP1e6: s.P99,
			RankDeltaNonzeroRateFP1e6: s.RankRate, ComparedTopkCount: s.ComparedTopk, ComparedRankCount: s.ComparedRank}
		if s.TopkJaccard != nil {
			summary.TopkJaccardMeanFP1e6 = nodewire.PresentUint32(*s.TopkJaccard)
		}
		if s.UnionJS != nil {
			summary.UnionJSP99FP1e6 = nodewire.PresentUint32(*s.UnionJS)
		}
		if h, err := nodewire.MetricSummaryHash(summary); err != nil || hex.EncodeToString(h[:]) != v.MetricSummaryHashHex {
			t.Fatalf("%s: summary hash %x %v", v.Name, h, err)
		}
		taskID := mustHex(t, v.TaskIDHex)
		root, err := nodewire.V1PanelValueRoot(nodewire.V1PanelResult{ChainID: v.ChainID, TaskID: taskID, VerifyRound: v.VerifyRound,
			VerifierOperatorAddress: v.VerifierOperatorAddress, MetricSummary: summary, PrimaryMetrics: v.PrimaryMetrics,
			IsolatedPositionBreach: v.IsolatedPositionBreach, BillingCheckVerdict: v.BillingCheckVerdict, VerifiedBillingUnits: v.VerifiedBillingUnits})
		if err != nil || hex.EncodeToString(root[:]) != v.ValueRootHex {
			t.Fatalf("%s: value root %x %v, vector %s", v.Name, root, err, v.ValueRootHex)
		}
		r := v.Receipt
		receipt := nodewire.ResultReceiptV3{SchemaVersion: 4, ChainID: v.ChainID, TaskID: taskID, VerifyRound: v.VerifyRound,
			VerifierOperatorAddress: v.VerifierOperatorAddress, ServiceAuthorizationNonce: r.ServiceAuthorizationNonce,
			GenerationParamsDigest: mustHex(t, r.GenerationParamsDigestHex), MetricRoot: mustHex(t, r.MetricRootHex), MetricSummary: summary,
			AggregateProofHash: mustHex(t, r.AggregateProofHashHex), VerifierEvidenceBundleHash: mustHex(t, r.EvidenceBundleHashHex),
			VerifierEvidenceManifestSizeBytes: r.EvidenceManifestSize, Salt: mustHex(t, r.SaltHex), ExpiryHeight: r.ExpiryHeight,
			VerifierValueRoot: root[:], MetricLeafCount: r.MetricLeafCount, VerifierEvidenceKeyCommitment: mustHex(t, r.EvidenceKeyCommitmentHex),
			BillingCheckVerdict: v.BillingCheckVerdict, VerifiedBillingUnits: v.VerifiedBillingUnits,
			V1PrimaryMetrics: v.PrimaryMetrics, V1IsolatedPositionBreach: v.IsolatedPositionBreach}
		digest, err := nodewire.ResultReceiptSigningDigest(receipt)
		if err != nil || hex.EncodeToString(digest[:]) != r.SigningDigestHex {
			t.Fatalf("%s: schema 4 digest %x %v, vector %s", v.Name, digest, err, r.SigningDigestHex)
		}
		if hex.EncodeToString(digest[:]) == r.SchemaV3SigningDigestHex {
			t.Fatalf("%s: schema 4 must frame fields 21 and 22", v.Name)
		}
		commit, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{ChainID: v.ChainID, TaskID: taskID,
			TaskHash: mustHex(t, r.AcceptedTaskHashHex), VerifyRound: v.VerifyRound, VerifierOperatorAddress: v.VerifierOperatorAddress,
			VerifierValueRoot: root[:], Salt: receipt.Salt})
		if err != nil || hex.EncodeToString(commit[:]) != r.CommitHashHex {
			t.Fatalf("%s: commit %x %v", v.Name, commit, err)
		}
		// A root that does not bind the carried result is refused before signing.
		tampered := receipt
		tampered.VerifiedBillingUnits++
		if _, err := nodewire.ResultReceiptSigningDigest(tampered); err == nil {
			t.Fatalf("%s: a receipt whose root does not bind its billing units was framed", v.Name)
		}
		// Schema 3 never carries the V1 fields.
		v3 := receipt
		v3.SchemaVersion = 3
		if _, err := nodewire.ResultReceiptSigningDigest(v3); err == nil {
			t.Fatalf("%s: schema 3 receipt with billing fields framed", v.Name)
		}
	}
}
