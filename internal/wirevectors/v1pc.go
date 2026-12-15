package wirevectors

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
)

// V1PCWireBranch names the unreleased wire branch the V1 Verifier vectors
// (off-chain wiring package C) were copied from; they move into File when wire
// tags a release that carries them.
const V1PCWireBranch = "feat/v1-PC-verifier"

//go:embed testdata/candidate-v1-pc
var v1pc embed.FS

// v1pcSums are the SHA-256 of each file as the branch's testdata/v1/manifest.json
// records them.
var v1pcSums = map[string]string{
	"task/v1_panel_result_v1.json":           "69941437239f800ea38f44c84c13e2157ac783c4ba79f6e50c6a3b266b762cbf",
	"task/v1_panel_reveal_v1.json":           "da6a2c14d4717655804651bdad5d4f17ec8ab85b87dde9d24dc3dab52b3f20ba",
	"task/v1_verifier_billing_v1.json":       "3cfb258d3a15a5ba5abeeda3fa076da3084542724ea4a6c3c53b94ca59eda024",
	"task/v1_step_sample_positions_v1.json":  "62e93b55a089b553c5ddb78b9ebcde94481959979336f3aee7ddb9017b2c5951",
	"task/v1_material_text_evidence_v1.json": "d1a9705d1751477b3f65e0bb54e65d545ee9a5dc301de4a91039384d98954d94",
	"task/v1_chat_template_render_v1.json":   "c47351a245c44a58cec61b2c3130c73f4fd7265e50c404a932798b68395b7af2",
	// I7: V1 logprob judge (anomaly budget, V1 panel summary, verdicts).
	"task/v1_logprob_judge_v1.json": "f1190ff73b2b30a3e6e7f5522ec3a6001d4975d6f9f44767e42655274c84fe10",
}

// V1PCFile returns exact V1 Verifier fixture bytes after checking them
// against the pinned checksum.
func V1PCFile(path string) ([]byte, error) {
	want, ok := v1pcSums[path]
	if !ok {
		return nil, fmt.Errorf("wire %s fixture %s is not registered", V1PCWireBranch, path)
	}
	data, err := v1pc.ReadFile("testdata/candidate-v1-pc/" + path)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("wire %s fixture %s hash mismatch", V1PCWireBranch, path)
	}
	return data, nil
}
