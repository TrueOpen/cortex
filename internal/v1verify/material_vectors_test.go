package v1verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// materialVectorFile is task/v1_material_text_evidence_v1.json: the
// material checks (C4 §1.4 items 2 and 4) a Verifier and the holding Task
// Builder must answer alike on a text bundle (package C round 1, 问题 18).
type materialVectorFile struct {
	Schema string           `json:"schema"`
	Notes  []string         `json:"notes"`
	Cases  []materialVector `json:"cases"`
}

type materialVector struct {
	Name              string             `json:"name"`
	ChainID           string             `json:"chain_id"`
	TaskID            string             `json:"task_id_hex"`
	AcceptedTaskHash  string             `json:"accepted_task_hash_hex"`
	AcceptedInputHash string             `json:"accepted_input_hash_hex"`
	TaskType          int32              `json:"task_type"`
	Receipt           materialVectorRcpt `json:"receipt"`
	Files             []materialFile     `json:"files"`
	// Passed is true when every check passes; otherwise FailedItem is the
	// C4 §1.4 item (auditmaterial.Item*) that fails first.
	Passed     bool   `json:"passed"`
	FailedItem uint32 `json:"failed_item,omitempty"`
}

type materialVectorRcpt struct {
	WinnerWorker           string `json:"winner_worker"`
	GenerationParamsDigest string `json:"generation_params_digest_hex"`
	OutputHash             string `json:"output_hash_hex"`
	OutputSizeBytes        uint64 `json:"output_size_bytes"`
	OutputLeafCount        uint64 `json:"output_leaf_count"`
	GeneratedTokenCount    uint64 `json:"generated_token_count"`
	TokenCommitment        string `json:"worker_token_opening_hex"`
	ValueCommitment        string `json:"worker_value_opening_hex"`
}

type materialFile struct {
	Name string `json:"name"`
	Data string `json:"data_hex"`
}

func (v materialVector) facts(t *testing.T) (Facts, [32]byte, auditmaterial.Bundle) {
	t.Helper()
	d := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		return b
	}
	var id [32]byte
	copy(id[:], d(v.TaskID))
	r := &taskv1.InferReceiptState{WinnerWorker: v.Receipt.WinnerWorker, GenerationParamsDigest: d(v.Receipt.GenerationParamsDigest),
		OutputHash: d(v.Receipt.OutputHash), OutputSizeBytes: v.Receipt.OutputSizeBytes, OutputLeafCount: v.Receipt.OutputLeafCount,
		GeneratedTokenCount: v.Receipt.GeneratedTokenCount, RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{
			{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING, EvidenceHashOrRoot: d(v.Receipt.TokenCommitment)},
			{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING, EvidenceHashOrRoot: d(v.Receipt.ValueCommitment)}}}
	f := Facts{TaskType: sharedv1.TaskType(v.TaskType), AcceptedTaskHash: d(v.AcceptedTaskHash), AcceptedInputHash: d(v.AcceptedInputHash),
		Receipt: r}
	var b auditmaterial.Bundle
	for _, file := range v.Files {
		b.Files = append(b.Files, auditmaterial.File{Name: file.Name, Data: d(file.Data)})
	}
	return f, id, b
}

// outcome is the first failing item of checkContents (0 when it passes).
func (v materialVector) outcome(t *testing.T) (bool, uint32) {
	f, id, b := v.facts(t)
	err := checkContents(v.ChainID, id, b, f)
	if err == nil {
		return true, 0
	}
	var c *CheckError
	if !errors.As(err, &c) {
		t.Fatalf("%s: not a material check failure: %v", v.Name, err)
	}
	return false, c.Item
}

// Round 1 问题 18: the shared vectors of the text material checks.
func TestTextMaterialCheckVectors(t *testing.T) {
	raw, err := wirevectors.V1PCFile("task/v1_material_text_evidence_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file materialVectorFile
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Cases) < 5 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Cases {
		passed, item := v.outcome(t)
		if passed != v.Passed || item != v.FailedItem {
			t.Fatalf("%s: passed=%v item=%d, vector passed=%v item=%d", v.Name, passed, item, v.Passed, v.FailedItem)
		}
	}
}

// TestGenerateTextMaterialCheckVectors writes the vector file when
// V1PC_MATERIAL_VECTORS names the output path.
func TestGenerateTextMaterialCheckVectors(t *testing.T) {
	out := os.Getenv("V1PC_MATERIAL_VECTORS")
	if out == "" {
		t.Skip("set V1PC_MATERIAL_VECTORS to write the vectors")
	}
	honest := honestTextVector(t)
	cases := []materialVector{honest}
	mutate := func(name string, fn func(v *materialVector)) {
		v := honest
		v.Name = name
		v.Files = append([]materialFile(nil), honest.Files...)
		fn(&v)
		v.Passed, v.FailedItem = v.outcome(t)
		cases = append(cases, v)
	}
	setFile := func(v *materialVector, name string, data []byte) {
		for i := range v.Files {
			if v.Files[i].Name == name {
				v.Files[i].Data = hex.EncodeToString(data)
			}
		}
	}
	file := func(name string) []byte {
		for _, f := range honest.Files {
			if f.Name == name {
				b, _ := hex.DecodeString(f.Data)
				return b
			}
		}
		t.Fatalf("no %s", name)
		return nil
	}
	mutate("input_differs_from_the_order", func(v *materialVector) { setFile(v, auditmaterial.InputName, []byte("another input")) })
	mutate("generated_token_id_changed", func(v *materialVector) {
		ids, _ := nodewire.EncodeTokenIDs([]uint32{11, 12, 99})
		setFile(v, "evidence-token-generated_token_ids", ids)
	})
	mutate("input_token_id_changed", func(v *materialVector) {
		ids, _ := nodewire.EncodeTokenIDs([]uint32{1, 2, 4})
		setFile(v, "evidence-token-input_token_ids", ids)
	})
	mutate("generation_params_changed", func(v *materialVector) {
		p := bytes.Clone(file("evidence-token-generation_params"))
		p[len(p)-1] ^= 1
		setFile(v, "evidence-token-generation_params", p)
	})
	mutate("worker_value_changed", func(v *materialVector) {
		w := bytes.Clone(file("evidence-value-worker_values"))
		w[len(w)-1] ^= 1
		setFile(v, "evidence-value-worker_values", w)
	})
	mutate("token_commitment_of_another_task", func(v *materialVector) { v.Receipt.TokenCommitment = hex.EncodeToString(bytes.Repeat([]byte{3}, 32)) })
	mutate("token_manifest_missing", func(v *materialVector) {
		var kept []materialFile
		for _, f := range v.Files {
			if f.Name != "evidence-token.manifest" {
				kept = append(kept, f)
			}
		}
		v.Files = kept
	})
	for _, c := range cases[1:] {
		if c.Passed {
			t.Fatalf("%s passes", c.Name)
		}
	}
	doc := materialVectorFile{Schema: "trueopen-v1-material-text-evidence-vectors-v1", Notes: []string{
		"C4 §1.4 checks of a text audit bundle that a Verifier and the holding Task Builder must answer alike: item 2 (input.bin equals the accepted input) and item 4 (the token and value evidence recompute to the receipt's WORKER_TOKEN_OPENING and WORKER_VALUE_OPENING commitments). passed=false names the first failing item.",
		"Files are the unpacked bundle (auditmaterial.Pack/Unpack); the envelope (item 1) is not part of these vectors. finish_reason is not on chain: the token commitment matches under any successful finish reason.",
		"Generated by the cortex test TestGenerateTextMaterialCheckVectors (package C round 1, 问题 18).",
	}, Cases: cases}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func honestTextVector(t *testing.T) materialVector {
	t.Helper()
	chain := testChain
	taskID := sha256.Sum256([]byte("material vector task"))
	taskHash := sha256.Sum256([]byte("material vector accepted task"))
	worker := addr(t, 0xC1)
	input := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
	inputHash := sha256.Sum256(input)
	params := []byte(`{"generation_params":{"max_output_tokens":16},"model_id":"m","profile_version":1}`)
	gpDigest := nodewire.GenerationParamsDigest(params)
	inputIDs, generated := []uint32{1, 2, 3}, []uint32{11, 12, 13}
	inRaw, _ := nodewire.EncodeTokenIDs(inputIDs)
	genRaw, _ := nodewire.EncodeTokenIDs(generated)
	binding := nodewire.WorkerValueBindingV1{ChainID: chain, TaskID: taskID[:], AcceptedTaskHash: taskHash[:], WorkerOperatorAddress: worker, RequiredTopK: 2}
	var values []nodewire.PositionValueV1
	for i, id := range generated {
		values = append(values, nodewire.PositionValueV1{Position: uint32(i), TokenID: id, LogprobFP1e6: -100000 * int64(i+1), Rank: 1, Finite: true,
			TopK: []nodewire.TopKEntryV1{{TokenID: id, LogprobFP1e6: -100000 * int64(i+1)}, {TokenID: id + 100, LogprobFP1e6: -900000 * int64(i+1)}}})
	}
	valRaw, err := nodewire.EncodeWorkerValues(binding, values)
	if err != nil {
		t.Fatal(err)
	}
	schema := hex.EncodeToString(bytes.Repeat([]byte{0x5c}, 32))
	manifest := func(kind string, ids []string, arts map[string][]byte) []byte {
		m := evidencebundle.Manifest{ChainID: chain, EvidenceKind: kind, EvidenceSchemaHash: schema, Version: 1, ProducerKind: "WORKER",
			ProducerOperator: worker, TaskHash: hex.EncodeToString(taskHash[:]), TaskID: hex.EncodeToString(taskID[:]), VerifyRound: 1}
		for _, id := range ids {
			m.Artifacts = append(m.Artifacts, evidencebundle.NewArtifact(id, arts[id]))
		}
		raw, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	tokenArts := map[string][]byte{"generated_token_ids": genRaw, "generation_params": params, "input_token_ids": inRaw}
	output := []byte("streamed text")
	outputHash := sha256.Sum256([]byte("stream root"))
	r := &taskv1.InferReceiptState{WinnerWorker: worker, GenerationParamsDigest: gpDigest[:], OutputHash: outputHash[:],
		OutputSizeBytes: uint64(len(output)), OutputLeafCount: 1, GeneratedTokenCount: uint64(len(generated))}
	inHash, _ := nodewire.InputTokenIDsHash(inputIDs)
	genHash, _ := nodewire.GeneratedTokenIDsHash(generated)
	schemaBytes, _ := hex.DecodeString(schema)
	tokenDigest, _, err := nodewire.WorkerTokenCommitment(nodewire.WorkerTokenCommitmentV1{
		SchemaVersion: nodewire.WorkerTokenCommitmentSchemaVersionV1, ChainID: chain, TaskID: taskID[:], AcceptedTaskHash: taskHash[:],
		WorkerOperatorAddress: worker, GenerationParamsDigest: gpDigest[:], EvidenceSchemaHash: schemaBytes,
		OutputHash: r.OutputHash, OutputSizeBytes: r.OutputSizeBytes, OutputLeafCount: r.OutputLeafCount, GeneratedTokenCount: r.GeneratedTokenCount,
		InputTokenIDsHash: inHash[:], GeneratedTokenIDsHash: genHash[:], InputTokenIDsSizeBytes: uint64(len(inRaw)),
		GeneratedTokenIDsSizeBytes: uint64(len(genRaw)), FinishReason: nodewire.SuccessfulFinishReasonsV1()[0]})
	if err != nil {
		t.Fatal(err)
	}
	root, err := nodewire.WorkerValueRoot(binding, values)
	if err != nil {
		t.Fatal(err)
	}
	valueDigest, _, err := nodewire.WorkerValueCommitmentV3Digest(nodewire.WorkerValueCommitmentV3{
		SchemaVersion: nodewire.WorkerValueCommitmentSchemaVersionV3, ChainID: chain, TaskID: taskID[:], AcceptedTaskHash: taskHash[:],
		WorkerOperatorAddress: worker, EvidenceSchemaHash: schemaBytes, WorkerValueRoot: root[:], WorkerValuesEncodedSizeBytes: uint64(len(valRaw))})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		auditmaterial.InputName:              input,
		auditmaterial.OutputName:             output,
		"evidence-token.manifest":            manifest(evidencebundle.KindWorkerTokenOpening, []string{"generated_token_ids", "generation_params", "input_token_ids"}, tokenArts),
		"evidence-token-generated_token_ids": genRaw,
		"evidence-token-generation_params":   params,
		"evidence-token-input_token_ids":     inRaw,
		"evidence-value.manifest":            manifest(evidencebundle.KindWorkerValueOpening, []string{"worker_values"}, map[string][]byte{"worker_values": valRaw}),
		"evidence-value-worker_values":       valRaw,
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	v := materialVector{Name: "honest", ChainID: chain, TaskID: hex.EncodeToString(taskID[:]), AcceptedTaskHash: hex.EncodeToString(taskHash[:]),
		AcceptedInputHash: hex.EncodeToString(inputHash[:]), TaskType: int32(sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION),
		Receipt: materialVectorRcpt{WinnerWorker: worker, GenerationParamsDigest: hex.EncodeToString(gpDigest[:]), OutputHash: hex.EncodeToString(outputHash[:]),
			OutputSizeBytes: r.OutputSizeBytes, OutputLeafCount: r.OutputLeafCount, GeneratedTokenCount: r.GeneratedTokenCount,
			TokenCommitment: hex.EncodeToString(tokenDigest[:]), ValueCommitment: hex.EncodeToString(valueDigest[:])}}
	for _, n := range names {
		v.Files = append(v.Files, materialFile{Name: n, Data: hex.EncodeToString(files[n])})
	}
	if passed, item := v.outcome(t); !passed {
		t.Fatalf("the honest vector fails item %d", item)
	}
	v.Passed = true
	return v
}
