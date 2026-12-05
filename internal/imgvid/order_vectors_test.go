package imgvid

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/wirevectors"
)

// anchor_diffusion_v1.json is wire's own vector file for the diffusion step sampling contract. Driving the parser,
// the registry reader, the request assembly and the file path from it is what makes this implementation
// interoperable rather than merely self-consistent: a Worker and its Verifiers that disagree anywhere here would
// disagree about what the order asked for.
const diffusionVectorPath = "task/anchor_diffusion_v1.json"

type diffusionVectors struct {
	RegistryFileUTF8  string `json:"registry_file_utf8"`
	RegistrySHA256Hex string `json:"registry_sha256_hex"`
	ModelIDs          []struct {
		Entry                string `json:"entry"`
		EnvClassID           string `json:"env_class_id"`
		ModelIDHex           string `json:"model_id_hex"`
		CheckerCanonicalUTF8 string `json:"checker_canonical_utf8"`
	} `json:"model_ids"`
	InputCases []struct {
		Name        string `json:"name"`
		InputHex    string `json:"input_hex"`
		InputHash   string `json:"input_hash_hex"`
		Valid       bool   `json:"valid"`
		Reason      string `json:"reason"`
		ParsedPlain *struct {
			Prompt         string `json:"prompt"`
			NegativePrompt string `json:"negative_prompt"`
		} `json:"parsed"`
	} `json:"input_cases"`
	RequestCases []struct {
		Name                string  `json:"name"`
		RegistrationHashHex string  `json:"registration_hash_hex"`
		TaskType            string  `json:"task_type"`
		MaxOutputTokens     uint64  `json:"max_output_tokens"`
		TaskIDHex           string  `json:"task_id_hex"`
		InputCase           string  `json:"input_case"`
		RequestJSON         *string `json:"request_json"`
		Reason              string  `json:"reason"`
	} `json:"request_cases"`
	FilePathCases []struct {
		Name             string   `json:"name"`
		TaskIDHex        string   `json:"task_id_hex"`
		Steps            uint64   `json:"steps"`
		CallsPerStep     uint64   `json:"calls_per_step"`
		LeafCount        uint64   `json:"leaf_count"`
		FileLeafIndex    uint64   `json:"file_leaf_index"`
		FileHex          string   `json:"file_hex"`
		FileSHA256Hex    string   `json:"file_sha256_hex"`
		FileLeafHashHex  string   `json:"file_leaf_hash_hex"`
		OutputFilePathHx []string `json:"output_file_path_hex"`
		AnchorRootHex    string   `json:"anchor_root_hex"`
	} `json:"file_path_cases"`
}

func loadDiffusionVectors(t *testing.T) diffusionVectors {
	t.Helper()
	raw, err := wirevectors.PrereleaseFile(diffusionVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v diffusionVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.InputCases) == 0 || len(v.RequestCases) == 0 || len(v.FilePathCases) == 0 || len(v.ModelIDs) == 0 {
		t.Fatal("vector file is missing a section")
	}
	return v
}

// §3: the model id of an entry is SHA-256 of the checker canonical JSON of [env_class_id, entry]. The canonical
// form is checked too, not only the digest, so a disagreement shows which bytes differ.
func TestModelIDVectors(t *testing.T) {
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.ModelIDs {
		t.Run(c.Entry, func(t *testing.T) {
			if registry.EnvClassID != c.EnvClassID {
				t.Fatalf("env_class_id = %q, want %q", registry.EnvClassID, c.EnvClassID)
			}
			pair := []byte(`["` + c.EnvClassID + `",` + string(registry.Models[c.Entry]) + `]`)
			canonical, err := CanonicalJSON(pair)
			if err != nil {
				t.Fatal(err)
			}
			if string(canonical) != c.CheckerCanonicalUTF8 {
				t.Errorf("canonical JSON mismatch\n got: %s\nwant: %s", canonical, c.CheckerCanonicalUTF8)
			}
			got, err := ModelID(c.EnvClassID, registry.Models[c.Entry])
			if err != nil || got != c.ModelIDHex {
				t.Fatalf("model id = %q, %v, want %q", got, err, c.ModelIDHex)
			}
			// The table in the file is not trusted; the reader finds the entry by recomputing.
			name, err := registry.EntryForRegistration(c.ModelIDHex)
			if err != nil || name != c.Entry {
				t.Fatalf("entry for registration = %q, %v, want %q", name, err, c.Entry)
			}
		})
	}
	// env_class_id is not committed to by the model id, so a reader that relies on env_class recomputes it.
	got, err := EnvClassID(registry.EnvClass)
	if err != nil || got != registry.EnvClassID {
		t.Fatalf("recomputed env_class_id = %q, %v, want %q", got, err, registry.EnvClassID)
	}
}

// §4.2: a valid input parses to the four fields; an invalid one names the first rule it breaks, in the order of
// the contract. Getting the reason right matters as much as the accept/reject: it decides whose fault the task is.
func TestInputVectors(t *testing.T) {
	for _, c := range loadDiffusionVectors(t).InputCases {
		t.Run(c.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(c.InputHex)
			if err != nil {
				t.Fatal(err)
			}
			input, err := ParseInput(raw)
			if c.Valid {
				if err != nil {
					t.Fatalf("rejected a valid input: %v", err)
				}
				if c.ParsedPlain != nil && (input.Prompt != c.ParsedPlain.Prompt || input.NegativePrompt != c.ParsedPlain.NegativePrompt) {
					t.Errorf("parsed %+v, want prompt %q negative_prompt %q", input, c.ParsedPlain.Prompt, c.ParsedPlain.NegativePrompt)
				}
				return
			}
			var invalid *InputError
			if !asInputError(err, &invalid) {
				t.Fatalf("accepted an invalid input (%v), want reason %q", err, c.Reason)
			}
			if invalid.Reason != c.Reason {
				t.Errorf("reason = %q, want %q", invalid.Reason, c.Reason)
			}
		})
	}
}

// §4.3: the request is built from the chain's facts and the input, and an order whose work units name no spec of
// the entry, or a spec of the other task type, has no request at all.
func TestRequestVectors(t *testing.T) {
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]Input{}
	for _, c := range v.InputCases {
		if !c.Valid {
			continue
		}
		raw, _ := hex.DecodeString(c.InputHex)
		parsed, err := ParseInput(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		inputs[c.Name] = parsed
	}
	for _, c := range v.RequestCases {
		t.Run(c.Name, func(t *testing.T) {
			taskType := ImageGeneration
			if c.TaskType == "VIDEO_GENERATION" {
				taskType = VideoGeneration
			}
			got, err := AssembleRequest(registry, c.RegistrationHashHex, c.MaxOutputTokens, taskType, c.TaskIDHex, inputs[c.InputCase])
			if c.RequestJSON == nil {
				var refused *RequestError
				if !asRequestError(err, &refused) {
					t.Fatalf("assembled a request (%+v, %v), want no request for %q", got, err, c.Reason)
				}
				if refused.Reason != c.Reason {
					t.Errorf("reason = %q, want %q", refused.Reason, c.Reason)
				}
				return
			}
			if err != nil {
				t.Fatalf("no request: %v", err)
			}
			// The request is never hashed and its JSON form is free, so the values are compared, not the bytes.
			var want Request
			if err := json.Unmarshal([]byte(*c.RequestJSON), &want); err != nil {
				t.Fatal(err)
			}
			if !sameRequest(got, want) {
				t.Errorf("request = %+v, want %+v", got, want)
			}
		})
	}
}

// §4.4: the delivered file's leaf and the audit path that links it to the receipt's anchor root.
func TestFilePathVectors(t *testing.T) {
	for _, c := range loadDiffusionVectors(t).FilePathCases {
		t.Run(c.Name, func(t *testing.T) {
			file, err := hex.DecodeString(c.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			count, err := LeafCount(c.Steps, c.CallsPerStep)
			if err != nil || count != c.LeafCount {
				t.Fatalf("leaf count = %d, %v, want %d", count, err, c.LeafCount)
			}
			index, err := FileLeafIndex(c.Steps, c.CallsPerStep)
			if err != nil || index != c.FileLeafIndex {
				t.Fatalf("file leaf index = %d, %v, want %d", index, err, c.FileLeafIndex)
			}
			leaf, err := FileLeafHash(c.TaskIDHex, file)
			if err != nil || hex.EncodeToString(leaf[:]) != c.FileLeafHashHex {
				t.Fatalf("file leaf = %x, %v, want %s", leaf, err, c.FileLeafHashHex)
			}
			path := make([][32]byte, 0, len(c.OutputFilePathHx))
			for _, sibling := range c.OutputFilePathHx {
				raw, err := hex.DecodeString(sibling)
				if err != nil || len(raw) != 32 {
					t.Fatalf("sibling %q is not 32 bytes: %v", sibling, err)
				}
				var node [32]byte
				copy(node[:], raw)
				path = append(path, node)
			}
			root, err := RootFromFilePath(c.TaskIDHex, file, c.Steps, c.CallsPerStep, path)
			if err != nil || hex.EncodeToString(root[:]) != c.AnchorRootHex {
				t.Fatalf("root = %x, %v, want %s", root, err, c.AnchorRootHex)
			}
			// A path that does not reach the receipt's root must not pass: this check is the only thing standing
			// between a Builder and confirming a file the Worker never committed to.
			tampered := append([][32]byte(nil), path...)
			tampered[0][0] ^= 0xff
			if bad, err := RootFromFilePath(c.TaskIDHex, file, c.Steps, c.CallsPerStep, tampered); err == nil && hex.EncodeToString(bad[:]) == c.AnchorRootHex {
				t.Error("a tampered audit path rebuilt the committed root")
			}
			if _, err := RootFromFilePath(c.TaskIDHex, append(file, 'x'), c.Steps, c.CallsPerStep, path); err != nil {
				t.Fatal(err)
			} else if other, _ := RootFromFilePath(c.TaskIDHex, append(file, 'x'), c.Steps, c.CallsPerStep, path); hex.EncodeToString(other[:]) == c.AnchorRootHex {
				t.Error("another file rebuilt the committed root")
			}
		})
	}
}

func sameRequest(got, want Request) bool {
	if got.Model != want.Model || got.Width != want.Width || got.Height != want.Height || got.Steps != want.Steps ||
		got.RequestID != want.RequestID || got.Prompt != want.Prompt || got.NegativePrompt != want.NegativePrompt ||
		got.Seed != want.Seed || got.Guidance != want.Guidance {
		return false
	}
	if (got.Frames == nil) != (want.Frames == nil) {
		return false
	}
	return got.Frames == nil || *got.Frames == *want.Frames
}

func asInputError(err error, target **InputError) bool     { return errors.As(err, target) }
func asRequestError(err error, target **RequestError) bool { return errors.As(err, target) }
