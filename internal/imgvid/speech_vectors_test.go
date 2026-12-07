package imgvid

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/TrueOpen/cortex/internal/wirevectors"
)

// anchor_speech_v1.json is wire's vector file for the speech generation contract
// (docs/ANCHOR_SPEECH_GENERATION_V1.md), vendored from the candidate commit go.mod pins. Every input, request, WAV
// and file path case is driven through this package, for the same reason the diffusion file is.
const speechVectorPath = "task/anchor_speech_v1.json"

type speechVectors struct {
	RegistryFileUTF8 string `json:"registry_file_utf8"`
	ModelIDs         []struct {
		Entry                string `json:"entry"`
		EnvClassID           string `json:"env_class_id"`
		ModelIDHex           string `json:"model_id_hex"`
		CheckerCanonicalUTF8 string `json:"checker_canonical_utf8"`
	} `json:"model_ids"`
	InputCases []struct {
		Name     string `json:"name"`
		InputHex string `json:"input_hex"`
		Valid    bool   `json:"valid"`
		Reason   string `json:"reason"`
	} `json:"input_cases"`
	RequestCases []struct {
		Name                string  `json:"name"`
		RegistrationHashHex string  `json:"registration_hash_hex"`
		TaskType            string  `json:"task_type"`
		MaxOutputTokens     uint64  `json:"max_output_tokens"`
		TaskIDHex           string  `json:"task_id_hex"`
		InputCase           string  `json:"input_case"`
		Units               uint64  `json:"units"`
		RequestJSON         *string `json:"request_json"`
		Reason              string  `json:"reason"`
	} `json:"request_cases"`
	WAVCases []struct {
		Name         string `json:"name"`
		Channels     uint64 `json:"channels"`
		SampleRate   uint64 `json:"sample_rate"`
		FileHex      string `json:"file_hex"`
		Valid        bool   `json:"valid"`
		SampleFrames uint64 `json:"sample_frames"`
	} `json:"wav_cases"`
	FilePathCases []struct {
		Name             string   `json:"name"`
		TaskIDHex        string   `json:"task_id_hex"`
		SampleFrames     uint64   `json:"sample_frames"`
		ChunkSamples     uint64   `json:"chunk_samples"`
		LeafCount        uint64   `json:"leaf_count"`
		FileLeafIndex    uint64   `json:"file_leaf_index"`
		FileHex          string   `json:"file_hex"`
		FileLeafHashHex  string   `json:"file_leaf_hash_hex"`
		OutputFilePathHx []string `json:"output_file_path_hex"`
		AnchorRootHex    string   `json:"anchor_root_hex"`
	} `json:"file_path_cases"`
}

func loadSpeechVectors(t *testing.T) (speechVectors, Registry) {
	t.Helper()
	raw, err := wirevectors.CandidateFile(speechVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v speechVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.InputCases) == 0 || len(v.RequestCases) == 0 || len(v.WAVCases) == 0 || len(v.FilePathCases) == 0 || len(v.ModelIDs) == 0 {
		t.Fatal("vector file is missing a section")
	}
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	return v, registry
}

// The model id rule is the image contract's; a speech entry, with its nested speech block, hashes by it too.
func TestSpeechModelIDVectors(t *testing.T) {
	v, registry := loadSpeechVectors(t)
	speech := 0
	for _, c := range v.ModelIDs {
		got, err := ModelID(c.EnvClassID, registry.Models[c.Entry])
		if err != nil || got != c.ModelIDHex {
			t.Fatalf("%s: model id = %q, %v, want %q", c.Entry, got, err, c.ModelIDHex)
		}
		name, err := registry.EntryForRegistration(c.ModelIDHex)
		if err != nil || name != c.Entry {
			t.Fatalf("entry for registration = %q, %v, want %q", name, err, c.Entry)
		}
		entry, err := registry.Entry(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if entry.IsSpeech() {
			speech++
			if entry.CallsPerStep != 0 || entry.Speech == nil || entry.Speech.SampleRate != 24000 || len(entry.Speech.Voices) != 2 {
				t.Fatalf("%s: speech entry read as %+v", name, entry)
			}
		}
	}
	if speech != 1 {
		t.Fatalf("read %d speech entries, want 1", speech)
	}
}

// §3: a valid input parses; an invalid one names the first rule it breaks, in the contract's order.
func TestSpeechInputVectors(t *testing.T) {
	v, _ := loadSpeechVectors(t)
	for _, c := range v.InputCases {
		t.Run(c.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(c.InputHex)
			if err != nil {
				t.Fatal(err)
			}
			input, err := ParseSpeechInput(raw)
			if c.Valid {
				if err != nil || input.Phonemes == "" || input.Voice == "" {
					t.Fatalf("rejected a valid input: %+v, %v", input, err)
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

// §4: the request, or the first refusal in the contract's order.
func TestSpeechRequestVectors(t *testing.T) {
	v, registry := loadSpeechVectors(t)
	inputs := map[string]SpeechInput{}
	for _, c := range v.InputCases {
		if !c.Valid {
			continue
		}
		raw, _ := hex.DecodeString(c.InputHex)
		parsed, err := ParseSpeechInput(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		inputs[c.Name] = parsed
	}
	taskTypes := map[string]TaskType{"IMAGE_GENERATION": ImageGeneration, "VIDEO_GENERATION": VideoGeneration, "SPEECH_GENERATION": SpeechGeneration}
	for _, c := range v.RequestCases {
		t.Run(c.Name, func(t *testing.T) {
			taskType, ok := taskTypes[c.TaskType]
			if !ok {
				t.Fatalf("task type %q", c.TaskType)
			}
			input, ok := inputs[c.InputCase]
			if !ok {
				t.Fatalf("no valid input case %q", c.InputCase)
			}
			got, err := AssembleSpeechRequest(registry, c.RegistrationHashHex, c.MaxOutputTokens, taskType, c.TaskIDHex, input)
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
			if units := SpeechUnits(input.Phonemes); units != c.Units {
				t.Errorf("units = %d, want %d", units, c.Units)
			}
			var want Request
			if err := json.Unmarshal([]byte(*c.RequestJSON), &want); err != nil {
				t.Fatal(err)
			}
			if got.Speech == nil || want.Speech == nil || *got.Speech != *want.Speech || got.Model != want.Model ||
				got.RequestID != want.RequestID || got.Seed != want.Seed {
				t.Fatalf("request = %+v %+v, want %+v %+v", got, got.Speech, want, want.Speech)
			}
			// What the checker is handed carries exactly the six members of §4, with the vector's values.
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			// Compared member by member with exact numbers: the seed may exceed 2^53.
			decode := func(raw []byte) map[string]any {
				decoder := json.NewDecoder(bytes.NewReader(raw))
				decoder.UseNumber()
				var out map[string]any
				if err := decoder.Decode(&out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			if left, right := decode(encoded), decode([]byte(*c.RequestJSON)); !reflect.DeepEqual(left, right) || len(left) != 6 {
				t.Errorf("request JSON = %s, want %s", encoded, *c.RequestJSON)
			}
		})
	}
}

// §5: the canonical WAV.
func TestSpeechWAVVectors(t *testing.T) {
	v, _ := loadSpeechVectors(t)
	for _, c := range v.WAVCases {
		t.Run(c.Name, func(t *testing.T) {
			file, err := hex.DecodeString(c.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			frames, err := CanonicalWAVFrames(file, c.Channels, c.SampleRate)
			if c.Valid != (err == nil) {
				t.Fatalf("canonical = %v (%v), want %v", err == nil, err, c.Valid)
			}
			if c.Valid && frames != c.SampleFrames {
				t.Errorf("sample frames = %d, want %d", frames, c.SampleFrames)
			}
		})
	}
}

// §5: the AUD1 file leaf, the tree sized by the file's sample count, and the audit path.
func TestSpeechFilePathVectors(t *testing.T) {
	v, registry := loadSpeechVectors(t)
	var entry Entry
	for name := range registry.Models {
		if e, err := registry.Entry(name); err == nil && e.IsSpeech() {
			entry = e
		}
	}
	for _, c := range v.FilePathCases {
		t.Run(c.Name, func(t *testing.T) {
			file, err := hex.DecodeString(c.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			if entry.Speech.ChunkSamples != c.ChunkSamples {
				t.Fatalf("entry chunk_samples = %d, vector says %d", entry.Speech.ChunkSamples, c.ChunkSamples)
			}
			count, err := SpeechLeafCount(c.SampleFrames, c.ChunkSamples)
			if err != nil || count != c.LeafCount || count-1 != c.FileLeafIndex {
				t.Fatalf("leaf count = %d, %v, want %d", count, err, c.LeafCount)
			}
			leaf, err := SpeechFileLeafHash(c.TaskIDHex, file)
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
			request := Request{RequestID: c.TaskIDHex, Speech: &SpeechRequest{}}
			root, leaves, err := entry.FileRoot(request, file, path)
			if err != nil || hex.EncodeToString(root[:]) != c.AnchorRootHex || leaves != c.LeafCount {
				t.Fatalf("root = %x, %d leaves, %v, want %s, %d", root, leaves, err, c.AnchorRootHex, c.LeafCount)
			}
			tampered := append([][32]byte(nil), path...)
			tampered[0][0] ^= 0xff
			if bad, _, err := entry.FileRoot(request, file, tampered); err == nil && hex.EncodeToString(bad[:]) == c.AnchorRootHex {
				t.Error("a tampered audit path rebuilt the committed root")
			}
			// The image leaf prefix must not rebuild a speech root.
			if imageLeaf, _ := FileLeafHash(c.TaskIDHex, file); imageLeaf == leaf {
				t.Error("the IVC1 and AUD1 file leaves are equal")
			}
			// Another file of the same length is another leaf; a file that is not a canonical WAV is refused.
			other := append([]byte(nil), file...)
			other[len(other)-1] ^= 1
			if bad, _, err := entry.FileRoot(request, other, path); err == nil && hex.EncodeToString(bad[:]) == c.AnchorRootHex {
				t.Error("another file rebuilt the committed root")
			}
			if _, _, err := entry.FileRoot(request, append(file, 'x'), path); err == nil {
				t.Error("a file with a trailing byte passed as a canonical WAV")
			}
		})
	}
}
