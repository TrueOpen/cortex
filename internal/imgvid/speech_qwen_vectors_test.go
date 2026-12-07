package imgvid

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// anchor_speech_qwen_v1.json holds the text input forms of the speech contract (wire ANCHOR_SPEECH_GENERATION_V1
// §2 to §4): the input of each form, the request and every refusal in the contract's order, and the weighted length.
const speechQwenVectorPath = "testdata/anchor_speech_qwen_v1.json"

type speechQwenVectors struct {
	RegistryFileUTF8 string `json:"registry_file_utf8"`
	InputCases       []struct {
		Name     string `json:"name"`
		Form     string `json:"form"`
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
	UnitCases []struct {
		Text  string `json:"text"`
		Units uint64 `json:"units"`
	} `json:"unit_cases"`
}

func loadSpeechQwenVectors(t *testing.T) (speechQwenVectors, Registry) {
	t.Helper()
	raw, err := os.ReadFile(speechQwenVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v speechQwenVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.InputCases) == 0 || len(v.RequestCases) == 0 || len(v.UnitCases) == 0 {
		t.Fatal("vector file is missing a section")
	}
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	for name := range registry.Models {
		if _, err := registry.Entry(name); err != nil {
			t.Fatalf("entry %s: %v", name, err)
		}
	}
	return v, registry
}

func TestSpeechQwenInputVectors(t *testing.T) {
	v, _ := loadSpeechQwenVectors(t)
	for _, c := range v.InputCases {
		t.Run(c.Name, func(t *testing.T) {
			raw, _ := hex.DecodeString(c.InputHex)
			input, err := ParseSpeechInputForm(raw, c.Form)
			if c.Valid {
				if err != nil || input.Text == "" || input.Form != c.Form {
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

func TestSpeechQwenRequestVectors(t *testing.T) {
	v, registry := loadSpeechQwenVectors(t)
	inputs := map[string][]byte{}
	for _, c := range v.InputCases {
		inputs[c.Name], _ = hex.DecodeString(c.InputHex)
	}
	taskTypes := map[string]TaskType{"IMAGE_GENERATION": ImageGeneration, "SPEECH_GENERATION": SpeechGeneration}
	for _, c := range v.RequestCases {
		t.Run(c.Name, func(t *testing.T) {
			raw, ok := inputs[c.InputCase]
			if !ok {
				t.Fatalf("no input case %q", c.InputCase)
			}
			// The input is read by the form of the entry the registration names, whatever the task type.
			got, err := func() (Request, error) {
				input, err := ParseSpeechInputForm(raw, speechInputForm(registry, c.RegistrationHashHex))
				if err != nil {
					return Request{}, err
				}
				return AssembleSpeechRequest(registry, c.RegistrationHashHex, c.MaxOutputTokens, taskTypes[c.TaskType], c.TaskIDHex, input)
			}()
			if c.RequestJSON == nil {
				var refused *RequestError
				var invalid *InputError
				switch {
				case asRequestError(err, &refused):
					if refused.Reason != c.Reason {
						t.Errorf("reason = %q, want %q", refused.Reason, c.Reason)
					}
				case asInputError(err, &invalid):
					if invalid.Reason != c.Reason {
						t.Errorf("reason = %q, want %q", invalid.Reason, c.Reason)
					}
				default:
					t.Fatalf("assembled a request (%+v, %v), want no request for %q", got, err, c.Reason)
				}
				return
			}
			if err != nil {
				t.Fatalf("no request: %v", err)
			}
			if units := SpeechTextUnits(got.Speech.Text); units != c.Units {
				t.Errorf("units = %d, want %d", units, c.Units)
			}
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			decode := func(raw []byte) map[string]any {
				decoder := json.NewDecoder(bytes.NewReader(raw))
				decoder.UseNumber()
				var out map[string]any
				if err := decoder.Decode(&out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			if left, right := decode(encoded), decode([]byte(*c.RequestJSON)); !reflect.DeepEqual(left, right) {
				t.Errorf("request JSON = %s, want %s", encoded, *c.RequestJSON)
			}
			// The request reads back to itself, which is how the panel spool and the service hand it on.
			var back Request
			if err := json.Unmarshal(encoded, &back); err != nil {
				t.Fatal(err)
			}
			again, _ := json.Marshal(back)
			if !bytes.Equal(again, encoded) || back.Speech.Form != got.Speech.Form {
				t.Errorf("round trip = %s (%s), want %s (%s)", again, back.Speech.Form, encoded, got.Speech.Form)
			}
		})
	}
}

func TestSpeechQwenUnitVectors(t *testing.T) {
	v, _ := loadSpeechQwenVectors(t)
	for _, c := range v.UnitCases {
		if got := SpeechTextUnits(c.Text); got != c.Units {
			t.Errorf("units(%q) = %d, want %d", c.Text, got, c.Units)
		}
	}
}

// BuildRequest reads a speech order's input by its entry's form, so a qwen order goes through end to end.
func TestSpeechQwenBuildRequest(t *testing.T) {
	v, registry := loadSpeechQwenVectors(t)
	for _, c := range v.RequestCases {
		if c.RequestJSON == nil || c.TaskType != "SPEECH_GENERATION" {
			continue
		}
		var raw []byte
		for _, in := range v.InputCases {
			if in.Name == c.InputCase {
				raw, _ = hex.DecodeString(in.InputHex)
			}
		}
		got, err := BuildRequest(registry, c.RegistrationHashHex, c.MaxOutputTokens, SpeechGeneration, c.TaskIDHex, raw)
		if err != nil || got.Speech == nil || got.Speech.Form == "" {
			t.Fatalf("%s: %+v, %v", c.Name, got, err)
		}
	}
}
