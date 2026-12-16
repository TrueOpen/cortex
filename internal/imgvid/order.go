package imgvid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The order input of §4.2: one UTF-8 JSON object with exactly four members. The SDK, the Builders, the Worker and
// every panel member read it by this rule, so a disagreement about whether an order is valid would split the
// network. It is parsed, never re-encoded: whitespace, member order and string escapes are free.

// TaskType selects which specs of an entry an order may name (§4.3).
type TaskType uint8

const (
	ImageGeneration TaskType = iota + 1
	VideoGeneration
	// SpeechGeneration is served by a registry entry of kind "speech" (wire ANCHOR_SPEECH_GENERATION_V1).
	SpeechGeneration
	// SpeechTranscription is served by an ASR registry entry of kind "speech" and speech.input "speech-transcribe-v1".
	SpeechTranscription
)

func (t TaskType) String() string {
	switch t {
	case ImageGeneration:
		return "IMAGE_GENERATION"
	case VideoGeneration:
		return "VIDEO_GENERATION"
	case SpeechGeneration:
		return "SPEECH_GENERATION"
	case SpeechTranscription:
		return "SPEECH_TRANSCRIPTION"
	}
	return fmt.Sprintf("TaskType(%d)", uint8(t))
}

// InputError names the first rule of §4.2 the input breaks. The reason is the contract's own identifier, which the
// dispatch Builder reports and the vectors pin, so it is matched rather than formatted.
type InputError struct{ Reason string }

func (e *InputError) Error() string { return "IVC order input is invalid: " + e.Reason }

// The rejection reasons of §4.2, in the order they are checked.
const (
	ReasonInvalidUTF8   = "invalid_utf8"
	ReasonNotJSON       = "not_json"
	ReasonNotObject     = "not_object"
	ReasonDuplicateKey  = "duplicate_key"
	ReasonUnknownKey    = "unknown_key"
	ReasonMissingKey    = "missing_key"
	ReasonWrongType     = "wrong_type"
	ReasonPromptEmpty   = "prompt_empty"
	ReasonSeedFormat    = "seed_format"
	ReasonSeedRange     = "seed_range"
	ReasonGuidanceRange = "guidance_range"
)

// Input is one parsed order input.
type Input struct {
	Prompt            string
	NegativePrompt    string
	NegativePromptNil bool
	Seed              uint64
	GuidanceMilli     int64
	StrengthMilli     uint64
}

var (
	inputKeys = []string{"prompt", "negative_prompt", "seed", "guidance_milli"}
	seedText  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// ParseInput reads the order input bytes. Every failure is an *InputError naming the first rule broken, in the
// order §4.2 fixes, because the reason is reported and must not depend on which check a reader happens to run
// first.
func ParseInput(raw []byte) (Input, error) {
	return parseInputWithGuidanceBounds(raw, false, 1000, 20000)
}

// ParseInputForEntry reads the order input bytes using the guidance bounds of
// entry: ivc4 / cfg_rule="none" / guidance_milli_min=1000 profiles admit
// guidance_milli >= 1000 ([1000, 20000] by default), while standard profiles
// preserve the strict (1000, 20000] check of ParseInput.
func ParseInputForEntry(raw []byte, entry Entry) (Input, error) {
	if entry.IsIVC4() || entry.GuidanceMilliMin == 1000 || entry.CFGRule == "none" {
		lo := int64(1000)
		if entry.GuidanceMilliMin > 0 {
			lo = int64(entry.GuidanceMilliMin)
		}
		hi := int64(20000)
		if entry.GuidanceMilliMax > 0 {
			hi = int64(entry.GuidanceMilliMax)
		}
		return parseInputWithGuidanceBounds(raw, true, lo, hi)
	}
	if entry.GuidanceMilliMin > 0 || entry.GuidanceMilliMax > 0 {
		lo := int64(1001)
		if entry.GuidanceMilliMin > 0 {
			lo = int64(entry.GuidanceMilliMin)
		}
		hi := int64(20000)
		if entry.GuidanceMilliMax > 0 {
			hi = int64(entry.GuidanceMilliMax)
		}
		return parseInputWithGuidanceBounds(raw, true, lo, hi)
	}
	return ParseInput(raw)
}

func parseInputWithGuidanceBounds(raw []byte, minInclusive bool, minMilli, maxMilli int64) (Input, error) {
	if !utf8.Valid(raw) {
		return Input{}, &InputError{ReasonInvalidUTF8}
	}
	if jsonTooDeep(raw) {
		return Input{}, &InputError{ReasonNotJSON}
	}
	// One JSON value and nothing else: a byte order mark, trailing data, a syntax error, a control character in a
	// string, NaN or Infinity all land here.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return Input{}, &InputError{ReasonNotJSON}
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Input{}, &InputError{ReasonNotJSON}
	}
	if _, ok := document.(map[string]any); !ok {
		return Input{}, &InputError{ReasonNotObject}
	}
	// encoding/json keeps the last of two equal members, so the duplicate is found on the token stream. Names are
	// compared after their escapes are decoded, which the tokeniser has already done.
	members, err := objectMembers(raw)
	if err != nil {
		return Input{}, err
	}
	for name := range members {
		if !slicesContains(inputKeys, name) {
			return Input{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range inputKeys {
		if _, ok := members[name]; !ok {
			return Input{}, &InputError{ReasonMissingKey}
		}
	}

	var input Input
	var seed string
	texts := map[string]*string{"prompt": &input.Prompt, "negative_prompt": &input.NegativePrompt, "seed": &seed}
	for _, name := range []string{"prompt", "negative_prompt", "seed"} {
		// encoding/json decodes null into any type as a no-op and reports no error, so a null member would be
		// read as an empty string rather than refused. The member is required to be a string literal.
		if !isJSONString(members[name]) {
			return Input{}, &InputError{ReasonWrongType}
		}
		if err := json.Unmarshal(members[name], texts[name]); err != nil {
			return Input{}, &InputError{ReasonWrongType}
		}
	}
	guidance := members["guidance_milli"]
	if !looksLikeInteger(guidance) {
		return Input{}, &InputError{ReasonWrongType}
	}
	// An escape that decodes to an unpaired surrogate is not UTF-8. encoding/json substitutes U+FFFD for it
	// silently, so the escapes are checked on the member's own bytes.
	for _, name := range []string{"prompt", "negative_prompt", "seed"} {
		if !escapesArePaired(members[name]) {
			return Input{}, &InputError{ReasonInvalidUTF8}
		}
	}

	if input.Prompt == "" {
		return Input{}, &InputError{ReasonPromptEmpty}
	}
	if !seedText.MatchString(seed) {
		return Input{}, &InputError{ReasonSeedFormat}
	}
	value, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || value >= 1<<63 {
		return Input{}, &InputError{ReasonSeedRange}
	}
	input.Seed = value
	// A guidance beyond 64 bits is still an integer: it fails the range, not the type.
	milli, err := strconv.ParseInt(string(bytes.TrimSpace(guidance)), 10, 64)
	belowMin := milli <= minMilli
	if minInclusive {
		belowMin = milli < minMilli
	}
	if err != nil || belowMin || milli > maxMilli {
		return Input{}, &InputError{ReasonGuidanceRange}
	}
	input.GuidanceMilli = milli
	return input, nil
}

// objectMembers returns each member's raw value, refusing a duplicate name.
func objectMembers(raw []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if _, err := decoder.Token(); err != nil { // the opening brace
		return nil, &InputError{ReasonNotJSON}
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, &InputError{ReasonNotJSON}
		}
		name, ok := token.(string)
		if !ok {
			return nil, &InputError{ReasonNotJSON}
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, &InputError{ReasonNotJSON}
		}
		if _, seen := members[name]; seen {
			return nil, &InputError{ReasonDuplicateKey}
		}
		members[name] = value
	}
	return members, nil
}

// isJSONString reports whether a member is a JSON string literal rather than null or another type.
func isJSONString(value json.RawMessage) bool {
	text := bytes.TrimSpace(value)
	return len(text) >= 2 && text[0] == '"'
}

// looksLikeInteger reports whether a member is a JSON integer. null, a fraction and an exponent are not, and a
// string is not: each is a wrong type rather than a value out of range.
func looksLikeInteger(value json.RawMessage) bool {
	text := string(bytes.TrimSpace(value))
	if text == "" || strings.ContainsAny(text, ".eE") {
		return false
	}
	rest := strings.TrimPrefix(text, "-")
	if rest == "" {
		return false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// escapesArePaired reports whether every \uXXXX escape of a JSON string literal that names a surrogate is part of
// a high-then-low pair. A lone surrogate cannot be encoded as UTF-8, so the input is not UTF-8.
func escapesArePaired(literal json.RawMessage) bool {
	text := string(literal)
	for i := 0; i+6 <= len(text); {
		if text[i] == '\\' && i+1 < len(text) && text[i+1] == '\\' {
			i += 2 // an escaped backslash is not the start of an escape
			continue
		}
		if text[i] != '\\' || text[i+1] != 'u' {
			i++
			continue
		}
		value, err := strconv.ParseUint(text[i+2:i+6], 16, 32)
		if err != nil {
			return false
		}
		r := rune(value)
		if utf16.IsSurrogate(r) {
			if i+12 > len(text) || text[i+6] != '\\' || text[i+7] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(text[i+8:i+12], 16, 32)
			if err != nil || utf16.DecodeRune(r, rune(low)) == 0xFFFD {
				return false
			}
			i += 12
			continue
		}
		i += 6
	}
	return true
}

// Registry is the step checker's registration file (§3). The model_ids table is not trusted: a reader recomputes
// the model id of the entry it means to use and compares it with the profile's registration_hash.
type Registry struct {
	Format     string                     `json:"format"`
	EnvClassID string                     `json:"env_class_id"`
	EnvClass   json.RawMessage            `json:"env_class"`
	Models     map[string]json.RawMessage `json:"models"`
	// SHA256 is the lowercase 64-hex SHA-256 digest of the raw registry.json
	// bytes loaded by ParseRegistry, forwarded via CORTEX_EXPECTED_REGISTRY_SHA256
	// when invoking the checker subprocess (F-3 / H-2).
	SHA256 string `json:"-"`
}

// RegistryFormat is the only format this reader accepts.
const RegistryFormat = "ivc-registry-1"

// Entry is the part of a registry entry read outside the checker (§3).
type Entry struct {
	// Kind is "image", "video" or "speech". An entry without one is an image or video entry, told apart by its
	// specs' frames, as before the member existed.
	Kind                  string          `json:"kind"`
	Engine                string          `json:"engine,omitempty"`
	WorkerModel           string          `json:"worker_model,omitempty"`
	ModelNumber           string          `json:"model_number,omitempty"`
	Dtype                 string          `json:"dtype,omitempty"`
	AnchorTreeVersion     string          `json:"anchor_tree_version,omitempty"`
	P1Thresholds          json.RawMessage `json:"p1_thresholds,omitempty"`
	FaceDetailer          bool            `json:"face_detailer,omitempty"`
	Strength              *float64 `json:"strength,omitempty"`
	StrengthMilli         uint64   `json:"strength_milli,omitempty"`
	MaxSteps              uint64   `json:"max_steps,omitempty"`
	DefaultNegativePrompt string   `json:"default_negative_prompt,omitempty"`
	N                     int      `json:"n,omitempty"`
	Profile          string   `json:"profile,omitempty"`
	CFGRule          string `json:"cfg_rule,omitempty"`
	BLat             uint64 `json:"b_lat,omitempty"`
	WWarmup          uint64 `json:"w_warmup,omitempty"`
	GuidanceMilliMin uint64 `json:"guidance_milli_min,omitempty"`
	GuidanceMilliMax uint64 `json:"guidance_milli_max,omitempty"`
	CallsPerStep     uint64 `json:"calls_per_step"`
	Specs            []Spec `json:"specs"`
	// Speech is the speech block of a speech entry, which has no calls_per_step.
	Speech *SpeechEntry `json:"speech"`
	// Transcribe is the transcribe block of a speech-transcribe-v1 ASR entry.
	Transcribe *TranscribeEntry `json:"transcribe,omitempty"`
	// OrderInput is the order_input block of an entry whose orders carry reference images
	// (wire ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1); nil for the base four-member input.
	OrderInput *OrderInputSpec `json:"order_input"`
	// LoraWhitelist and RegisteredLoraWhitelist hold the registered per-LoRA
	// metadata (default_scale_milli, max_scale_milli, compatible_models) inside
	// the registry entry, from which omitted order LoRA weights are resolved
	// exclusively without any local-catalog or 1000 fallback (中-3).
	LoraWhitelist           EntryLoraWhitelist `json:"lora_whitelist,omitempty"`
	RegisteredLoraWhitelist EntryLoraWhitelist `json:"registered_lora_whitelist,omitempty"`
	// SamplesPerFrame is, for a text-form speech entry, the number of sample frames one model frame decodes to.
	SamplesPerFrame uint64 `json:"samples_per_frame"`
}

// EntryLoraWhitelistItem is one registered LoRA item in an Entry's lora_whitelist (中-3).
type EntryLoraWhitelistItem struct {
	LoraID            string   `json:"lora_id,omitempty"`
	SHA256            string   `json:"sha256"`
	DefaultScaleMilli int64    `json:"default_scale_milli,omitempty"`
	MaxScaleMilli     int64    `json:"max_scale_milli,omitempty"`
	CompatibleModels  []string `json:"compatible_models,omitempty"`
}

// EntryLoraWhitelist decodes either a JSON array of EntryLoraWhitelistItem or a
// JSON object mapping sha256/lora_id to EntryLoraWhitelistItem.
type EntryLoraWhitelist []EntryLoraWhitelistItem

func (w *EntryLoraWhitelist) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*w = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []EntryLoraWhitelistItem
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		if list == nil {
			list = []EntryLoraWhitelistItem{}
		}
		*w = EntryLoraWhitelist(list)
		return nil
	}
	if trimmed[0] == '{' {
		var m map[string]EntryLoraWhitelistItem
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return err
		}
		out := make([]EntryLoraWhitelistItem, 0, len(m))
		for k, v := range m {
			if strings.TrimSpace(v.SHA256) == "" && IsLoraHash(strings.ToLower(strings.TrimSpace(k))) {
				v.SHA256 = strings.ToLower(strings.TrimSpace(k))
			} else if strings.TrimSpace(v.LoraID) == "" {
				v.LoraID = strings.TrimSpace(k)
			}
			out = append(out, v)
		}
		*w = EntryLoraWhitelist(out)
		return nil
	}
	return errors.New("entry lora_whitelist must be a JSON array or object")
}

// HasLoraWhitelist reports whether the entry explicitly declares a lora_whitelist
// (or registered_lora_whitelist), even when that list is empty.
func (e Entry) HasLoraWhitelist() bool {
	return e.LoraWhitelist != nil || e.RegisteredLoraWhitelist != nil
}

// EffectiveLoraWhitelist returns the entry's registered LoRA whitelist items.
func (e Entry) EffectiveLoraWhitelist() []EntryLoraWhitelistItem {
	if len(e.LoraWhitelist) > 0 || e.LoraWhitelist != nil {
		return e.LoraWhitelist
	}
	return e.RegisteredLoraWhitelist
}

// ResolveAndValidateOrderLora validates sha256Hex and scaleMilli against the
// registered Entry's lora_whitelist and resolves an omitted scaleMilli (0)
// EXCLUSIVELY from the registered Entry's default_scale_milli — never from a
// local catalog or hardcoded 1000 fallback (中-3).
func (e Entry) ResolveAndValidateOrderLora(sha256Hex string, scaleMilli int64, modelNames ...string) (int64, string) {
	normSHA := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !IsLoraHash(normSHA) {
		return 0, ReasonLoraHashFormat
	}
	if e.HasLoraWhitelist() {
		var matched *EntryLoraWhitelistItem
		wl := e.EffectiveLoraWhitelist()
		for i := range wl {
			if strings.ToLower(strings.TrimSpace(wl[i].SHA256)) == normSHA {
				matched = &wl[i]
				break
			}
		}
		if matched == nil {
			return 0, "lora_not_whitelisted"
		}
		if len(matched.CompatibleModels) > 0 {
			var cands []string
			for _, m := range modelNames {
				if t := strings.TrimSpace(m); t != "" {
					cands = append(cands, t)
				}
			}
			if wm := strings.TrimSpace(e.WorkerModel); wm != "" {
				cands = append(cands, wm)
			}
			if len(cands) > 0 {
				comp := false
				for _, allowed := range matched.CompatibleModels {
					a := strings.TrimSpace(allowed)
					for _, c := range cands {
						if a == c {
							comp = true
							break
						}
					}
					if comp {
						break
					}
				}
				if !comp {
					return 0, "lora_model_incompatible"
				}
			}
		}
		if scaleMilli == 0 {
			if matched.DefaultScaleMilli <= 0 {
				return 0, "lora_default_scale_missing"
			}
			scaleMilli = matched.DefaultScaleMilli
		}
		if scaleMilli <= 0 {
			return 0, ReasonLoraScaleRange
		}
		if matched.MaxScaleMilli > 0 && scaleMilli > matched.MaxScaleMilli {
			return 0, "lora_weight_exceeds_max"
		}
	} else if scaleMilli <= 0 {
		return 0, "lora_default_scale_missing"
	}
	if e.OrderInput != nil && e.OrderInput.Lora != nil {
		if e.OrderInput.Lora.ScaleMilliMin > 0 && scaleMilli < e.OrderInput.Lora.ScaleMilliMin {
			return 0, ReasonLoraScaleRange
		}
		if e.OrderInput.Lora.ScaleMilliMax > 0 && scaleMilli > e.OrderInput.Lora.ScaleMilliMax {
			return 0, ReasonLoraScaleRange
		}
	}
	return scaleMilli, ""
}

// IsSpeech reports whether the entry is a speech entry.
func (e Entry) IsSpeech() bool { return e.Kind == KindSpeech }

// IsIVC4 reports whether the entry uses the ADR-0047 ivc4 distilled video commitment profile.
func (e Entry) IsIVC4() bool { return e.Profile == "ivc4" }

// IsTranscribe reports whether the entry is an ADR-0047 SPEECH_TRANSCRIBE_V1 ASR entry.
func (e Entry) IsTranscribe() bool {
	return e.IsSpeech() && ((e.Speech != nil && e.Speech.Input == SpeechInputTranscribeV1) || e.Engine == "transcribe" || e.Transcribe != nil)
}

// AnchorTreeVersionP1V21 identifies the P1 V2.1 0x06 raw-order-input-digest anchor tree.
const AnchorTreeVersionP1V21 = "ivc1_p1_v21"

// IsP1V21 reports whether the entry uses the P1 V2.1 0x06 anchor tree and IVOP1V21
// opening contract (中-1). Legacy M13/M15/speech/video entries return false.
func (e Entry) IsP1V21() bool {
	if e.IsSpeech() || e.IsIVC4() || strings.EqualFold(strings.TrimSpace(e.Kind), "video") {
		return false
	}
	if strings.TrimSpace(e.AnchorTreeVersion) == AnchorTreeVersionP1V21 {
		return true
	}
	trimmedThresholds := bytes.TrimSpace(e.P1Thresholds)
	if len(trimmedThresholds) > 0 && !bytes.Equal(trimmedThresholds, []byte("null")) {
		return true
	}
	if !e.FaceDetailer && e.CallsPerStep == 2 &&
		(strings.EqualFold(strings.TrimSpace(e.WorkerModel), "illustrious-xl") ||
			strings.EqualFold(strings.TrimSpace(e.ModelNumber), "M14")) {
		return true
	}
	return false
}

// IsMM7 reports whether the entry is an MM7 image or speech entry (as opposed
// to Video ivcw/ivc4 or legacy non-MM7 ivc), used to scope MM7 wall-clock
// checker deadlines without altering Text or Video verification (F-4 / 中-4).
func (e Entry) IsMM7() bool {
	if e.IsIVC4() || strings.EqualFold(strings.TrimSpace(e.Kind), "video") {
		return false
	}
	for _, s := range e.Specs {
		if s.Frames != nil {
			return false
		}
	}
	if e.IsP1V21() || strings.TrimSpace(e.WorkerModel) != "" {
		return true
	}
	if e.IsSpeech() && e.Speech != nil && isMM7SpeechForm(e.Speech.Input) {
		return true
	}
	return false
}

// Spec is one registered size. A spec without work_units is not open, and frames is null for an image.
type Spec struct {
	Width     uint64  `json:"width"`
	Height    uint64  `json:"height"`
	Frames    *uint64 `json:"frames"`
	Steps     uint64  `json:"steps"`
	BatchCap  uint64  `json:"batch_cap"`
	N         uint64  `json:"n,omitempty"`
	WorkUnits *uint64 `json:"work_units"`
	// MaxUnits is the input length tier of a speech spec, which has no width, height, frames or steps.
	MaxUnits uint64 `json:"max_units"`
	// References is how many reference images an order for this spec takes (order_input entries only).
	References uint64 `json:"references"`
	// Loras is how many LoRA files an order for this spec names (entries with an order_input.lora block only).
	Loras uint64 `json:"loras"`
	// MaxFrames is the frame cap of a text-form speech spec: the delivered file holds at most that many model frames.
	MaxFrames uint64 `json:"max_frames"`
	// MaxChunks is the 30-second chunk cap of a speech-transcribe-v1 ASR spec.
	MaxChunks uint64 `json:"max_chunks,omitempty"`
}

// TaskType is the task type a spec serves: frames is null for an image and set for a video.
func (s Spec) TaskType() TaskType {
	if s.Frames == nil {
		return ImageGeneration
	}
	return VideoGeneration
}

// ParseRegistry reads a registry file whose SHA-256 the caller has already checked against the manifest.
func ParseRegistry(raw []byte) (Registry, error) {
	var registry Registry
	if err := json.Unmarshal(raw, &registry); err != nil {
		return Registry{}, fmt.Errorf("decode IVC registry: %w", err)
	}
	if registry.Format != RegistryFormat {
		return Registry{}, fmt.Errorf("IVC registry format is %q, want %q", registry.Format, RegistryFormat)
	}
	if len(registry.Models) == 0 {
		return Registry{}, errors.New("IVC registry has no entries")
	}
	sum := sha256.Sum256(raw)
	registry.SHA256 = hex.EncodeToString(sum[:])
	return registry, nil
}

// EntryForRegistration is the name of the entry whose recomputed model id is the profile's registration_hash (§3).
// No entry, or more than one, hashing to it leaves the profile without an entry.
func (r Registry) EntryForRegistration(registrationHash string) (string, error) {
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(registrationHash), "0x"))
	if len(want) != 64 || !isLowerHex(want) {
		return "", fmt.Errorf("registration_hash %q is not 64 hex characters", registrationHash)
	}
	var hits []string
	for name, entry := range r.Models {
		id, err := ModelID(r.EnvClassID, entry)
		if err != nil {
			return "", fmt.Errorf("model id of entry %q: %w", name, err)
		}
		if id == want {
			hits = append(hits, name)
		}
	}
	if len(hits) != 1 {
		return "", fmt.Errorf("the registry has %d entries whose model id is %s, want exactly one", len(hits), want)
	}
	return hits[0], nil
}

// VerifyRegistrationHash verifies that registrationHash is a valid 64-hex digest
// matching "0x" + recomputed_local_entry_model_id for a unique entry in r,
// returning the entry name and canonical "0x"-prefixed registration hash (F-3 / H-2).
func (r Registry) VerifyRegistrationHash(registrationHash string) (string, string, error) {
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(registrationHash), "0x"))
	entryName, err := r.EntryForRegistration(registrationHash)
	if err != nil {
		return "", "", err
	}
	recomputed, err := ModelID(r.EnvClassID, r.Models[entryName])
	if err != nil {
		return "", "", fmt.Errorf("recompute model id of entry %q: %w", entryName, err)
	}
	if "0x"+recomputed != "0x"+want {
		return "", "", fmt.Errorf("on-chain registration_hash 0x%s != recomputed entry %q model_id 0x%s", want, entryName, recomputed)
	}
	return entryName, "0x" + recomputed, nil
}

// Entry decodes the members of one entry read outside the checker.
func (r Registry) Entry(name string) (Entry, error) {
	raw, ok := r.Models[name]
	if !ok {
		return Entry{}, fmt.Errorf("the registry has no entry %q", name)
	}
	var entry Entry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return Entry{}, fmt.Errorf("decode entry %q: %w", name, err)
	}
	if entry.IsSpeech() {
		if err := entry.Speech.validate(); err != nil {
			return Entry{}, fmt.Errorf("entry %q: %w", name, err)
		}
		if entry.IsTranscribe() {
			if entry.Speech.Input != SpeechInputTranscribeV1 {
				return Entry{}, fmt.Errorf("entry %q: transcribe entry registers speech.input %q, want %q", name, entry.Speech.Input, SpeechInputTranscribeV1)
			}
			if err := entry.Transcribe.validate(); err != nil {
				return Entry{}, fmt.Errorf("entry %q: %w", name, err)
			}
		}
		return entry, nil
	}
	if entry.CallsPerStep == 0 {
		return Entry{}, fmt.Errorf("entry %q registers no calls_per_step", name)
	}
	if entry.OrderInput != nil {
		if err := entry.OrderInput.validate(); err != nil {
			return Entry{}, fmt.Errorf("entry %q: %w", name, err)
		}
		if len(entry.OrderInput.ReferenceRoles) > 0 {
			for _, spec := range entry.Specs {
				if spec.WorkUnits != nil && spec.References > uint64(len(entry.OrderInput.ReferenceRoles)) {
					return Entry{}, fmt.Errorf("entry %q: spec of W=%d registers %d references, exceeding reference_roles %v", name, *spec.WorkUnits, spec.References, entry.OrderInput.ReferenceRoles)
				}
			}
		}
	}
	return entry, nil
}

// SpecForWorkUnits is the open spec of the entry whose work_units equal the order's W and that serves the order's
// task type (§4.3). W values are unique within an entry, so a second hit is a malformed registry rather than a
// choice.
func (e Entry) SpecForWorkUnits(workUnits uint64, taskType TaskType) (Spec, error) {
	var hits []Spec
	for _, spec := range e.Specs {
		if spec.WorkUnits != nil && *spec.WorkUnits == workUnits {
			hits = append(hits, spec)
		}
	}
	if len(hits) != 1 {
		return Spec{}, &RequestError{ReasonWorkUnitsNotRegistered}
	}
	if e.IsTranscribe() || taskType == SpeechTranscription {
		if !e.IsTranscribe() || taskType != SpeechTranscription {
			return Spec{}, &RequestError{ReasonSpecTaskTypeMismatch}
		}
		if hits[0].MaxChunks == 0 {
			return Spec{}, fmt.Errorf("transcribe spec of W=%d registers no max_chunks", workUnits)
		}
		return hits[0], nil
	}
	if e.IsSpeech() || taskType == SpeechGeneration {
		// A speech order is served by a speech entry and by nothing else.
		if !e.IsSpeech() || taskType != SpeechGeneration {
			return Spec{}, &RequestError{ReasonSpecTaskTypeMismatch}
		}
		if hits[0].MaxUnits == 0 {
			return Spec{}, fmt.Errorf("speech spec of W=%d registers no max_units", workUnits)
		}
		return hits[0], nil
	}
	if hits[0].TaskType() != taskType {
		return Spec{}, &RequestError{ReasonSpecTaskTypeMismatch}
	}
	if hits[0].Steps < 2 {
		if e.OrderInput != nil && e.OrderInput.isP1Mode() {
			return Spec{}, &RequestError{ReasonEffectiveStepsTooFew}
		}
		return Spec{}, fmt.Errorf("spec of W=%d registers %d steps, the contract requires at least 2", workUnits, hits[0].Steps)
	}
	return hits[0], nil
}

// RequestError names why an order has no checker request (§4.3). A task with no request is REQUEST_INVALID, the
// dispatch Builder's fault, and never the Worker's.
type RequestError struct{ Reason string }

func (e *RequestError) Error() string { return "IVC order has no checker request: " + e.Reason }

const (
	ReasonWorkUnitsNotRegistered = "work_units_not_registered"
	ReasonSpecTaskTypeMismatch   = "spec_does_not_match_task_type"
)

// Request is the full checker request of §4.3. Nothing of it but the four input members comes from the input, and
// it is never hashed, so its JSON form is free; only these values matter.
//
// A speech request (wire ANCHOR_SPEECH_GENERATION_V1 §4) has Speech set and carries model, max_units, request_id,
// phonemes, voice and seed instead; MarshalJSON writes the shape of the request's kind.
type Request struct {
	Model             string
	Width             uint64
	Height            uint64
	Frames            *uint64
	Steps             uint64
	N                 uint64
	RequestID         string
	Prompt            string
	NegativePrompt    string
	NegativePromptNil bool
	Seed              uint64
	Guidance          float64
	StrengthMilli     uint64
	Speech            *SpeechRequest
	Transcribe     *TranscribeRequest
	// ReferenceImages are the input's base64 reference images, in order; non-nil exactly for an entry with an
	// order_input block (the request then carries the member, also when it is empty).
	ReferenceImages []string
	// Loras is the input's LoRA list, unchanged and in order (wire ANCHOR_DIFFUSION_LORA_V1 section 4); non-nil
	// exactly for an entry with an order_input.lora block.
	Loras []LoraRef
}

// AssembleRequest builds the request the SDK, the Builders, the Worker and every panel member hand to the step
// checker, from the chain's facts and the order's input. They all build it by this rule, so a request that differs
// anywhere would make a Worker and its Verifiers disagree about what was asked.
func AssembleRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input Input) (Request, error) {
	name, err := registry.EntryForRegistration(registrationHash)
	if err != nil {
		return Request{}, err
	}
	entry, err := registry.Entry(name)
	if err != nil {
		return Request{}, err
	}
	spec, err := entry.SpecForWorkUnits(workUnits, taskType)
	if err != nil {
		return Request{}, err
	}
	requestID := strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return Request{}, fmt.Errorf("task ID must be %d hex characters, got %q", RequestIDSize, taskID)
	}
	n := spec.N
	if n == 0 && entry.N > 1 {
		n = uint64(entry.N)
	}
	return Request{
		Model: name, Width: spec.Width, Height: spec.Height, Frames: spec.Frames, Steps: spec.Steps, N: n,
		RequestID: requestID, Prompt: input.Prompt, NegativePrompt: input.NegativePrompt,
		NegativePromptNil: input.NegativePromptNil, Seed: input.Seed,
		// guidance_milli / 1000 as an IEEE 754 binary64 number.
		Guidance:      float64(input.GuidanceMilli) / 1000,
		StrengthMilli: input.StrengthMilli,
	}, nil
}

func slicesContains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// MaxJSONDepth is the deepest nesting of objects and arrays an order input may have; deeper is not_json, as the
// Task Builder (nexus maxJSONDepth) and the checker rule it.
const MaxJSONDepth = 64

// jsonTooDeep reports whether raw nests objects and arrays more than MaxJSONDepth deep, counting brackets outside
// strings. It runs before any decoding, so a deeply nested input is refused for the same reason everywhere.
func jsonTooDeep(raw []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range raw {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > MaxJSONDepth {
				return true
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return false
}
