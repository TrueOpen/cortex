package imgvid

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The text input forms of a speech entry (wire ANCHOR_SPEECH_GENERATION_V1 §2, §3): Qwen3-TTS CustomVoice (a
// registered voice and an optional style instruction), VoiceDesign (a required voice description) and Base (voice
// cloning from a voice profile the platform computed before signing). The voice profile travels inside the signed
// input, so input_hash covers it and the Worker and every panel member read the same bits; none of them runs a
// resampler, a spectrogram or an encoder.
const (
	SpeechInputQwenCustom   = "qwen-custom"
	SpeechInputQwenDesign   = "qwen-design"
	SpeechInputQwenClone    = "qwen-clone"
	SpeechInputQwenCloneCAS = "qwen-clone-cas"

	VoicePromptPolicyADR0047 = "adr0047"
	VoicePromptPolicyLegacy  = "legacy"
)

// SpeechUnitsWeighted is the only length unit of the text forms.
const SpeechUnitsWeighted = "weighted-v1"

// The voice prompt modes of a qwen-clone input: in-context (speaker embedding, reference codes and the reference
// transcript) and speaker-embedding only.
const (
	VoicePromptICL  = "icl"
	VoicePromptXVec = "xvec"
)

// QwenCodebooks is the number of codes of one reference frame (the 12 Hz codec's 16 codebooks).
const QwenCodebooks = 16

// The rejection reasons of the text input forms (§3), in their order after the structural ones every input shares.
const (
	ReasonTextEmpty            = "text_empty"
	ReasonInstructEmpty        = "instruct_empty"
	ReasonControlCharacter     = "control_character"
	ReasonReservedSequence     = "reserved_sequence"
	ReasonVoicePromptMalformed = "voice_prompt_malformed"
	ReasonRefTextEmpty         = "ref_text_empty"
	ReasonSpkEmbEncoding       = "spk_emb_encoding"
	ReasonSpkEmbNotFinite            = "spk_emb_not_finite"
	ReasonRefCodesEncoding           = "ref_codes_encoding"
	ReasonInlineVoicePromptForbidden = "inline_voice_prompt_forbidden"
	ReasonVoicePromptSHA256Invalid   = "voice_prompt_sha256_invalid"
	ReasonInvalidPolicy              = "invalid_policy"
)

// The refusals of a text-form request that need the registry (§4).
const (
	ReasonLanguageNotRegistered = "language_not_registered"
	ReasonInstructTooLong       = "instruct_too_long"
	ReasonSpkEmbDim             = "spk_emb_dim"
	ReasonSpkEmbOutOfRange      = "spk_emb_out_of_range"
	ReasonRefTextTooLong        = "ref_text_too_long"
	ReasonRefFramesOutOfRange   = "ref_frames_out_of_range"
	ReasonRefCodesOutOfRange    = "ref_codes_out_of_range"
)

// isQwenForm reports whether an input form is one of the text forms.
func isQwenForm(form string) bool {
	return form == SpeechInputQwenCustom || form == SpeechInputQwenDesign ||
		form == SpeechInputQwenClone || form == SpeechInputQwenCloneCAS
}

func isQwenCloneForm(form string) bool {
	return form == SpeechInputQwenClone || form == SpeechInputQwenCloneCAS
}

// qwenMembers are the required and optional members of each text form's input object.
func qwenMembers(form string, useVoicePromptSHA256 bool) (required, optional []string) {
	switch form {
	case SpeechInputQwenCustom:
		return []string{"text", "language", "voice", "seed"}, []string{"instruct"}
	case SpeechInputQwenDesign:
		return []string{"text", "language", "instruct", "seed"}, nil
	case SpeechInputQwenClone, SpeechInputQwenCloneCAS:
		if useVoicePromptSHA256 {
			return []string{"text", "language", "seed", "voice_prompt_sha256"}, nil
		}
		return []string{"text", "language", "voice_prompt", "seed"}, nil
	}
	return nil, nil
}

// VoicePrompt is the voice profile of a qwen-clone input, as signed: the base64 strings are kept verbatim for the
// checker request, and their decoded bytes for the structural checks.
type VoicePrompt struct {
	Mode     string
	SpkEmb   string
	RefCodes *string
	RefText  *string

	spk   []byte
	codes []byte
}

// SpeakerEmbedding is the decoded speaker embedding: little-endian bf16 values.
func (p VoicePrompt) SpeakerEmbedding() []byte { return p.spk }

// ReferenceCodes is the decoded reference codes: little-endian u16 values, frame-major.
func (p VoicePrompt) ReferenceCodes() []byte { return p.codes }

// ParseSpeechInputForm reads the order input bytes of a speech order by the input form its entry registers (§3).
// A text form is refused for the first rule broken: invalid_utf8, not_json, not_object, duplicate_key (at any
// depth), unknown_key, missing_key, wrong_type, voice_prompt_malformed (a voice prompt member that is not a string),
// invalid_utf8 (a lone surrogate in any string), text_empty, voice_empty, instruct_empty, seed_format, seed_range,
// control_character, reserved_sequence, voice_prompt_malformed, ref_text_empty, spk_emb_encoding,
// spk_emb_not_finite, ref_codes_encoding.
func ParseSpeechInputForm(raw []byte, form string) (SpeechInput, error) {
	return ParseSpeechInputFormWithPolicy(raw, form, "")
}

// ParseSpeechInputFormWithPolicy reads the order input bytes of a speech order by its form and voice_prompt_policy
// ("", "adr0047", or "legacy"):
//   - policy == "adr0047" (or form == "qwen-clone-cas"): forbids inline "voice_prompt"
//     (inline_voice_prompt_forbidden) and requires {"text", "language", "seed", "voice_prompt_sha256"}
//     with 64 lowercase hex characters (voice_prompt_sha256_invalid).
//   - policy == "legacy": enforces v0.4 {"text", "language", "voice_prompt", "seed"}.
//   - policy == "": if the object carries "voice_prompt_sha256" and no "voice_prompt", validates
//     the ADR-0047 4-key form; otherwise enforces v0.4 rules unchanged.
func ParseSpeechInputFormWithPolicy(raw []byte, form, policy string) (SpeechInput, error) {
	if !isQwenForm(form) {
		return ParseSpeechInput(raw)
	}
	if form == SpeechInputQwenCloneCAS {
		if policy == VoicePromptPolicyLegacy {
			return SpeechInput{}, &InputError{ReasonInvalidPolicy}
		}
		policy = VoicePromptPolicyADR0047
	}
	if policy != "" && policy != VoicePromptPolicyADR0047 && policy != VoicePromptPolicyLegacy {
		return SpeechInput{}, &InputError{ReasonInvalidPolicy}
	}
	if !utf8.Valid(raw) {
		return SpeechInput{}, &InputError{ReasonInvalidUTF8}
	}
	if jsonTooDeep(raw) {
		return SpeechInput{}, &InputError{ReasonNotJSON}
	}
	if err := oneJSONObject(raw); err != nil {
		return SpeechInput{}, err
	}
	if duplicateAtAnyDepth(raw) {
		return SpeechInput{}, &InputError{ReasonDuplicateKey}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return SpeechInput{}, err
	}
	_, hasVoicePrompt := members["voice_prompt"]
	_, hasVoicePromptSHA256 := members["voice_prompt_sha256"]
	useVoicePromptSHA256 := false
	if isQwenCloneForm(form) {
		switch policy {
		case VoicePromptPolicyADR0047:
			if hasVoicePrompt {
				return SpeechInput{}, &InputError{ReasonInlineVoicePromptForbidden}
			}
			useVoicePromptSHA256 = true
		case VoicePromptPolicyLegacy:
			useVoicePromptSHA256 = false
		default:
			useVoicePromptSHA256 = hasVoicePromptSHA256 && !hasVoicePrompt
		}
	}
	required, optional := qwenMembers(form, useVoicePromptSHA256)
	for name := range members {
		if !slicesContains(required, name) && !slicesContains(optional, name) {
			return SpeechInput{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range required {
		if _, ok := members[name]; !ok {
			return SpeechInput{}, &InputError{ReasonMissingKey}
		}
	}
	present := presentIn(members, append(append([]string{}, required...), optional...))
	for _, name := range present {
		if name == "voice_prompt" {
			if !isJSONObject(members[name]) {
				return SpeechInput{}, &InputError{ReasonWrongType}
			}
		} else if !isJSONString(members[name]) {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
	}
	var promptKeys []json.RawMessage
	var promptMembers map[string]json.RawMessage
	if isQwenCloneForm(form) && !useVoicePromptSHA256 {
		promptMembers, _ = objectMembers(members["voice_prompt"])
		for _, value := range promptMembers {
			if !isJSONString(value) {
				return SpeechInput{}, &InputError{ReasonVoicePromptMalformed}
			}
		}
		promptKeys = rawObjectKeys(members["voice_prompt"])
	}
	// A lone surrogate in any string: the members, the voice prompt's names and values.
	literals := append([]json.RawMessage{}, promptKeys...)
	for _, name := range present {
		if name != "voice_prompt" {
			literals = append(literals, members[name])
		}
	}
	for _, value := range promptMembers {
		literals = append(literals, value)
	}
	for _, literal := range literals {
		if !escapesArePaired(literal) {
			return SpeechInput{}, &InputError{ReasonInvalidUTF8}
		}
	}
	texts := map[string]string{}
	for _, name := range present {
		if name == "voice_prompt" {
			continue
		}
		var value string
		if err := json.Unmarshal(members[name], &value); err != nil {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
		texts[name] = value
	}
	prompt := map[string]string{}
	for name, value := range promptMembers {
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return SpeechInput{}, &InputError{ReasonVoicePromptMalformed}
		}
		prompt[name] = text
	}
	for _, check := range []struct{ name, reason string }{
		{"text", ReasonTextEmpty}, {"voice", ReasonVoiceEmpty}, {"instruct", ReasonInstructEmpty},
	} {
		if value, ok := texts[check.name]; ok && value == "" {
			return SpeechInput{}, &InputError{check.reason}
		}
	}
	seed := texts["seed"]
	if !seedText.MatchString(seed) {
		return SpeechInput{}, &InputError{ReasonSeedFormat}
	}
	value, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || value >= 1<<63 {
		return SpeechInput{}, &InputError{ReasonSeedRange}
	}
	// The prompt templates wrap every text in <|im_start|>...<|im_end|>, so the texts the model reads may hold
	// neither a control character nor a marker.
	prose := []string{texts["text"]}
	if instruct, ok := texts["instruct"]; ok {
		prose = append(prose, instruct)
	}
	if refText, ok := prompt["ref_text"]; ok {
		prose = append(prose, refText)
	}
	for _, text := range prose {
		if hasControlCharacter(text) {
			return SpeechInput{}, &InputError{ReasonControlCharacter}
		}
	}
	for _, text := range prose {
		if strings.Contains(text, "<|") || strings.Contains(text, "|>") {
			return SpeechInput{}, &InputError{ReasonReservedSequence}
		}
	}
	input := SpeechInput{Form: form, Text: texts["text"], Language: texts["language"], Voice: texts["voice"], Seed: value}
	if instruct, ok := texts["instruct"]; ok {
		input.Instruct = &instruct
	}
	if isQwenCloneForm(form) {
		if useVoicePromptSHA256 {
			sha := texts["voice_prompt_sha256"]
			if !isLowerHex(sha) || len(sha) != RequestIDSize {
				return SpeechInput{}, &InputError{ReasonVoicePromptSHA256Invalid}
			}
			input.VoicePromptSHA256 = sha
		} else {
			parsed, err := parseVoicePrompt(prompt)
			if err != nil {
				return SpeechInput{}, err
			}
			input.VoicePrompt = &parsed
		}
	}
	return input, nil
}

// oneJSONObject checks that raw is exactly one JSON value and that it is an object.
func oneJSONObject(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return &InputError{ReasonNotJSON}
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return &InputError{ReasonNotJSON}
	}
	if _, ok := document.(map[string]any); !ok {
		return &InputError{ReasonNotObject}
	}
	return nil
}

// duplicateAtAnyDepth reports whether any object of a valid JSON document names a member twice.
func duplicateAtAnyDepth(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token of an object is a member name
	}
	var stack []*frame
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.object && top.key {
				if delim, ok := token.(json.Delim); ok && delim == '}' {
					stack = stack[:len(stack)-1]
					continue
				}
				name, _ := token.(string)
				if top.names[name] {
					return true
				}
				top.names[name] = true
				top.key = false
				continue
			}
			if top.object {
				top.key = true // this token is the member's value (or opens it)
			}
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, &frame{object: true, names: map[string]bool{}, key: true})
			case '[':
				stack = append(stack, &frame{})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		}
	}
}

// rawObjectKeys returns the member names of a JSON object as they are written, quotes and escapes included.
func rawObjectKeys(raw json.RawMessage) []json.RawMessage {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if _, err := decoder.Token(); err != nil {
		return nil
	}
	var keys []json.RawMessage
	for decoder.More() {
		start := decoder.InputOffset()
		if _, err := decoder.Token(); err != nil {
			return keys
		}
		literal := bytes.TrimLeft(raw[start:decoder.InputOffset()], " \t\r\n,")
		keys = append(keys, json.RawMessage(literal))
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return keys
		}
	}
	return keys
}

func presentIn(members map[string]json.RawMessage, order []string) []string {
	var out []string
	for _, name := range order {
		if _, ok := members[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

func isJSONObject(value json.RawMessage) bool {
	text := bytes.TrimSpace(value)
	return len(text) >= 2 && text[0] == '{'
}

// hasControlCharacter reports a C0 control other than tab, line feed and carriage return, or DEL.
func hasControlCharacter(text string) bool {
	for _, r := range text {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F {
			return true
		}
	}
	return false
}

// parseVoicePrompt reads the voice_prompt members of a qwen-clone input, all strings already: exactly mode and
// spk_emb (xvec) or mode, spk_emb, ref_codes and ref_text (icl); a non-empty transcript; canonical base64 of a
// non-empty, even number of bytes of finite bf16 values; and whole reference frames of 16 codes.
func parseVoicePrompt(members map[string]string) (VoicePrompt, error) {
	want := map[string][]string{VoicePromptICL: {"mode", "spk_emb", "ref_codes", "ref_text"}, VoicePromptXVec: {"mode", "spk_emb"}}
	mode := members["mode"]
	keys, ok := want[mode]
	if !ok || len(members) != len(keys) {
		return VoicePrompt{}, &InputError{ReasonVoicePromptMalformed}
	}
	for _, key := range keys {
		if _, ok := members[key]; !ok {
			return VoicePrompt{}, &InputError{ReasonVoicePromptMalformed}
		}
	}
	prompt := VoicePrompt{Mode: mode, SpkEmb: members["spk_emb"]}
	if mode == VoicePromptICL {
		if members["ref_text"] == "" {
			return VoicePrompt{}, &InputError{ReasonRefTextEmpty}
		}
		codes, text := members["ref_codes"], members["ref_text"]
		prompt.RefCodes, prompt.RefText = &codes, &text
	}
	spk, ok := canonicalBase64(prompt.SpkEmb)
	if !ok || len(spk) == 0 || len(spk)%2 != 0 {
		return VoicePrompt{}, &InputError{ReasonSpkEmbEncoding}
	}
	for i := 0; i < len(spk); i += 2 {
		if binary.LittleEndian.Uint16(spk[i:])&0x7F80 == 0x7F80 {
			return VoicePrompt{}, &InputError{ReasonSpkEmbNotFinite}
		}
	}
	prompt.spk = spk
	if mode == VoicePromptICL {
		codes, ok := canonicalBase64(*prompt.RefCodes)
		if !ok || len(codes) == 0 || len(codes)%(2*QwenCodebooks) != 0 {
			return VoicePrompt{}, &InputError{ReasonRefCodesEncoding}
		}
		prompt.codes = codes
	}
	return prompt, nil
}

// canonicalBase64 decodes standard padded base64 (RFC 4648 §4) and accepts only the one encoding of the bytes: no
// line breaks or other whitespace, the URL-safe alphabet refused, and the unused bits of the last symbol zero.
func canonicalBase64(text string) ([]byte, bool) {
	if strings.ContainsAny(text, "\r\n \t") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != text {
		return nil, false
	}
	return decoded, true
}

// SpeechTextUnits is the weighted length of a text (§2, units "weighted-v1"): a Han ideograph or a decimal digit
// counts 3, a kana or a Hangul letter 2, every other code point 1. No normalisation.
func SpeechTextUnits(text string) uint64 {
	var units uint64
	for _, r := range text {
		units += uint64(speechUnitWeight(r))
	}
	return units
}

type runeRange struct{ lo, hi rune }

var (
	weight3 = []runeRange{
		{0x30, 0x39}, {0xFF10, 0xFF19}, // decimal digits
		{0x3400, 0x4DBF}, {0x4E00, 0x9FFF}, {0xF900, 0xFAFF}, {0x20000, 0x3FFFF}, // Han
	}
	weight2 = []runeRange{
		{0x3040, 0x30FF}, {0x31F0, 0x31FF}, {0xFF66, 0xFF9F}, // kana
		{0xAC00, 0xD7AF}, {0x1100, 0x11FF}, {0x3130, 0x318F}, // Hangul
	}
)

func speechUnitWeight(r rune) int {
	for _, rr := range weight3 {
		if r >= rr.lo && r <= rr.hi {
			return 3
		}
	}
	for _, rr := range weight2 {
		if r >= rr.lo && r <= rr.hi {
			return 2
		}
	}
	return 1
}

// SpeechInputUnits is the length of a parsed input in units by its entry's form: code points of phonemes, or the
// weighted length of text.
func SpeechInputUnits(form string, input SpeechInput) uint64 {
	if isQwenForm(form) || isMM7SpeechForm(form) {
		return SpeechTextUnits(input.Text)
	}
	return SpeechUnits(input.Phonemes)
}

func (s SpeechEntry) effectiveSpeedMilliBounds() (int64, int64) {
	if s.SpeedMilliMin != 0 || s.SpeedMilliMax != 0 {
		return s.SpeedMilliMin, s.SpeedMilliMax
	}
	if s.SpeedMin != 0 || s.SpeedMax != 0 {
		return int64(math.Round(s.SpeedMin * 1000.0)), int64(math.Round(s.SpeedMax * 1000.0))
	}
	return 1000, 1000
}

func (s *SpeechEntry) validateMM7TTS() error {
	if s.Units != "" && s.Units != SpeechUnitsWeighted {
		return fmt.Errorf("an %s entry registers units %q, want %q", s.Input, s.Units, SpeechUnitsWeighted)
	}
	if len(s.Voices) == 0 || !distinctNonEmpty(s.Voices) {
		return fmt.Errorf("an %s entry registers distinct non-empty voices", s.Input)
	}
	if s.Alphabet != "" {
		return fmt.Errorf("an %s entry registers no alphabet", s.Input)
	}
	if s.VoicePromptPolicy != "" || s.SpkEmbDim != 0 || s.CodebookSize != 0 || len(s.RefFrames) != 0 {
		return fmt.Errorf("an %s entry registers no voice_prompt shape or policy", s.Input)
	}
	if len(s.Languages) > 0 && !distinctNonEmpty(s.Languages) {
		return fmt.Errorf("an %s entry registers distinct non-empty languages", s.Input)
	}
	if s.SpeedMilliMin != 0 || s.SpeedMilliMax != 0 || s.SpeedMin != 0 || s.SpeedMax != 0 {
		lo, hi := s.effectiveSpeedMilliBounds()
		if lo < 250 || hi < lo || hi > 4000 {
			return fmt.Errorf("an %s entry speed_milli range [%d, %d] must satisfy 250 <= min <= max <= 4000", s.Input, lo, hi)
		}
	}
	return nil
}

// ParseMM7TTSSpeechInput parses an explicit mm7-tts-v1 speech order input (R3-9 H-5).
// Required fields: "text", "voice", "speed_milli", "seed" (plus "language" when the
// entry registers languages). Optional field: "instruct" ONLY when instruct_max_units > 0.
// Any field the entry cannot honour (phonemes, voice_prompt, unsupported language/instruct,
// empty voice, out-of-range speed_milli) is refused at CheckInput without silent defaults.
func ParseMM7TTSSpeechInput(raw []byte, speech SpeechEntry) (SpeechInput, error) {
	if !utf8.Valid(raw) {
		return SpeechInput{}, &InputError{ReasonInvalidUTF8}
	}
	if jsonTooDeep(raw) {
		return SpeechInput{}, &InputError{ReasonNotJSON}
	}
	if err := oneJSONObject(raw); err != nil {
		return SpeechInput{}, err
	}
	if duplicateAtAnyDepth(raw) {
		return SpeechInput{}, &InputError{ReasonDuplicateKey}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return SpeechInput{}, err
	}
	required := []string{"text", "voice", "speed_milli", "seed"}
	if len(speech.Languages) > 0 {
		required = []string{"text", "language", "voice", "speed_milli", "seed"}
	}
	var optional []string
	if speech.InstructMax > 0 {
		optional = []string{"instruct"}
	}
	for name := range members {
		if !slicesContains(required, name) && !slicesContains(optional, name) {
			return SpeechInput{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range required {
		if _, ok := members[name]; !ok {
			return SpeechInput{}, &InputError{ReasonMissingKey}
		}
	}
	present := presentIn(members, append(append([]string{}, required...), optional...))
	for _, name := range present {
		if name == "speed_milli" {
			if !looksLikeInteger(members[name]) {
				return SpeechInput{}, &InputError{ReasonWrongType}
			}
			continue
		}
		if !isJSONString(members[name]) {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
	}
	for _, name := range present {
		if name == "speed_milli" {
			continue
		}
		if !escapesArePaired(members[name]) {
			return SpeechInput{}, &InputError{ReasonInvalidUTF8}
		}
	}
	texts := map[string]string{}
	for _, name := range present {
		if name == "speed_milli" {
			continue
		}
		var v string
		if err := json.Unmarshal(members[name], &v); err != nil {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
		texts[name] = v
	}
	if texts["text"] == "" || strings.TrimSpace(texts["text"]) == "" {
		return SpeechInput{}, &InputError{ReasonTextEmpty}
	}
	if texts["voice"] == "" {
		return SpeechInput{}, &InputError{ReasonVoiceEmpty}
	}
	if instruct, ok := texts["instruct"]; ok && instruct == "" {
		return SpeechInput{}, &InputError{ReasonInstructEmpty}
	}
	seed := texts["seed"]
	if !seedText.MatchString(seed) {
		return SpeechInput{}, &InputError{ReasonSeedFormat}
	}
	seedVal, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || seedVal >= 1<<63 {
		return SpeechInput{}, &InputError{ReasonSeedRange}
	}
	speedMilli, err := strconv.ParseInt(string(bytes.TrimSpace(members["speed_milli"])), 10, 64)
	minSpeed, maxSpeed := speech.effectiveSpeedMilliBounds()
	if err != nil || speedMilli < minSpeed || speedMilli > maxSpeed {
		return SpeechInput{}, &InputError{ReasonSpeedRange}
	}
	prose := []string{texts["text"]}
	if instruct, ok := texts["instruct"]; ok {
		prose = append(prose, instruct)
	}
	for _, t := range prose {
		if hasControlCharacter(t) {
			return SpeechInput{}, &InputError{ReasonControlCharacter}
		}
	}
	formName := speech.Input
	if !isMM7SpeechForm(formName) {
		formName = SpeechInputMM7TTS
	}
	out := SpeechInput{
		Form:       formName,
		Text:       texts["text"],
		Language:   texts["language"],
		Voice:      texts["voice"],
		SpeedMilli: speedMilli,
		Seed:       seedVal,
	}
	if instruct, ok := texts["instruct"]; ok {
		out.Instruct = &instruct
	}
	return out, nil
}

func checkMM7TTSInput(speech SpeechEntry, input SpeechInput) error {
	if len(speech.Languages) > 0 {
		if !slicesContains(speech.Languages, input.Language) {
			return &RequestError{ReasonLanguageNotRegistered}
		}
	} else if input.Language != "" {
		return &InputError{ReasonUnknownKey}
	}
	if !slicesContains(speech.Voices, input.Voice) {
		return &RequestError{ReasonVoiceNotRegistered}
	}
	if input.Instruct != nil {
		if speech.InstructMax == 0 {
			return &InputError{ReasonUnknownKey}
		}
		if SpeechTextUnits(*input.Instruct) > speech.InstructMax {
			return &RequestError{ReasonInstructTooLong}
		}
	}
	minSpeed, maxSpeed := speech.effectiveSpeedMilliBounds()
	if input.SpeedMilli < minSpeed || input.SpeedMilli > maxSpeed {
		return &InputError{ReasonSpeedRange}
	}
	return nil
}

// checkQwenInput applies the registry rules of a text-form input (§4), in order: language, voice (qwen-custom),
// instruct length, then the voice profile (qwen-clone).
func checkQwenInput(speech SpeechEntry, input SpeechInput) error {
	if !slicesContains(speech.Languages, input.Language) {
		return &RequestError{ReasonLanguageNotRegistered}
	}
	if speech.Input == SpeechInputQwenCustom && !slicesContains(speech.Voices, input.Voice) {
		return &RequestError{ReasonVoiceNotRegistered}
	}
	if input.Instruct != nil && SpeechTextUnits(*input.Instruct) > speech.InstructMax {
		return &RequestError{ReasonInstructTooLong}
	}
	if !isQwenCloneForm(speech.Input) {
		return nil
	}
	effPolicy := speech.VoicePromptPolicy
	if speech.Input == SpeechInputQwenCloneCAS {
		effPolicy = VoicePromptPolicyADR0047
	}
	if effPolicy == VoicePromptPolicyADR0047 && input.VoicePrompt != nil {
		return &InputError{ReasonInlineVoicePromptForbidden}
	}
	if effPolicy == VoicePromptPolicyLegacy && input.VoicePromptSHA256 != "" {
		return &InputError{ReasonUnknownKey}
	}
	if input.VoicePromptSHA256 != "" {
		if !isLowerHex(input.VoicePromptSHA256) || len(input.VoicePromptSHA256) != RequestIDSize {
			return &InputError{ReasonVoicePromptSHA256Invalid}
		}
		return nil
	}
	if input.VoicePrompt == nil {
		return &InputError{ReasonVoicePromptMalformed}
	}
	return CheckVoicePrompt(speech, *input.VoicePrompt)
}

// bf16Float is the value of a bf16 bit pattern.
func bf16Float(bits uint16) float64 { return float64(math.Float32frombits(uint32(bits) << 16)) }

// CheckVoicePrompt is the CPU structural check of a parsed voice profile against its entry (§4), in order: the
// embedding's size, every value within the registered magnitude, the transcript's length, the reference length in
// frames, every code below the codebook size. It runs before any GPU work.
func CheckVoicePrompt(speech SpeechEntry, prompt VoicePrompt) error {
	if uint64(len(prompt.spk)) != 2*speech.SpkEmbDim {
		return &RequestError{ReasonSpkEmbDim}
	}
	if speech.SpkEmbAbsMax == nil {
		return &RequestError{ReasonSpkEmbOutOfRange}
	}
	for i := 0; i+1 < len(prompt.spk); i += 2 {
		if math.Abs(bf16Float(binary.LittleEndian.Uint16(prompt.spk[i:]))) > float64(*speech.SpkEmbAbsMax) {
			return &RequestError{ReasonSpkEmbOutOfRange}
		}
	}
	if prompt.Mode != VoicePromptICL {
		return nil
	}
	if SpeechTextUnits(*prompt.RefText) > speech.RefTextMaxUnits {
		return &RequestError{ReasonRefTextTooLong}
	}
	frames := uint64(len(prompt.codes)) / (2 * QwenCodebooks)
	if len(speech.RefFrames) < 2 || frames < speech.RefFrames[0] || frames > speech.RefFrames[1] {
		return &RequestError{ReasonRefFramesOutOfRange}
	}
	for i := 0; i+1 < len(prompt.codes); i += 2 {
		if uint64(binary.LittleEndian.Uint16(prompt.codes[i:])) >= speech.CodebookSize {
			return &RequestError{ReasonRefCodesOutOfRange}
		}
	}
	return nil
}

// validateQwen checks the members a text-form speech block registers (§2).
func (s *SpeechEntry) validateQwen() error {
	if s.Units != SpeechUnitsWeighted {
		return fmt.Errorf("a text-form speech entry registers units %q, want %q", s.Units, SpeechUnitsWeighted)
	}
	if len(s.Languages) == 0 || !distinctNonEmpty(s.Languages) {
		return errors.New("a text-form speech entry registers distinct non-empty languages")
	}
	if s.Alphabet != "" {
		return fmt.Errorf("speech input form %q registers no alphabet", s.Input)
	}
	if s.VoicePromptPolicy != "" && s.VoicePromptPolicy != VoicePromptPolicyADR0047 && s.VoicePromptPolicy != VoicePromptPolicyLegacy {
		return fmt.Errorf("speech voice_prompt_policy %q is not supported", s.VoicePromptPolicy)
	}
	switch s.Input {
	case SpeechInputQwenCustom:
		if len(s.Voices) == 0 || !distinctNonEmpty(s.Voices) {
			return errors.New("a qwen-custom entry registers distinct non-empty voices")
		}
	default:
		if len(s.Voices) != 0 {
			return fmt.Errorf("speech input form %q registers no voices", s.Input)
		}
	}
	if !isQwenCloneForm(s.Input) {
		if s.VoicePromptPolicy != "" {
			return fmt.Errorf("speech input form %q registers no voice_prompt_policy", s.Input)
		}
		if s.InstructMax == 0 {
			return fmt.Errorf("speech input form %q registers a positive instruct_max_units", s.Input)
		}
		return nil
	}
	if s.Input == SpeechInputQwenCloneCAS && s.VoicePromptPolicy == VoicePromptPolicyLegacy {
		return fmt.Errorf("speech input form %q forbids legacy voice_prompt_policy", s.Input)
	}
	isADR0047 := s.Input == SpeechInputQwenCloneCAS || s.VoicePromptPolicy == VoicePromptPolicyADR0047
	if isADR0047 {
		if s.SpkEmbDim > 1<<16 || s.CodebookSize > 1<<16 {
			return errors.New("a qwen-clone entry registers voice profile shape out of range")
		}
		if s.SpkEmbAbsMax != nil && *s.SpkEmbAbsMax == 0 {
			return errors.New("a qwen-clone entry registers a positive spk_emb_abs_max")
		}
		if len(s.RefFrames) != 0 && (len(s.RefFrames) != 2 || s.RefFrames[0] == 0 || s.RefFrames[0] > s.RefFrames[1]) {
			return errors.New("a qwen-clone entry registers ref_frames as [min, max], 0 < min <= max")
		}
		return nil
	}
	switch {
	case s.SpkEmbDim == 0 || s.SpkEmbDim > 1<<16:
		return errors.New("a qwen-clone entry registers a positive spk_emb_dim")
	case s.SpkEmbAbsMax == nil || *s.SpkEmbAbsMax == 0:
		return errors.New("a qwen-clone entry registers a positive spk_emb_abs_max")
	case s.CodebookSize == 0 || s.CodebookSize > 1<<16:
		return errors.New("a qwen-clone entry registers codebook_size")
	case len(s.RefFrames) != 2 || s.RefFrames[0] == 0 || s.RefFrames[0] > s.RefFrames[1]:
		return errors.New("a qwen-clone entry registers ref_frames as [min, max], 0 < min <= max")
	case s.RefTextMaxUnits == 0:
		return errors.New("a qwen-clone entry registers a positive ref_text_max_units")
	}
	return nil
}

func distinctNonEmpty(list []string) bool {
	seen := map[string]bool{}
	for _, item := range list {
		if item == "" || seen[item] {
			return false
		}
		seen[item] = true
	}
	return true
}

// --- the request ------------------------------------------------------------------

type voicePromptJSON struct {
	Mode     string  `json:"mode"`
	SpkEmb   string  `json:"spk_emb"`
	RefCodes *string `json:"ref_codes,omitempty"`
	RefText  *string `json:"ref_text,omitempty"`
}

type qwenRequestJSON struct {
	Model             string           `json:"model"`
	MaxUnits          uint64           `json:"max_units"`
	RequestID         string           `json:"request_id"`
	Text              string           `json:"text"`
	Language          string           `json:"language,omitempty"`
	Voice             string           `json:"voice,omitempty"`
	Instruct          *string          `json:"instruct,omitempty"`
	SpeedMilli        int64            `json:"speed_milli,omitempty"`
	VoicePrompt       *voicePromptJSON `json:"voice_prompt,omitempty"`
	VoicePromptSHA256 string           `json:"voice_prompt_sha256,omitempty"`
	Seed              uint64           `json:"seed"`
}

func (r Request) marshalQwen() ([]byte, error) {
	s := r.Speech
	out := qwenRequestJSON{Model: r.Model, MaxUnits: s.MaxUnits, RequestID: r.RequestID, Text: s.Text, Language: s.Language,
		Voice: s.Voice, Instruct: s.Instruct, SpeedMilli: s.SpeedMilli, Seed: r.Seed}
	if s.VoicePromptSHA256 != "" {
		out.VoicePromptSHA256 = s.VoicePromptSHA256
	} else if s.VoicePrompt != nil {
		p := s.VoicePrompt
		out.VoicePrompt = &voicePromptJSON{Mode: p.Mode, SpkEmb: p.SpkEmb, RefCodes: p.RefCodes, RefText: p.RefText}
	}
	return json.Marshal(out)
}

func unmarshalQwenRequest(raw []byte) (Request, error) {
	var q qwenRequestJSON
	if err := json.Unmarshal(raw, &q); err != nil {
		return Request{}, err
	}
	if q.Seed >= 1<<63 {
		return Request{}, &InputError{ReasonSeedRange}
	}
	speech := &SpeechRequest{
		MaxUnits: q.MaxUnits, Text: q.Text, Language: q.Language, Voice: q.Voice,
		Instruct: q.Instruct, SpeedMilli: q.SpeedMilli, VoicePromptSHA256: q.VoicePromptSHA256,
	}
	switch {
	case q.SpeedMilli > 0:
		speech.Form = SpeechInputMM7TTS
	case q.VoicePrompt != nil:
		speech.Form = SpeechInputQwenClone
		p := q.VoicePrompt
		speech.VoicePrompt = &VoicePrompt{Mode: p.Mode, SpkEmb: p.SpkEmb, RefCodes: p.RefCodes, RefText: p.RefText}
	case q.VoicePromptSHA256 != "":
		speech.Form = SpeechInputQwenClone
	case q.Voice != "":
		speech.Form = SpeechInputQwenCustom
	default:
		speech.Form = SpeechInputQwenDesign
	}
	return Request{Model: q.Model, RequestID: q.RequestID, Seed: q.Seed, Speech: speech}, nil
}
