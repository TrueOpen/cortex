package imgvid

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Speech generation (wire docs/ANCHOR_SPEECH_GENERATION_V1.md): a text-to-speech order is served and audited as an
// image or video order is, by the same checker program, registry file, receipt, opening and panel. What differs is
// here: the order input, the registry entry and its specs, the request, the delivered WAV and the tree its file
// leaf sits in. A speech checker recomputes the whole order, so the two recorded sample values map to no step.

// KindSpeech is the `kind` of a speech registry entry (§2).
const KindSpeech = "speech"

// SpeechInputPhonemes is the phoneme input form a speech entry may register (§2).
const SpeechInputPhonemes = "phonemes"

// SpeechInputMM7TTS and SpeechInputMM7Speech are the explicit MM7 V1 TTS order-input forms for M16..M19 (R3-9 H-5).
const (
	SpeechInputMM7TTS    = "mm7-tts-v1"
	SpeechInputMM7Speech = "mm7-speech-v1"
)

func isMM7SpeechForm(form string) bool {
	return form == SpeechInputMM7TTS || form == SpeechInputMM7Speech
}

// MediaTypeWAV is the media type a speech order's delivered file is uploaded with (§5).
const MediaTypeWAV = "audio/wav"

// SpeechEntry is the `speech` block of a speech registry entry (§2).
type SpeechEntry struct {
	Input        string   `json:"input"`
	SampleRate   uint64   `json:"sample_rate"`
	Channels     uint64   `json:"channels"`
	ChunkSamples uint64   `json:"chunk_samples"`
	Voices       []string `json:"voices"`
	Alphabet     string   `json:"alphabet"`

	// The members of the text input forms (§2): the length unit, the languages an order may name, the longest
	// instruction, optional MM7 speed bounds (milli-units, e.g. 1000 = 1.0x), and for qwen-clone the voice
	// profile's shape and bounds. Lengths are in weighted units.
	Units             string   `json:"units"`
	Languages         []string `json:"languages"`
	InstructMax       uint64   `json:"instruct_max_units"`
	SpeedMilliMin     int64    `json:"speed_milli_min,omitempty"`
	SpeedMilliMax     int64    `json:"speed_milli_max,omitempty"`
	SpeedMin          float64  `json:"speed_min,omitempty"`
	SpeedMax          float64  `json:"speed_max,omitempty"`
	SpkEmbDim         uint64   `json:"spk_emb_dim"`
	SpkEmbAbsMax      *uint64  `json:"spk_emb_abs_max"`
	CodebookSize      uint64   `json:"codebook_size"`
	RefFrames         []uint64 `json:"ref_frames"`
	RefTextMaxUnits   uint64   `json:"ref_text_max_units"`
	VoicePromptPolicy string   `json:"voice_prompt_policy,omitempty"`
}

func (s *SpeechEntry) validate() error {
	switch {
	case s == nil:
		return errors.New("a speech entry registers no speech block")
	case s.Input != SpeechInputPhonemes && !isQwenForm(s.Input) && !isMM7SpeechForm(s.Input) && s.Input != SpeechInputTranscribeV1:
		return fmt.Errorf("speech input form %q is not supported", s.Input)
	case s.SampleRate == 0 || s.SampleRate > 1<<31 || s.Channels == 0 || s.Channels > 255 || s.ChunkSamples == 0:
		return errors.New("speech sample_rate, channels and chunk_samples must be positive")
	case s.Input == SpeechInputTranscribeV1:
		if len(s.Voices) != 0 || s.Alphabet != "" {
			return errors.New("speech-transcribe-v1 registers neither voices nor alphabet")
		}
		return nil
	case isMM7SpeechForm(s.Input):
		return s.validateMM7TTS()
	case isQwenForm(s.Input):
		return s.validateQwen()
	case len(s.Voices) == 0 || s.Alphabet == "":
		return errors.New("a speech entry registers at least one voice and a non-empty alphabet")
	}
	seen := map[string]bool{}
	for _, voice := range s.Voices {
		if voice == "" || seen[voice] {
			return errors.New("speech voices must be distinct and non-empty")
		}
		seen[voice] = true
	}
	return nil
}

// The rejection reasons of the speech order input (§3), after the structural ones it shares with the image input.
const (
	ReasonPhonemesEmpty = "phonemes_empty"
	ReasonVoiceEmpty    = "voice_empty"
	ReasonSpeedRange    = "speed_range"
)

// The refusals of a speech request that need the registry (§4), after the two every order shares.
const (
	ReasonVoiceNotRegistered   = "voice_not_registered"
	ReasonPhonemeNotInAlphabet = "phoneme_not_in_alphabet"
	ReasonLengthNotInSpec      = "length_not_in_spec"
)

// SpeechInput is one parsed speech order input: phonemes and voice for the phonemes form; text, language and the
// members of its form for a text form (Form names it, empty for phonemes).
type SpeechInput struct {
	Phonemes string
	Voice    string
	Seed     uint64

	Form              string
	Text              string
	Language          string
	Instruct          *string
	SpeedMilli        int64
	VoicePrompt       *VoicePrompt
	VoicePromptSHA256 string `json:"voice_prompt_sha256,omitempty"`
}

var speechInputKeys = []string{"phonemes", "voice", "seed"}

// ParseSpeechInput reads the order input bytes of a speech order (§3). Every failure is an *InputError naming the
// first rule broken, in the contract's order. The rules that need the registry (the voice list, the alphabet, the
// length tier) are AssembleSpeechRequest's.
func ParseSpeechInput(raw []byte) (SpeechInput, error) {
	if !utf8.Valid(raw) {
		return SpeechInput{}, &InputError{ReasonInvalidUTF8}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return SpeechInput{}, &InputError{ReasonNotJSON}
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return SpeechInput{}, &InputError{ReasonNotJSON}
	}
	if _, ok := document.(map[string]any); !ok {
		return SpeechInput{}, &InputError{ReasonNotObject}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return SpeechInput{}, err
	}
	for name := range members {
		if !slicesContains(speechInputKeys, name) {
			return SpeechInput{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range speechInputKeys {
		if _, ok := members[name]; !ok {
			return SpeechInput{}, &InputError{ReasonMissingKey}
		}
	}
	var input SpeechInput
	var seed string
	texts := map[string]*string{"phonemes": &input.Phonemes, "voice": &input.Voice, "seed": &seed}
	for _, name := range speechInputKeys {
		if !isJSONString(members[name]) {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
	}
	for _, name := range speechInputKeys {
		if !escapesArePaired(members[name]) {
			return SpeechInput{}, &InputError{ReasonInvalidUTF8}
		}
		if err := json.Unmarshal(members[name], texts[name]); err != nil {
			return SpeechInput{}, &InputError{ReasonWrongType}
		}
	}
	if input.Phonemes == "" {
		return SpeechInput{}, &InputError{ReasonPhonemesEmpty}
	}
	if input.Voice == "" {
		return SpeechInput{}, &InputError{ReasonVoiceEmpty}
	}
	if !seedText.MatchString(seed) {
		return SpeechInput{}, &InputError{ReasonSeedFormat}
	}
	value, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || value >= 1<<63 {
		return SpeechInput{}, &InputError{ReasonSeedRange}
	}
	input.Seed = value
	return input, nil
}

// SpeechUnits is the length of a phoneme input in units: its number of Unicode code points (§2).
func SpeechUnits(phonemes string) uint64 { return uint64(utf8.RuneCountInString(phonemes)) }

// AssembleSpeechRequest builds the checker request of a speech order (§4). A *RequestError names the first refusal,
// in the contract's order: W, the entry's kind against the task type, the voice, the alphabet, the length tier.
func AssembleSpeechRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input SpeechInput) (Request, error) {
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
	if !entry.IsSpeech() {
		// SpecForWorkUnits matched a speech task type to this entry only if it is a speech entry.
		return Request{}, &RequestError{ReasonSpecTaskTypeMismatch}
	}
	form := entry.Speech.Input
	if (input.Form == "") != (form == SpeechInputPhonemes) || (input.Form != "" && input.Form != form) {
		return Request{}, fmt.Errorf("a %q input does not match the entry's input form %q", input.Form, form)
	}
	if isMM7SpeechForm(form) {
		if err := checkMM7TTSInput(*entry.Speech, input); err != nil {
			return Request{}, err
		}
	} else if isQwenForm(form) {
		if err := checkQwenInput(*entry.Speech, input); err != nil {
			return Request{}, err
		}
	} else {
		if !slicesContains(entry.Speech.Voices, input.Voice) {
			return Request{}, &RequestError{ReasonVoiceNotRegistered}
		}
		for _, r := range input.Phonemes {
			if !strings.ContainsRune(entry.Speech.Alphabet, r) {
				return Request{}, &RequestError{ReasonPhonemeNotInAlphabet}
			}
		}
	}
	units := SpeechInputUnits(form, input)
	if units > spec.MaxUnits {
		return Request{}, &RequestError{ReasonLengthNotInSpec}
	}
	for _, other := range entry.Specs {
		// An order names the smallest open spec that fits its input.
		if other.WorkUnits != nil && other.MaxUnits < spec.MaxUnits && other.MaxUnits >= units {
			return Request{}, &RequestError{ReasonLengthNotInSpec}
		}
	}
	requestID := strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return Request{}, fmt.Errorf("task ID must be %d hex characters, got %q", RequestIDSize, taskID)
	}
	speech := &SpeechRequest{MaxUnits: spec.MaxUnits, Phonemes: input.Phonemes, Voice: input.Voice}
	if isQwenForm(form) || isMM7SpeechForm(form) {
		speech = &SpeechRequest{MaxUnits: spec.MaxUnits, Form: form, Text: input.Text, Language: input.Language,
			Voice: input.Voice, Instruct: input.Instruct, SpeedMilli: input.SpeedMilli,
			VoicePrompt: input.VoicePrompt, VoicePromptSHA256: input.VoicePromptSHA256}
	}
	return Request{Model: name, RequestID: requestID, Seed: input.Seed, Speech: speech}, nil
}

// BuildSpeechRequest parses a speech order's input by the input form of the entry the registration names and
// assembles its request. A registration that names no entry of the registry has no request
// (work_units_not_registered) before the input is read; an entry of another kind reads the input by the phonemes
// form and is refused for its kind.
func BuildSpeechRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input []byte) (Request, error) {
	name, err := registry.EntryForRegistration(registrationHash)
	if err != nil {
		return Request{}, &RequestError{ReasonWorkUnitsNotRegistered}
	}
	if entry, eErr := registry.Entry(name); eErr == nil && entry.IsSpeech() && entry.Speech != nil && isMM7SpeechForm(entry.Speech.Input) {
		parsed, pErr := ParseMM7TTSSpeechInput(input, *entry.Speech)
		if pErr != nil {
			return Request{}, pErr
		}
		return AssembleSpeechRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
	}
	form, policy := speechInputFormAndPolicy(registry, registrationHash)
	parsed, err := ParseSpeechInputFormWithPolicy(input, form, policy)
	if err != nil {
		return Request{}, err
	}
	return AssembleSpeechRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
}

// speechInputForm is the input form of the speech entry a profile's registration_hash names, or "" when there is
// none: an order then has no request for the reason AssembleSpeechRequest finds, and its input is read by the
// phonemes form as before.
func speechInputForm(registry Registry, registrationHash string) string {
	form, _ := speechInputFormAndPolicy(registry, registrationHash)
	return form
}

func speechInputFormAndPolicy(registry Registry, registrationHash string) (form, policy string) {
	name, err := registry.EntryForRegistration(registrationHash)
	if err != nil {
		return "", ""
	}
	entry, err := registry.Entry(name)
	if err != nil || !entry.IsSpeech() || entry.Speech == nil {
		return "", ""
	}
	return entry.Speech.Input, entry.Speech.VoicePromptPolicy
}

// BuildRequest parses an order's input by its task type and assembles the checker request. An *InputError or a
// *RequestError means the order has no request, which is the dispatch Builder's fault.
func BuildRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input []byte) (Request, error) {
	if taskType == SpeechTranscription {
		return BuildTranscribeRequest(registry, registrationHash, workUnits, taskType, taskID, input)
	}
	if taskType == SpeechGeneration {
		return BuildSpeechRequest(registry, registrationHash, workUnits, taskType, taskID, input)
	}
	if name, err := registry.EntryForRegistration(registrationHash); err == nil {
		if entry, err := registry.Entry(name); err == nil {
			if entry.OrderInput != nil {
				parsed, err := ParseRefInput(input, entry.OrderInput)
				if err != nil {
					return Request{}, err
				}
				return AssembleRefRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
			}
			parsed, err := ParseInputForEntry(input, entry)
			if err != nil {
				return Request{}, err
			}
			return AssembleRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
		}
	}
	parsed, err := ParseInput(input)
	if err != nil {
		return Request{}, err
	}
	return AssembleRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
}

// SpeechRequest holds the members of a speech request that an image or video request does not have (§4). Form is
// empty for the phonemes form; a text form carries text, language and the members its input has.
type SpeechRequest struct {
	MaxUnits uint64
	Phonemes string
	Voice    string

	Form              string
	Text              string
	Language          string
	Instruct          *string
	SpeedMilli        int64
	VoicePrompt       *VoicePrompt
	VoicePromptSHA256 string `json:"voice_prompt_sha256,omitempty"`
}

type speechRequestJSON struct {
	Model     string `json:"model"`
	MaxUnits  uint64 `json:"max_units"`
	RequestID string `json:"request_id"`
	Phonemes  string `json:"phonemes"`
	Voice     string `json:"voice"`
	Seed      uint64 `json:"seed"`
}

type diffusionRequestJSON struct {
	Model          string  `json:"model"`
	Width          uint64  `json:"width"`
	Height         uint64  `json:"height"`
	Frames         *uint64 `json:"frames"`
	Steps          uint64  `json:"steps"`
	N              uint64  `json:"n,omitempty"`
	RequestID      string  `json:"request_id"`
	Prompt         string  `json:"prompt"`
	NegativePrompt *string `json:"negative_prompt"`
	Seed           uint64  `json:"seed"`
	Guidance       float64 `json:"guidance"`
	StrengthMilli  uint64  `json:"strength_milli,omitempty"`
	// ReferenceImages is written only for a request of an order_input entry.
	ReferenceImages *[]string `json:"reference_images,omitempty"`
	// Loras is written only for a request of an entry with an order_input.lora block, so every other request is
	// byte for byte what it was.
	Loras *[]LoraRef `json:"loras,omitempty"`
}

// MarshalJSON writes the request in the shape of its kind: the six members of a speech request (§4), or the ten of
// an image or video request, exactly as before.
func (r Request) MarshalJSON() ([]byte, error) {
	if r.Transcribe != nil {
		return r.marshalTranscribe()
	}
	if r.Speech != nil && r.Speech.Form != "" {
		return r.marshalQwen()
	}
	if r.Speech != nil {
		return json.Marshal(speechRequestJSON{Model: r.Model, MaxUnits: r.Speech.MaxUnits, RequestID: r.RequestID,
			Phonemes: r.Speech.Phonemes, Voice: r.Speech.Voice, Seed: r.Seed})
	}
	var negPtr *string
	if !r.NegativePromptNil {
		neg := r.NegativePrompt
		negPtr = &neg
	}
	d := diffusionRequestJSON{Model: r.Model, Width: r.Width, Height: r.Height, Frames: r.Frames, Steps: r.Steps,
		RequestID: r.RequestID, Prompt: r.Prompt, NegativePrompt: negPtr, Seed: r.Seed, Guidance: r.Guidance,
		StrengthMilli: r.StrengthMilli}
	if r.N > 1 {
		d.N = r.N
	}
	if r.ReferenceImages != nil {
		refs := r.ReferenceImages
		d.ReferenceImages = &refs
	}
	if r.Loras != nil {
		loras := r.Loras
		d.Loras = &loras
	}
	return json.Marshal(d)
}

// UnmarshalJSON reads either shape; a request with a phonemes member is a speech request.
func (r *Request) UnmarshalJSON(raw []byte) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return err
	}
	if _, asr := probe["audio_sha256"]; asr {
		request, err := unmarshalTranscribeRequest(raw)
		if err != nil {
			return err
		}
		*r = request
		return nil
	}
	if _, text := probe["text"]; text {
		request, err := unmarshalQwenRequest(raw)
		if err != nil {
			return err
		}
		*r = request
		return nil
	}
	if _, speech := probe["phonemes"]; speech {
		var s speechRequestJSON
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		if s.Seed >= 1<<63 {
			return &InputError{ReasonSeedRange}
		}
		*r = Request{Model: s.Model, RequestID: s.RequestID, Seed: s.Seed,
			Speech: &SpeechRequest{MaxUnits: s.MaxUnits, Phonemes: s.Phonemes, Voice: s.Voice}}
		return nil
	}
	var d diffusionRequestJSON
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.Seed >= 1<<63 {
		return &InputError{ReasonSeedRange}
	}
	*r = Request{Model: d.Model, Width: d.Width, Height: d.Height, Frames: d.Frames, Steps: d.Steps, N: d.N, RequestID: d.RequestID,
		Prompt: d.Prompt, Seed: d.Seed, Guidance: d.Guidance, StrengthMilli: d.StrengthMilli}
	if d.NegativePrompt == nil {
		r.NegativePromptNil = true
	} else {
		r.NegativePrompt = *d.NegativePrompt
	}
	if d.ReferenceImages != nil {
		r.ReferenceImages = *d.ReferenceImages
	}
	if d.Loras != nil {
		r.Loras = *d.Loras
	}
	return nil
}

// --- the delivered WAV and its leaf ---------------------------------------------

const wavHeaderSize = 44

// CanonicalWAVFrames checks that file is the canonical WAV of §5 for the entry's channels and sample rate, and
// returns its number of sample frames: a 44-byte header followed by 16-bit little-endian PCM and nothing else, so
// that the file's bytes are fixed by its samples.
func CanonicalWAVFrames(file []byte, channels, sampleRate uint64) (uint64, error) {
	if channels == 0 || channels > 255 || sampleRate == 0 || sampleRate > 1<<31 {
		return 0, errors.New("the registered channels or sample rate cannot be written in a WAV header")
	}
	if len(file) <= wavHeaderSize {
		return 0, fmt.Errorf("a delivered WAV is at least %d bytes, got %d", wavHeaderSize+1, len(file))
	}
	data := uint64(len(file) - wavHeaderSize)
	if data%(channels*2) != 0 || data > 1<<32-37 {
		return 0, fmt.Errorf("the WAV carries %d bytes of samples, not a positive multiple of %d that fits the header", data, channels*2)
	}
	header := make([]byte, 0, wavHeaderSize)
	header = append(header, "RIFF"...)
	header = binary.LittleEndian.AppendUint32(header, uint32(36+data))
	header = append(header, "WAVEfmt "...)
	header = binary.LittleEndian.AppendUint32(header, 16)
	header = binary.LittleEndian.AppendUint16(header, 1)
	header = binary.LittleEndian.AppendUint16(header, uint16(channels))
	header = binary.LittleEndian.AppendUint32(header, uint32(sampleRate))
	header = binary.LittleEndian.AppendUint32(header, uint32(sampleRate*channels*2))
	header = binary.LittleEndian.AppendUint16(header, uint16(channels*2))
	header = binary.LittleEndian.AppendUint16(header, 16)
	header = append(header, "data"...)
	header = binary.LittleEndian.AppendUint32(header, uint32(data))
	if !bytes.Equal(file[:wavHeaderSize], header) {
		return 0, errors.New("the file does not start with the canonical WAV header of the registered channels and sample rate")
	}
	return data / (channels * 2), nil
}

// SpeechLeafCount is the number of leaves in the commitment tree of a speech request (§5): the head leaf, one leaf
// per PCM chunk and the file leaf, which is the last.
func SpeechLeafCount(sampleFrames, chunkSamples uint64) (uint64, error) {
	if sampleFrames == 0 || chunkSamples == 0 {
		return 0, errors.New("a speech file has at least one sample frame and a positive chunk size")
	}
	return (sampleFrames-1)/chunkSamples + 1 + 2, nil
}

// SpeechFileLeafHash is the leaf a delivered WAV hashes to: the file leaf of the image contract under the AUD1
// prefix.
func SpeechFileLeafHash(requestID string, file []byte) ([32]byte, error) {
	return fileLeafHash("AUD1", requestID, file)
}

func fileLeafHash(prefix, requestID string, file []byte) ([32]byte, error) {
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return [32]byte{}, fmt.Errorf("IVC request ID must be %d lowercase hex characters", RequestIDSize)
	}
	fileSum := sha256.Sum256(file)
	hasher := sha256.New()
	hasher.Write([]byte{leafPrefix})
	hasher.Write([]byte(prefix))
	hasher.Write([]byte{leafTypeFile})
	hasher.Write(binary.BigEndian.AppendUint32(nil, uint32(len(requestID))))
	hasher.Write([]byte(requestID))
	hasher.Write(binary.BigEndian.AppendUint32(nil, 0)) // the file leaf's index within its type
	hasher.Write(fileSum[:])
	var leaf [32]byte
	copy(leaf[:], hasher.Sum(nil))
	return leaf, nil
}

// SpeechRootFromFilePath recomputes the anchor root from a delivered WAV and its audit path, the check a Task
// Builder makes for a speech order (§5). The tree's size comes from the file's own sample count.
func SpeechRootFromFilePath(requestID string, file []byte, speech SpeechEntry, path [][32]byte) (root [32]byte, leaves uint64, err error) {
	frames, err := CanonicalWAVFrames(file, speech.Channels, speech.SampleRate)
	if err != nil {
		return [32]byte{}, 0, err
	}
	leaves, err = SpeechLeafCount(frames, speech.ChunkSamples)
	if err != nil {
		return [32]byte{}, 0, err
	}
	leaf, err := SpeechFileLeafHash(requestID, file)
	if err != nil {
		return [32]byte{}, 0, err
	}
	if len(path) > MaxFilePathLength {
		return [32]byte{}, 0, fmt.Errorf("audit path has %d siblings, at most %d are accepted", len(path), MaxFilePathLength)
	}
	root, err = rootFromPath(leaf, leaves-1, leaves, path)
	return root, leaves, err
}

// FileRoot recomputes the anchor root from the delivered file and its audit path by the entry's kind, and returns
// the number of leaves the tree has: fixed by the spec for an image or video entry, by the file's sample count for
// a speech entry.
func (e Entry) FileRoot(request Request, file []byte, path [][32]byte) (root [32]byte, leaves uint64, err error) {
	if e.IsTranscribe() {
		return TranscribeRootFromFilePath(request, file, e.maxTranscribeChunks(request), path)
	}
	if e.IsSpeech() {
		return SpeechRootFromFilePath(request.RequestID, file, *e.Speech, path)
	}
	if e.IsIVC4() {
		if request.Frames == nil {
			return [32]byte{}, 0, errors.New("an ivc4 video request must specify frames")
		}
		return IVC4RootFromFilePath(request.RequestID, file, request.Steps, e.CallsPerStep, *request.Frames, e.BLat, path)
	}
	leaves, err = LeafCount(request.Steps, e.CallsPerStep)
	if err != nil {
		return [32]byte{}, 0, err
	}
	root, err = RootFromFilePath(request.RequestID, file, request.Steps, e.CallsPerStep, path)
	return root, leaves, err
}

// CheckSpeechSampleCount is wire ANCHOR_SPEECH_GENERATION_V1 §5 item 2: a delivered WAV of a text-form entry holds
// whole model frames (samples_per_frame) and at most the frame cap of the request's spec (max_frames). The Task
// Builder refuses any other file, so a Worker checks it before it signs a receipt. Other entries pass.
func (e Entry) CheckSpeechSampleCount(request Request, sampleFrames uint64) error {
	if !e.IsSpeech() || e.Speech == nil {
		return nil
	}
	if isMM7SpeechForm(e.Speech.Input) {
		if request.Speech == nil {
			return errors.New("a speech entry's request carries no speech members")
		}
		if e.SamplesPerFrame == 0 {
			return nil
		}
		var spec *Spec
		for i := range e.Specs {
			if e.Specs[i].MaxUnits == request.Speech.MaxUnits {
				spec = &e.Specs[i]
				break
			}
		}
		if spec != nil && spec.MaxFrames > 0 && (sampleFrames%e.SamplesPerFrame != 0 || sampleFrames/e.SamplesPerFrame > spec.MaxFrames) {
			return fmt.Errorf("a WAV of %d sample frames is not whole frames of %d within the cap of %d frames",
				sampleFrames, e.SamplesPerFrame, spec.MaxFrames)
		}
		return nil
	}
	if !isQwenForm(e.Speech.Input) {
		return nil
	}
	if request.Speech == nil {
		return errors.New("a speech entry's request carries no speech members")
	}
	var spec *Spec
	for i := range e.Specs {
		if e.Specs[i].MaxUnits == request.Speech.MaxUnits {
			spec = &e.Specs[i]
			break
		}
	}
	switch {
	case spec == nil:
		return fmt.Errorf("the entry registers no spec of max_units %d", request.Speech.MaxUnits)
	case e.SamplesPerFrame == 0 || spec.MaxFrames == 0:
		return errors.New("a text-form speech entry registers samples_per_frame and each spec its max_frames")
	case sampleFrames%e.SamplesPerFrame != 0 || sampleFrames/e.SamplesPerFrame > spec.MaxFrames:
		return fmt.Errorf("a WAV of %d sample frames is not whole frames of %d within the cap of %d frames",
			sampleFrames, e.SamplesPerFrame, spec.MaxFrames)
	}
	return nil
}

// checkRequestKind refuses a request whose shape is not the one its task type and entry take.
func (e Entry) checkRequestKind(request Request, taskType TaskType) error {
	if e.IsTranscribe() || taskType == SpeechTranscription || request.Transcribe != nil {
		if !e.IsTranscribe() || taskType != SpeechTranscription || request.Transcribe == nil || request.Speech != nil {
			return fmt.Errorf("a %s request does not match its registry entry's kind", taskType)
		}
		return nil
	}
	if e.IsSpeech() != (taskType == SpeechGeneration) || e.IsSpeech() != (request.Speech != nil) {
		return fmt.Errorf("a %s request does not match its registry entry's kind", taskType)
	}
	if !e.IsSpeech() && (request.Frames == nil) != (taskType == ImageGeneration) {
		return fmt.Errorf("a %s request has frames=%v", taskType, request.Frames)
	}
	return nil
}
