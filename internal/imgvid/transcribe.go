package imgvid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SpeechInputTranscribeV1 is the speech.input value of an ADR-0047 SPEECH_TRANSCRIBE_V1 ASR registry entry.
const SpeechInputTranscribeV1 = "speech-transcribe-v1"

// MediaTypeJSON is the media type of a delivered SPEECH_TRANSCRIBE_V1 .transcript.json file.
const MediaTypeJSON = "application/json"

// Rejection reasons of a SPEECH_TRANSCRIBE_V1 order input and request.
const (
	ReasonInlineAudioForbidden  = "inline_audio_forbidden"
	ReasonAudioHashFormat       = "audio_hash_format"
	ReasonTaskNotSupported      = "task_not_supported"
	ReasonLanguageEmpty         = "language_empty"
	ReasonTemperatureMustBeZero = "temperature_must_be_zero"
)

// TranscribeEntry is the `transcribe` block of an ASR registry entry.
type TranscribeEntry struct {
	Languages        []string `json:"languages"`
	Tasks            []string `json:"tasks"`
	NMels            uint64   `json:"n_mels"`
	ChunkSeconds     uint64   `json:"chunk_seconds"`
	TemperatureMilli int64    `json:"temperature_milli"`
}

func (t *TranscribeEntry) validate() error {
	if t == nil {
		return errors.New("a speech-transcribe-v1 entry registers a transcribe block")
	}
	if len(t.Languages) == 0 || !distinctNonEmpty(t.Languages) {
		return errors.New("a speech-transcribe-v1 entry registers distinct non-empty languages")
	}
	if len(t.Tasks) == 0 || !distinctNonEmpty(t.Tasks) {
		return errors.New("a speech-transcribe-v1 entry registers distinct non-empty tasks")
	}
	for _, task := range t.Tasks {
		if task != "transcribe" && task != "translate" {
			return fmt.Errorf("speech-transcribe-v1 task %q is not supported", task)
		}
	}
	if t.NMels == 0 || t.ChunkSeconds == 0 {
		return errors.New("a speech-transcribe-v1 entry registers positive n_mels and chunk_seconds")
	}
	if t.TemperatureMilli != 0 {
		return errors.New("a speech-transcribe-v1 entry registers temperature_milli = 0")
	}
	return nil
}

// TranscribeInput is one parsed SPEECH_TRANSCRIBE_V1 order input.
type TranscribeInput struct {
	AudioSHA256      string
	Language         string
	Task             string
	TemperatureMilli int64
}

var (
	transcribeInputKeys  = []string{"audio_sha256", "language", "task", "temperature_milli"}
	transcribeTasks      = []string{"transcribe", "translate"}
	transcriptFileFields = []string{"audio_sha256", "language", "model", "segments", "task", "text"}
)

// ParseTranscribeInput reads and strictly validates the 4-key order input bytes of a SPEECH_TRANSCRIBE_V1 order.
func ParseTranscribeInput(raw []byte) (TranscribeInput, error) {
	if !utf8.Valid(raw) {
		return TranscribeInput{}, &InputError{ReasonInvalidUTF8}
	}
	if jsonTooDeep(raw) {
		return TranscribeInput{}, &InputError{ReasonNotJSON}
	}
	if err := oneJSONObject(raw); err != nil {
		return TranscribeInput{}, err
	}
	if duplicateAtAnyDepth(raw) {
		return TranscribeInput{}, &InputError{ReasonDuplicateKey}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return TranscribeInput{}, err
	}
	for _, forbidden := range []string{"audio", "audio_b64", "audio_bytes"} {
		if _, ok := members[forbidden]; ok {
			return TranscribeInput{}, &InputError{ReasonInlineAudioForbidden}
		}
	}
	for name := range members {
		if !slicesContains(transcribeInputKeys, name) {
			return TranscribeInput{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range transcribeInputKeys {
		if _, ok := members[name]; !ok {
			return TranscribeInput{}, &InputError{ReasonMissingKey}
		}
	}
	for _, name := range []string{"audio_sha256", "language", "task"} {
		if !isJSONString(members[name]) {
			return TranscribeInput{}, &InputError{ReasonWrongType}
		}
	}
	if !looksLikeInteger(members["temperature_milli"]) {
		return TranscribeInput{}, &InputError{ReasonWrongType}
	}
	for _, name := range []string{"audio_sha256", "language", "task"} {
		if !escapesArePaired(members[name]) {
			return TranscribeInput{}, &InputError{ReasonInvalidUTF8}
		}
	}
	var out TranscribeInput
	for _, item := range []struct {
		name string
		dst  *string
	}{
		{"audio_sha256", &out.AudioSHA256},
		{"language", &out.Language},
		{"task", &out.Task},
	} {
		if err := json.Unmarshal(members[item.name], item.dst); err != nil {
			return TranscribeInput{}, &InputError{ReasonWrongType}
		}
	}
	if !isLowerHex(out.AudioSHA256) || len(out.AudioSHA256) != RequestIDSize {
		return TranscribeInput{}, &InputError{ReasonAudioHashFormat}
	}
	if !slicesContains(transcribeTasks, out.Task) {
		return TranscribeInput{}, &InputError{ReasonTaskNotSupported}
	}
	if out.Language == "" {
		return TranscribeInput{}, &InputError{ReasonLanguageEmpty}
	}
	tempMilli, err := strconv.ParseInt(string(bytes.TrimSpace(members["temperature_milli"])), 10, 64)
	if err != nil || tempMilli != 0 {
		return TranscribeInput{}, &InputError{ReasonTemperatureMustBeZero}
	}
	out.TemperatureMilli = 0
	return out, nil
}

// TranscribeRequest holds the members of a SPEECH_TRANSCRIBE_V1 checker request.
// MarshalJSON writes the exact 7-member JSON shape expected by ivc_audio (order.py / transcribe.py).
type TranscribeRequest struct {
	MaxChunks        uint64
	WorkUnits        uint64
	TaskType         string
	AudioSHA256      string
	Language         string
	Task             string
	TemperatureMilli int64
}

type transcribeRequestJSON struct {
	Model            string `json:"model"`
	MaxChunks        uint64 `json:"max_chunks"`
	RequestID        string `json:"request_id"`
	AudioSHA256      string `json:"audio_sha256"`
	Language         string `json:"language"`
	Task             string `json:"task"`
	TemperatureMilli int64  `json:"temperature_milli"`
}

func (r Request) marshalTranscribe() ([]byte, error) {
	t := r.Transcribe
	return json.Marshal(transcribeRequestJSON{
		Model:            r.Model,
		MaxChunks:        t.MaxChunks,
		RequestID:        r.RequestID,
		AudioSHA256:      t.AudioSHA256,
		Language:         t.Language,
		Task:             t.Task,
		TemperatureMilli: t.TemperatureMilli,
	})
}

func unmarshalTranscribeRequest(raw []byte) (Request, error) {
	var t transcribeRequestJSON
	if err := json.Unmarshal(raw, &t); err != nil {
		return Request{}, err
	}
	return Request{
		Model:     t.Model,
		RequestID: t.RequestID,
		Transcribe: &TranscribeRequest{
			MaxChunks:        t.MaxChunks,
			TaskType:         "TASK_TYPE_SPEECH_TRANSCRIPTION",
			AudioSHA256:      t.AudioSHA256,
			Language:         t.Language,
			Task:             t.Task,
			TemperatureMilli: t.TemperatureMilli,
		},
	}, nil
}

// AssembleTranscribeRequest validates a parsed SPEECH_TRANSCRIBE_V1 input against the registry and builds the Request.
func AssembleTranscribeRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input TranscribeInput) (Request, error) {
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
	if !entry.IsTranscribe() || entry.Transcribe == nil {
		return Request{}, &RequestError{ReasonSpecTaskTypeMismatch}
	}
	if !slicesContains(entry.Transcribe.Languages, input.Language) {
		return Request{}, &RequestError{ReasonLanguageNotRegistered}
	}
	if !slicesContains(entry.Transcribe.Tasks, input.Task) {
		return Request{}, &RequestError{ReasonTaskNotSupported}
	}
	if input.TemperatureMilli != 0 {
		return Request{}, &InputError{ReasonTemperatureMustBeZero}
	}
	requestID := strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return Request{}, fmt.Errorf("task ID must be %d hex characters, got %q", RequestIDSize, taskID)
	}
	return Request{
		Model:     name,
		RequestID: requestID,
		Transcribe: &TranscribeRequest{
			MaxChunks:        spec.MaxChunks,
			WorkUnits:        workUnits,
			TaskType:         "TASK_TYPE_SPEECH_TRANSCRIPTION",
			AudioSHA256:      input.AudioSHA256,
			Language:         input.Language,
			Task:             input.Task,
			TemperatureMilli: 0,
		},
	}, nil
}

// BuildTranscribeRequest parses a SPEECH_TRANSCRIBE_V1 order input and assembles its checker request.
func BuildTranscribeRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input []byte) (Request, error) {
	name, err := registry.EntryForRegistration(registrationHash)
	if err != nil {
		return Request{}, &RequestError{ReasonWorkUnitsNotRegistered}
	}
	entry, err := registry.Entry(name)
	if err != nil {
		return Request{}, err
	}
	if !entry.IsTranscribe() {
		return Request{}, &RequestError{ReasonSpecTaskTypeMismatch}
	}
	parsed, err := ParseTranscribeInput(input)
	if err != nil {
		return Request{}, err
	}
	return AssembleTranscribeRequest(registry, registrationHash, workUnits, taskType, taskID, parsed)
}

// TranscribeFileLeafHash computes the ASR1 file leaf hash:
//
//	SHA-256(0x00 || "ASR1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || SHA-256(file))
func TranscribeFileLeafHash(requestID string, file []byte) ([32]byte, error) {
	return fileLeafHash("ASR1", requestID, file)
}

// TranscribeLeafCount returns the commitment tree leaf count of a SPEECH_TRANSCRIBE_V1 transcript:
// head leaf + 1 leaf per 30s segment + file leaf = len(segments) + 2.
func TranscribeLeafCount(segmentCount uint64) (uint64, error) {
	if segmentCount == 0 {
		return 0, errors.New("a delivered transcript has at least one segment")
	}
	return segmentCount + 2, nil
}

// CanonicalTranscriptSegments validates a delivered .transcript.json UTF-8 JSON document (exact 6 keys
// {"audio_sha256","language","model","segments","task","text"} and 1 <= len(segments) <= maxChunks)
// and returns len(segments).
func CanonicalTranscriptSegments(file []byte, request Request, maxChunks uint64) (uint64, error) {
	if !utf8.Valid(file) {
		return 0, errors.New("delivered transcript JSON is not valid UTF-8")
	}
	if jsonTooDeep(file) {
		return 0, errors.New("delivered transcript JSON exceeds maximum nesting depth")
	}
	if err := oneJSONObject(file); err != nil {
		return 0, fmt.Errorf("delivered transcript is not a single JSON object: %w", err)
	}
	if duplicateAtAnyDepth(file) {
		return 0, errors.New("delivered transcript JSON contains duplicate object keys")
	}
	members, err := objectMembers(file)
	if err != nil {
		return 0, fmt.Errorf("parse delivered transcript object: %w", err)
	}
	if len(members) != len(transcriptFileFields) {
		return 0, fmt.Errorf("delivered transcript JSON has %d keys, want %d", len(members), len(transcriptFileFields))
	}
	for _, key := range transcriptFileFields {
		if _, ok := members[key]; !ok {
			return 0, fmt.Errorf("delivered transcript JSON is missing required key %q", key)
		}
	}
	for _, key := range []string{"audio_sha256", "language", "model", "task", "text"} {
		if !isJSONString(members[key]) || !escapesArePaired(members[key]) {
			return 0, fmt.Errorf("delivered transcript field %q must be a valid UTF-8 JSON string", key)
		}
	}
	var audioSHA, language, model, task, text string
	for _, item := range []struct {
		key string
		dst *string
	}{
		{"audio_sha256", &audioSHA},
		{"language", &language},
		{"model", &model},
		{"task", &task},
		{"text", &text},
	} {
		if err := json.Unmarshal(members[item.key], item.dst); err != nil {
			return 0, fmt.Errorf("decode delivered transcript field %q: %w", item.key, err)
		}
	}
	segRaw := bytes.TrimSpace(members["segments"])
	if len(segRaw) < 2 || segRaw[0] != '[' {
		return 0, errors.New("delivered transcript field \"segments\" must be a JSON array")
	}
	var segments []json.RawMessage
	if err := json.Unmarshal(segRaw, &segments); err != nil {
		return 0, fmt.Errorf("decode delivered transcript segments: %w", err)
	}
	if len(segments) == 0 {
		return 0, errors.New("delivered transcript must contain at least 1 segment")
	}
	segCount := uint64(len(segments))
	if maxChunks > 0 && segCount > maxChunks {
		return 0, fmt.Errorf("delivered transcript has %d segments, exceeds spec max_chunks %d", segCount, maxChunks)
	}
	if request.Model != "" && model != request.Model {
		return 0, fmt.Errorf("delivered transcript model %q does not match request model %q", model, request.Model)
	}
	if request.Transcribe != nil {
		if request.Transcribe.AudioSHA256 != "" && audioSHA != request.Transcribe.AudioSHA256 {
			return 0, fmt.Errorf("delivered transcript audio_sha256 %q does not match request %q", audioSHA, request.Transcribe.AudioSHA256)
		}
		if request.Transcribe.Task != "" && task != request.Transcribe.Task {
			return 0, fmt.Errorf("delivered transcript task %q does not match request %q", task, request.Transcribe.Task)
		}
	}
	return segCount, nil
}

// TranscribeRootFromFilePath validates a delivered .transcript.json and rebuilds its ASR1 anchor root.
func TranscribeRootFromFilePath(request Request, file []byte, maxChunks uint64, path [][32]byte) (root [32]byte, leaves uint64, err error) {
	segCount, err := CanonicalTranscriptSegments(file, request, maxChunks)
	if err != nil {
		return [32]byte{}, 0, err
	}
	leaves, err = TranscribeLeafCount(segCount)
	if err != nil {
		return [32]byte{}, 0, err
	}
	leaf, err := TranscribeFileLeafHash(request.RequestID, file)
	if err != nil {
		return [32]byte{}, 0, err
	}
	if len(path) > MaxFilePathLength {
		return [32]byte{}, 0, fmt.Errorf("audit path has %d siblings, at most %d are accepted", len(path), MaxFilePathLength)
	}
	root, err = rootFromPath(leaf, leaves-1, leaves, path)
	return root, leaves, err
}

func (e Entry) maxTranscribeChunks(request Request) uint64 {
	if request.Transcribe != nil && request.Transcribe.MaxChunks > 0 {
		return request.Transcribe.MaxChunks
	}
	var maxChunks uint64
	for _, spec := range e.Specs {
		if spec.MaxChunks > maxChunks {
			maxChunks = spec.MaxChunks
		}
	}
	return maxChunks
}
