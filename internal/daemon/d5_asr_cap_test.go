package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

func writeTestPCM16WAV(t *testing.T, dir, name string, durationMS uint64, spoofHeaderMS uint64) string {
	t.Helper()
	const sampleRate = uint32(16000)
	const byteRate = sampleRate * 2
	actualBytes := uint32((uint64(byteRate) * durationMS) / 1000)
	headerBytes := actualBytes
	if spoofHeaderMS > 0 {
		headerBytes = uint32((uint64(byteRate) * spoofHeaderMS) / 1000)
	}
	buf := make([]byte, 44+actualBytes)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], 36+headerBytes)
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1)
	binary.LittleEndian.PutUint16(buf[22:24], 1)
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], byteRate)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], headerBytes)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestD5ASRPaidDurationHardCapAndHeaderForwarding(t *testing.T) {
	dir := t.TempDir()

	// 1. Audio within paid budget (12s <= 30s) passes and reports exact 12,000 ms duration.
	okPath := writeTestPCM16WAV(t, dir, "ok-12s.wav", 12_000, 0)
	measured, err := enforceStagedASRAudioCap(okPath, 30_000)
	if err != nil {
		t.Fatalf("expected 12s WAV within 30s budget to pass, got %v", err)
	}
	if measured != 12_000 {
		t.Fatalf("measured = %d, want 12000", measured)
	}

	// 2. Audio exceeding paid budget (45s > 30s) is permanently refused before GPU decode.
	overPath := writeTestPCM16WAV(t, dir, "over-45s.wav", 45_000, 0)
	_, err = enforceStagedASRAudioCap(overPath, 30_000)
	if !errors.Is(err, ErrASRPaidDurationCapExceeded) || builderclient.IsRetryable(err) {
		t.Fatalf("expected permanent ErrASRPaidDurationCapExceeded, got %v", err)
	}

	// 3. Spoofed WAV header (2s actual bytes claiming 120s in header) is permanently refused.
	spoofPath := writeTestPCM16WAV(t, dir, "spoof.wav", 2_000, 120_000)
	_, err = enforceStagedASRAudioCap(spoofPath, 30_000)
	if !errors.Is(err, ErrASRPaidDurationCapExceeded) {
		t.Fatalf("expected spoofed WAV header to fail with ErrASRPaidDurationCapExceeded, got %v", err)
	}

	// 3b. Missing staged WAV file MUST fail closed (never silently return 0, nil).
	_, err = enforceStagedASRAudioCap(filepath.Join(dir, "missing.wav"), 30_000)
	if !errors.Is(err, ErrASRPaidDurationCapExceeded) {
		t.Fatalf("expected missing staged WAV to fail closed with ErrASRPaidDurationCapExceeded, got %v", err)
	}

	// 3c. Non-WAV file MUST fail closed when unified WAV transcoding is required.
	nonWAV := filepath.Join(dir, "not-wav.bin")
	if err := os.WriteFile(nonWAV, []byte("ID3\x04\x00\x00\x00\x00\x00\x00fake-mp3"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = enforceStagedASRAudioCap(nonWAV, 30_000)
	if !errors.Is(err, ErrASRPaidDurationCapExceeded) {
		t.Fatalf("expected non-WAV file to fail closed, got %v", err)
	}

	// 3d. autoHaltReason halts immediately on ErrASRPaidDurationCapExceeded so TaskRunner releases lease on 1st pass.
	if code, _ := autoHaltReason(err); code != "ASR_PAID_DURATION_CAP_EXCEEDED" {
		t.Fatalf("autoHaltReason = %q, want ASR_PAID_DURATION_CAP_EXCEEDED", code)
	}

	// 3e. Offer-stage CheckInput rejects over-cap WAV cleanly via *InputRefusal (IsInputRefusal == true -> DispatchRejectV1).
	entryRaw, err := json.Marshal(map[string]any{
		"kind":     "speech",
		"line":     "ASR-1",
		"engine":   "transcribe",
		"dtype":    "fp16",
		"delivery": "json-transcript-v1",
		"speech": map[string]any{
			"input":         "speech-transcribe-v1",
			"sample_rate":   16000,
			"channels":      1,
			"chunk_samples": 480000,
		},
		"transcribe": map[string]any{
			"languages":         []string{"auto", "en", "zh"},
			"tasks":             []string{"transcribe", "translate"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []map[string]any{
			{"max_chunks": 1, "batch_cap": 1, "work_units": 35},
			{"max_chunks": 4, "batch_cap": 1, "work_units": 140},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	envClass := []byte(`{"code":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","gpu":{"name":"L40S","sm_count":142}}`)
	envSum := sha256.Sum256(envClass)
	envClassID := hex.EncodeToString(envSum[:])
	regHash, err := imgvid.ModelID(envClassID, entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	regDoc, err := json.Marshal(map[string]any{
		"format":       imgvid.RegistryFormat,
		"env_class_id": envClassID,
		"env_class":    json.RawMessage(envClass),
		"models": map[string]json.RawMessage{
			"whisper-large-v3-turbo": entryRaw,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := imgvid.ParseRegistry(regDoc)
	if err != nil {
		t.Fatalf("ParseRegistry: %v", err)
	}
	assembleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"request":{"ok":true}}`))
	}))
	defer assembleSrv.Close()

	casDir := filepath.Join(dir, "static-cas")
	if err := os.MkdirAll(filepath.Join(casDir, "cas", "audio-in"), 0o700); err != nil {
		t.Fatal(err)
	}
	shaOK := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaOver := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	writeTestPCM16WAV(t, filepath.Join(casDir, "cas", "audio-in"), shaOK, 12_000, 0)
	writeTestPCM16WAV(t, filepath.Join(casDir, "cas", "audio-in"), shaOver, 45_000, 0)

	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:                   &imgvid.Service{BaseURL: assembleSrv.URL},
		Registry:                  reg,
		StateDir:                  filepath.Join(dir, "state"),
		PublicBaseURL:             "http://127.0.0.1:18080",
		CASDir:                    casDir,
		EnforceASRPaidDurationCap: true,
	})
	if err != nil {
		t.Fatalf("NewDiffusionWorker: %v", err)
	}
	taskID := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	// workUnits = 35 -> max_chunks = 1 -> 30,000 ms budget.
	okInput := []byte(`{"audio_sha256":"` + shaOK + `","language":"en","task":"transcribe","temperature_milli":0}`)
	if err := dw.CheckInput(context.Background(), regHash, 35, 10, taskID, okInput); err != nil {
		t.Fatalf("expected 12s WAV within 30s budget to pass CheckInput, got %v", err)
	}
	overInput := []byte(`{"audio_sha256":"` + shaOver + `","language":"en","task":"transcribe","temperature_milli":0}`)
	refuseErr := dw.CheckInput(context.Background(), regHash, 35, 10, taskID, overInput)
	if refuseErr == nil || !IsInputRefusal(refuseErr) {
		t.Fatalf("expected over-cap 45s WAV in CheckInput to return IsInputRefusal (order rejection), got %v", refuseErr)
	}
	missingInput := []byte(`{"audio_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","language":"en","task":"transcribe","temperature_milli":0}`)
	missingErr := dw.CheckInput(context.Background(), regHash, 35, 10, taskID, missingInput)
	if missingErr == nil || !IsInputRefusal(missingErr) {
		t.Fatalf("expected missing WAV in CheckInput to fail closed via IsInputRefusal, got %v", missingErr)
	}

	// 4. Transcript segment end timestamp fallback parser.
	segMS := transcriptMaxSegmentEndMS([]byte(`{"segments":[{"start":0.0,"end":14.25},{"start":14.25,"end":27.8}]}`))
	if segMS != 27_800 {
		t.Fatalf("transcriptMaxSegmentEndMS = %d, want 27800", segMS)
	}

	// 5. imgvid.Service forwards Trueopen-Max-Audio-Duration-Ms only when enabled on context.
	var gotHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = append(gotHeaders, r.Header.Get(dispatch.MaxAudioDurationMSHeader))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"role":"worker","model":"asr","env_class_id":"e","model_id":"m"}`))
	}))
	defer srv.Close()

	svc := &imgvid.Service{BaseURL: srv.URL}
	if _, err := svc.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Health(imgvid.WithMaxAudioDurationMS(context.Background(), 30_000)); err != nil {
		t.Fatal(err)
	}
	if len(gotHeaders) != 2 || gotHeaders[0] != "" || gotHeaders[1] != "30000" {
		t.Fatalf("unexpected forwarded %s headers: %v", dispatch.MaxAudioDurationMSHeader, gotHeaders)
	}
}
