package daemon

import (
	"context"
	"encoding/binary"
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
