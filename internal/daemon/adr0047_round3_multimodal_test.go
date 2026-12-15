package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"google.golang.org/protobuf/proto"
)

func rfc6962NodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildRFC6962MerkleProof(leaves [][32]byte, targetIdx int) ([32]byte, []string) {
	var hashRange func(lo, hi int) [32]byte
	hashRange = func(lo, hi int) [32]byte {
		n := hi - lo
		if n == 1 {
			return leaves[lo]
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		return rfc6962NodeHash(hashRange(lo, lo+k), hashRange(lo+k, hi))
	}
	var pathOf func(lo, hi, idx int) [][32]byte
	pathOf = func(lo, hi, idx int) [][32]byte {
		n := hi - lo
		if n == 1 {
			return nil
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		if idx-lo < k {
			return append(pathOf(lo, lo+k, idx), hashRange(lo+k, hi))
		}
		return append(pathOf(lo+k, hi, idx), hashRange(lo, lo+k))
	}
	root := hashRange(0, len(leaves))
	sibs := pathOf(0, len(leaves), targetIdx)
	out := make([]string, len(sibs))
	for i, s := range sibs {
		out[i] = hex.EncodeToString(s[:])
	}
	return root, out
}

func buildTestRegistry(t *testing.T, models map[string]map[string]any) (imgvid.Registry, map[string]string) {
	t.Helper()
	envClass := []byte(`{"code":"` + strings.Repeat("e4", 32) + `","gpu":{"name":"L40S","sm_count":142}}`)
	envSum := sha256.Sum256(envClass)
	envClassID := hex.EncodeToString(envSum[:])

	rawModels := make(map[string]json.RawMessage, len(models))
	regHashes := make(map[string]string, len(models))
	for name, entry := range models {
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		rawModels[name] = raw
		id, err := imgvid.ModelID(envClassID, raw)
		if err != nil {
			t.Fatal(err)
		}
		regHashes[name] = id
	}
	doc, err := json.Marshal(map[string]any{
		"format":       imgvid.RegistryFormat,
		"env_class_id": envClassID,
		"env_class":    json.RawMessage(envClass),
		"models":       rawModels,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := imgvid.ParseRegistry(doc)
	if err != nil {
		t.Fatal(err)
	}
	return reg, regHashes
}

func canonicalTestWAV(sampleFrames int) []byte {
	dataBytes := sampleFrames * 2
	buf := make([]byte, 44+dataBytes)
	copy(buf[0:4], "RIFF")
	rs := uint32(36 + dataBytes)
	buf[4], buf[5], buf[6], buf[7] = byte(rs), byte(rs>>8), byte(rs>>16), byte(rs>>24)
	copy(buf[8:16], "WAVEfmt ")
	buf[16] = 16
	buf[20] = 1
	buf[22] = 1
	sr := uint32(24000)
	buf[24], buf[25], buf[26], buf[27] = byte(sr), byte(sr>>8), byte(sr>>16), byte(sr>>24)
	br := sr * 2
	buf[28], buf[29], buf[30], buf[31] = byte(br), byte(br>>8), byte(br>>16), byte(br>>24)
	buf[32] = 2
	buf[34] = 16
	copy(buf[36:40], "data")
	ds := uint32(dataBytes)
	buf[40], buf[41], buf[42], buf[43] = byte(ds), byte(ds>>8), byte(ds>>16), byte(ds>>24)
	for i := 44; i < len(buf); i++ {
		buf[i] = byte(i & 0x7f)
	}
	return buf
}

func canonical1x1PNG() string {
	// 1x1 8-bit RGB PNG (non-interlaced, only IHDR + IDAT + IEND) accepted by CheckReferencePNG.
	raw, _ := hex.DecodeString("89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c63f8cfc0000003010100c9fe92ef0000000049454e44ae426082")
	return base64.StdEncoding.EncodeToString(raw)
}

type staticPanelOrderChain struct {
	facts   chainclient.DiffusionOrderFacts
	profile chainclient.CurrentModelProfileSnapshot
}

func (s staticPanelOrderChain) DiffusionOrderFacts(_ context.Context, _ string) (chainclient.DiffusionOrderFacts, error) {
	return s.facts, nil
}

func (s staticPanelOrderChain) CurrentModelProfile(_ context.Context, _, _ string) (chainclient.CurrentModelProfileSnapshot, error) {
	return s.profile, nil
}

type noopAuditChain struct{}

func (noopAuditChain) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}
func (noopAuditChain) CommittedHeight(context.Context) (uint64, error) { return 100, nil }

func TestBuildRuntimeWithOptionsAlwaysInitializesLoRAShadowAndMediaCAS(t *testing.T) {
	privKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	cfg := baseADR0047FakeRuntimeConfig(t)
	cfg.ModelManagement.ModelName = "Wan2.2-FastWan"
	cfg.ADR0047.MediaCAS = config.ADR0047MediaCASConfig{
		RegionalCASEndpoint: "https://cas.trueopen.example",
		ServicePrivKeyHex:   hex.EncodeToString(privKey.Serialize()),
	}

	rt, err := BuildRuntimeWithOptions(context.Background(), cfg, RuntimeOptions{})
	if err != nil {
		t.Fatalf("BuildRuntimeWithOptions: %v", err)
	}
	defer rt.Close()

	if rt.MediaCAS == nil || !rt.MediaCAS.HasEndpoints() {
		t.Fatal("expected initialized MediaCAS with configured RegionalCASEndpoint")
	}
	// ResolveAuthAndKey must succeed with zero cas_key_hex configured (TVP2 asymmetric mode).
	if _, _, err := rt.MediaCAS.ResolveAuthAndKey(casclient.RoleWinnerWorker, [32]byte{1}, nil, nil); err != nil {
		t.Fatalf("ResolveAuthAndKey without cas_key_hex failed: %v", err)
	}
	if rt.LoRAShadow != nil || rt.CurrentLoRAShadow() != nil {
		t.Fatal("expected fake 4096-byte synthetic LoRAShadow to be removed from production runtime initialization (CX-F1/CX-P1)")
	}
}

func TestZeroizeFileOverwritesDiskBytesBeforeUnlink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.bin")
	secretPayload := bytes.Repeat([]byte{0xA5, 0x5A, 0xF0, 0x0F}, 256)
	if err := os.WriteFile(path, secretPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := casclient.ZeroizeFile(path); err != nil {
		t.Fatalf("ZeroizeFile: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(secretPayload) {
		t.Fatalf("zeroized file length = %d, want %d", len(after), len(secretPayload))
	}
	for i, b := range after {
		if b != 0x00 {
			t.Fatalf("byte %d = 0x%02x after ZeroizeFile, want 0x00", i, b)
		}
	}
	if err := casclient.ZeroizeAndRemoveFile(path); err != nil {
		t.Fatalf("ZeroizeAndRemoveFile: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected file removed, got err=%v", err)
	}
}

func TestRound3WorkerAndPanelEndToEndMediaCASLoRAShadowASR1AndIVC4(t *testing.T) {
	workerKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	panelKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	voicePlain := []byte("biometric-voice-prompt-bf16-payload-v1")
	voiceSHA := sha256.Sum256(voicePlain)
	voiceSHAHex := hex.EncodeToString(voiceSHA[:])

	audioPlain := []byte("RIFF-16khz-mono-asr-input-audio-bytes")
	audioSHA := sha256.Sum256(audioPlain)
	audioSHAHex := hex.EncodeToString(audioSHA[:])

	loraPlain := bytes.Repeat([]byte("private-safetensors-lora-weights-"), 64)
	loraSHA := sha256.Sum256(loraPlain)
	loraSHAHex := hex.EncodeToString(loraSHA[:])

	// Build an authenticated MediaCAS HTTP server enforcing TRUEOPEN_CAS_AUTH_V1 roles per task
	// and serving per-recipient TVP2 asymmetric envelopes sealed for the authenticated caller's pubkey!
	casPlains := map[string]struct {
		kind  casclient.ObjectKind
		plain []byte
	}{
		"voice/" + voiceSHAHex:    {kind: casclient.KindVoice, plain: voicePlain},
		"audio-in/" + audioSHAHex: {kind: casclient.KindAudioIn, plain: audioPlain},
		"lora/" + loraSHAHex:      {kind: casclient.KindLoRA, plain: loraPlain},
	}
	var workerCASReads, panelCASReads atomic.Int64
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/v1/cas/")
		parts := strings.Split(trimmed, "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		kind := casclient.ObjectKind(parts[0])
		objSHA, decErr := decodeHexHash32(parts[1])
		if decErr != nil {
			http.Error(w, "bad sha256", http.StatusBadRequest)
			return
		}
		taskIDHdr, tErr := decodeHexHash32(r.Header.Get(casclient.HeaderCASTaskID))
		if tErr != nil {
			http.Error(w, "bad task header", http.StatusForbidden)
			return
		}
		acl := casclient.TaskAccessACL{
			ChainID:            "trueopen-devnet-1",
			TaskID:             taskIDHdr,
			WinnerWorkerPubKey: workerKey.PubKey().SerializeCompressed(),
			PanelPubKeys: [3][]byte{
				panelKey.PubKey().SerializeCompressed(),
			},
		}
		if err := casclient.VerifyMediaCASReadRequest(r, kind, objSHA, acl, 5*time.Minute, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		switch r.Header.Get(casclient.HeaderCASRole) {
		case casclient.RoleWinnerWorker:
			workerCASReads.Add(1)
		case casclient.RolePanelVerifier:
			panelCASReads.Add(1)
		}
		item, ok := casPlains[parts[0]+"/"+parts[1]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		pubRaw, _ := hex.DecodeString(strings.TrimSpace(r.Header.Get(casclient.HeaderCASPubKey)))
		recipientPub, pErr := secp256k1.ParsePubKey(pubRaw)
		if pErr != nil {
			http.Error(w, pErr.Error(), http.StatusBadRequest)
			return
		}
		blob, _, sErr := casclient.SealTVP2Envelope(recipientPub, item.kind, item.plain)
		if sErr != nil {
			http.Error(w, sErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer casSrv.Close()

	// Build unified registry containing:
	//   1) qwen3tts-clone (ADR-0047 voice_prompt_sha256)
	//   2) whisper-large-v3-turbo (TaskType=10 speech-transcribe-v1 / ASR1)
	//   3) flux-lora (private LoRA + LoRAShadow)
	//   4) wan2.2-fastwan (ivc4 distilled video, guidance_milli=1000, 21-leaf IVC4)
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"qwen3tts-clone": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input":               "qwen-clone",
				"voice_prompt_policy": "adr0047",
				"sample_rate":         24000,
				"channels":            1,
				"chunk_samples":       48000,
				"units":               "weighted-v1",
				"languages":           []string{"English", "Chinese"},
			},
			"specs": []map[string]any{
				{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80},
			},
		},
		"whisper-large-v3-turbo": {
			"kind":   "speech",
			"engine": "transcribe",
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
				{"max_chunks": 4, "batch_cap": 1, "work_units": 45},
			},
		},
		"flux-lora": {
			"kind":           "image",
			"calls_per_step": 1,
			"order_input": map[string]any{
				"form":               "imgvid-ref-v1",
				"guidance_milli_min": 1000,
				"guidance_milli_max": 10000,
				"negative_prompt":    "empty",
				"reference": map[string]any{
					"format":    "png-rgb8",
					"width":     1,
					"height":    1,
					"max_bytes": 4096,
				},
				"lora": map[string]any{
					"form":            "imgvid-lora-v1",
					"max_loras":       2,
					"scale_milli_min": 100,
					"scale_milli_max": 2000,
					"apply":           "dit",
					"file": map[string]any{
						"format":    "safetensors-lora-v1",
						"max_bytes": 1 << 20,
					},
				},
			},
			"specs": []map[string]any{
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 0, "loras": 1},
			},
		},
		"wan2.2-fastwan": {
			"kind":               "video",
			"profile":            "ivc4",
			"cfg_rule":           "none",
			"calls_per_step":     1,
			"b_lat":              2,
			"w_warmup":           2,
			"guidance_milli_min": 1000,
			"guidance_milli_max": 20000,
			"specs": []map[string]any{
				{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 2200},
			},
		},
	})

	workerDir := t.TempDir()
	workerLoraDir := filepath.Join(workerDir, "loras")

	workerMediaCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		SpoolDir:             filepath.Join(workerDir, "state", "cas-spool"),
		DefaultSignerPrivKey: workerKey,
	})
	panelMediaCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: panelKey,
	})

	// Mock unified ivc / ivc_audio / ivc4 Worker HTTP service verifying staged task-isolated CAS & LoRA state!
	type storedArtifact struct {
		file    []byte
		opening []byte
		input   []byte
	}
	artifacts := map[string]storedArtifact{}

	ivcWorkerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/generate":
			var body struct {
				Request  imgvid.Request `json:"request"`
				InputHex string         `json:"input_hex"`
				CASDir   string         `json:"cas_dir"`
				LoraDir  string         `json:"lora_dir"`
			}
			raw, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(raw, &body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			inBytes, _ := hex.DecodeString(body.InputHex)
			rid := body.Request.RequestID

			switch body.Request.Model {
			case "qwen3tts-clone":
				// Verify decrypted voice_prompt_sha256 is staged in task-isolated CAS directory!
				staged := filepath.Join(body.CASDir, "cas", "voice", body.Request.Speech.VoicePromptSHA256)
				gotPlain, err := os.ReadFile(staged)
				if err != nil || !bytes.Equal(gotPlain, voicePlain) {
					http.Error(w, "staged voice_prompt missing or mismatch", http.StatusInternalServerError)
					return
				}
				wav := canonicalTestWAV(1920 * 2) // 3840 frames = 2 model frames of 1920, 1 chunk of 48000 -> 3 leaves
				fileLeaf, _ := imgvid.SpeechFileLeafHash(rid, wav)
				leaves := [][32]byte{sha256.Sum256([]byte("tts-head")), sha256.Sum256([]byte("tts-chunk0")), fileLeaf}
				root, path := buildRFC6962MerkleProof(leaves, len(leaves)-1)
				op := []byte("ATO-TTS-CLONE-OPENING")
				artifacts[rid] = storedArtifact{file: wav, opening: op, input: inBytes}
				fSum, oSum := sha256.Sum256(wav), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: uint64(len(leaves)),
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(wav)),
					MediaType: "audio/wav", OutputFilePath: path,
				})

			case "whisper-large-v3-turbo":
				// Verify decrypted audio_sha256 is staged in task-isolated CAS directory!
				staged := filepath.Join(body.CASDir, "cas", "audio-in", body.Request.Transcribe.AudioSHA256)
				gotAudio, err := os.ReadFile(staged)
				if err != nil || !bytes.Equal(gotAudio, audioPlain) {
					http.Error(w, "staged audio-in missing or mismatch", http.StatusInternalServerError)
					return
				}
				transcript := []byte(`{"audio_sha256":"` + body.Request.Transcribe.AudioSHA256 + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"chunk_index":0,"end_ms":12000,"start_ms":0,"text":"verified speech"}],"task":"` + body.Request.Transcribe.Task + `","text":"verified speech"}`)
				fileLeaf, _ := imgvid.TranscribeFileLeafHash(rid, transcript)
				leaves := [][32]byte{sha256.Sum256([]byte("asr-head")), sha256.Sum256([]byte("asr-seg0")), fileLeaf}
				root, path := buildRFC6962MerkleProof(leaves, len(leaves)-1)
				op := []byte("ATO1-ASR-OPENING")
				artifacts[rid] = storedArtifact{file: transcript, opening: op, input: inBytes}
				fSum, oSum := sha256.Sum256(transcript), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: uint64(len(leaves)),
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(transcript)),
					MediaType: "application/json", OutputFilePath: path,
				})

			case "flux-lora":
				// R2-CX-03: Worker stages MediaCAS LoRAs directly into workerLoraDir (0644) for ivc3 compatibility!
				if filepath.Clean(body.LoraDir) != filepath.Clean(workerLoraDir) {
					http.Error(w, "expected worker lora_dir to equal configured workerLoraDir", http.StatusInternalServerError)
					return
				}
				stagedLoRA := filepath.Join(workerLoraDir, imgvid.LoraFileName(body.Request.Loras[0].SHA256))
				stInfo, sharedErr := os.Stat(stagedLoRA)
				if sharedErr != nil || stInfo.Mode().Perm() != 0o644 {
					http.Error(w, "expected 0644 LoRA staged in workerLoraDir for ivc3", http.StatusInternalServerError)
					return
				}
				gotLoRA, err := os.ReadFile(stagedLoRA)
				if err != nil || !bytes.Equal(gotLoRA, loraPlain) {
					http.Error(w, "staged private LoRA missing or mismatch", http.StatusInternalServerError)
					return
				}
				pngBytes := []byte("\x89PNG-private-lora-image")
				fileLeaf, _ := imgvid.FileLeafHash(rid, pngBytes)
				// steps=4, calls_per_step=1 -> 4*1 + 4 + 2 = 10 leaves
				leaves := make([][32]byte, 10)
				for i := 0; i < 9; i++ {
					leaves[i] = sha256.Sum256([]byte{byte(i), 0x11})
				}
				leaves[9] = fileLeaf
				root, path := buildRFC6962MerkleProof(leaves, 9)
				op := []byte("IVO1-LORA-OPENING")
				artifacts[rid] = storedArtifact{file: pngBytes, opening: op, input: inBytes}
				fSum, oSum := sha256.Sum256(pngBytes), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: 10,
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(pngBytes)),
					MediaType: "image/png", OutputFilePath: path,
				})

			case "wan2.2-fastwan":
				mp4Bytes := []byte("\x00\x00\x00\x18ftypmp42-fastwan-video")
				fileLeaf, _ := imgvid.IVC4FileLeafHash(rid, mp4Bytes)
				// 4*1 + 1 + 15 + 1 = 21 leaves
				leaves := make([][32]byte, 21)
				for i := 0; i < 20; i++ {
					leaves[i] = sha256.Sum256([]byte{byte(i), 0x22})
				}
				leaves[20] = fileLeaf
				root, path := buildRFC6962MerkleProof(leaves, 20)
				op := []byte("IVC4-VIDEO-OPENING")
				artifacts[rid] = storedArtifact{file: mp4Bytes, opening: op, input: inBytes}
				fSum, oSum := sha256.Sum256(mp4Bytes), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: 21,
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(mp4Bytes)),
					MediaType: "video/mp4", OutputFilePath: path,
				})
			}

		case strings.HasPrefix(r.URL.Path, "/v1/file/"):
			rid := strings.TrimPrefix(r.URL.Path, "/v1/file/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(artifacts[rid].file)
		case strings.HasPrefix(r.URL.Path, "/v1/opening/"):
			rid := strings.TrimPrefix(r.URL.Path, "/v1/opening/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(artifacts[rid].opening)
		case strings.HasPrefix(r.URL.Path, "/v1/input/"):
			rid := strings.TrimPrefix(r.URL.Path, "/v1/input/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(artifacts[rid].input)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ivcWorkerSrv.Close()

	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: ivcWorkerSrv.URL},
		Registry:      reg,
		StateDir:      filepath.Join(workerDir, "state"),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		LoraDir:       workerLoraDir,
		ChainID:       "trueopen-devnet-1",
		Operator:      "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		Chain:         noopAuditChain{},
		MediaCAS:      workerMediaCAS,
	})
	if err != nil {
		t.Fatalf("NewDiffusionWorker: %v", err)
	}

	runPanelRound := func(t *testing.T, modelName, runtimeClass, taskID string, taskType uint32, workUnits uint64, input []byte, delivery worker.DiffusionDelivery, opening []byte, verdictJSON string, checkTask func(imgvid.VerifyTask)) auditduty.VerdictFile {
		t.Helper()
		// Serve opening, input, and delivered file over local HTTP for DiffusionPanelMaterial.
		matSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/opening":
				_, _ = w.Write(opening)
			case "/input":
				_, _ = w.Write(input)
			default:
				http.NotFound(w, r)
			}
		}))
		defer matSrv.Close()

		modelID := strings.Repeat("99", 32)
		orderChain := staticPanelOrderChain{
			facts: chainclient.DiffusionOrderFacts{
				TaskID:         taskID,
				ModelID:        modelID,
				ProfileVersion: 1,
				TaskType:       taskType,
				WorkUnits:      workUnits,
				InputHash:      sha256.Sum256(input),
				OutputHash:     sha256.Sum256(delivery.File),
				AnchorRoot:     delivery.AnchorRoot,
			},
			profile: chainclient.CurrentModelProfileSnapshot{
				Profile: chainclient.CurrentProfileSnapshot{
					ModelID:      modelID,
					RuntimeClass: runtimeClass,
					VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
						EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
							SchemaVersion: 1,
							RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
								EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
								CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
								RegistrationHash:        regHashes[modelName],
							}},
						},
					},
				},
			},
		}

		panelDir := t.TempDir()
		checker := &imgvid.Checker{
			Program: "ivc", RegistryDir: panelDir, WorkDir: panelDir,
			Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
				var tasksPath string
				for i := 0; i+1 < len(args); i++ {
					if args[i] == "--tasks" {
						tasksPath = args[i+1]
					}
				}
				raw, err := os.ReadFile(tasksPath)
				if err != nil {
					t.Fatal(err)
				}
				var tasks []imgvid.VerifyTask
				if err := json.Unmarshal(raw, &tasks); err != nil || len(tasks) != 1 {
					t.Fatalf("decode VerifyTask: %v (%d)", err, len(tasks))
				}
				if checkTask != nil {
					checkTask(tasks[0])
				}
				return []byte(verdictJSON), 0, nil
			},
		}
		spoolDir := filepath.Join(panelDir, "cas-spool")
		judge := &auditduty.DiffusionJudge{
			Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
			Registry: reg,
			Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
				Chain:    orderChain,
				HTTP:     matSrv.Client(),
				SpoolDir: spoolDir,
				MediaCAS: panelMediaCAS,
			}),
			Store:   DiffusionPanelStore{Dir: filepath.Join(panelDir, "store")},
			Checker: checker,
		}

		auditProto, err := proto.Marshal(&taskv1.AnchorAuditState{
			TaskId:           mustDecodeHex(t, taskID),
			Positions:        []uint64{17, 5},
			OpeningHash:      delivery.OpeningHash[:],
			OpeningSizeBytes: delivery.OpeningSizeBytes,
			OpeningUri:       matSrv.URL + "/opening",
			AnchorCommitUri:  matSrv.URL + "/input",
		})
		if err != nil {
			t.Fatal(err)
		}
		verdict, ok, err := judge.Judge(context.Background(), auditduty.AssignmentFile{
			ChainID:          "trueopen-devnet-1",
			TaskID:           taskID,
			ModelID:          modelID,
			PanelRound:       2,
			VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
			RegistrationHash: regHashes[modelName],
			AuditB64:         auditduty.EncodeAudit(auditProto),
		})
		if err != nil || !ok {
			t.Fatalf("Judge(%s): ok=%v err=%v", modelName, ok, err)
		}
		// Verify panel CAS spool directory for taskID was completely wiped and deleted!
		if _, statErr := os.Stat(filepath.Join(spoolDir, taskID)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("panel CAS spool dir was not removed after Judge(%s): %v", modelName, statErr)
		}
		return verdict
	}

	// --- Case 1: qwen3tts-clone voice_prompt_sha256 (Worker + 3-Verifier Panel via MediaCAS TVP1) ---
	t.Run("qwen3tts-clone voice_prompt_sha256 via MediaCAS", func(t *testing.T) {
		taskID := strings.Repeat("1a", 32)
		input := []byte(`{"text":"hello voice clone","language":"English","seed":"7","voice_prompt_sha256":"` + voiceSHAHex + `"}`)
		delivery, err := dw.Generator(regHashes["qwen3tts-clone"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
			TaskID: taskID, SessionID: strings.Repeat("01", 32), Input: input,
			Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 80}},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion qwen3tts-clone: %v", err)
		}
		if delivery.MediaType != "audio/wav" {
			t.Fatalf("media type = %q, want audio/wav", delivery.MediaType)
		}
		if workerMediaCAS.ActiveVoicePromptCount() != 0 {
			t.Fatalf("ActiveVoicePromptCount = %d after defer, want 0", workerMediaCAS.ActiveVoicePromptCount())
		}
		if _, err := os.Stat(filepath.Join(workerDir, "state", "cas-spool", taskID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("worker cas-spool/%s was not wiped: %v", taskID, err)
		}

		verdict := runPanelRound(t, "qwen3tts-clone", chainclient.RuntimeClassDiffusionStepSample, taskID, 8, 80, input, delivery, artifacts[taskID].opening,
			`{"request_id":"`+taskID+`","vote":"PASS","kind":null}`,
			func(vt imgvid.VerifyTask) {
				staged := filepath.Join(vt.CASDir, "cas", "voice", voiceSHAHex)
				got, err := os.ReadFile(staged)
				if err != nil || !bytes.Equal(got, voicePlain) {
					t.Fatalf("panel verifier did not stage decrypted voice_prompt at %s: %v", staged, err)
				}
			})
		if verdict.Vote != "PASS" || panelMediaCAS.ActiveVoicePromptCount() != 0 {
			t.Fatalf("verdict=%s activeVoice=%d", verdict.Vote, panelMediaCAS.ActiveVoicePromptCount())
		}
	})

	// --- Case 2: TaskType=10 SPEECH_TRANSCRIBE_V1 audio_sha256 + .transcript.json ASR1 ---
	t.Run("TaskType 10 SPEECH_TRANSCRIBE_V1 ASR1 via MediaCAS", func(t *testing.T) {
		asrProfile := chainclient.CurrentProfileSnapshot{
			RuntimeClass: chainclient.RuntimeClassSpeechTranscribeV1,
			TaskTypes:    []string{"TASK_TYPE_SPEECH_TRANSCRIPTION"},
			VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
				EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
					SchemaVersion: 1,
					RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
						EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
						CommitmentSchemaVersion: 3,
						RegistrationHash:        regHashes["whisper-large-v3-turbo"],
					}},
				},
			},
		}
		if err := dw.CheckOrder(asrProfile, 45, 10); err != nil {
			t.Fatalf("CheckOrder TaskType=10: %v", err)
		}

		taskID := strings.Repeat("2b", 32)
		input := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
		delivery, err := dw.Generator(regHashes["whisper-large-v3-turbo"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
			TaskID: taskID, SessionID: strings.Repeat("02", 32), Input: input,
			Generation: nodewire.GenerationContext{TaskType: 10, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 45}},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion ASR: %v", err)
		}
		if delivery.MediaType != "application/json" {
			t.Fatalf("ASR media type = %q, want application/json", delivery.MediaType)
		}
		if workerMediaCAS.ActiveAudioInputCount() != 0 {
			t.Fatalf("worker ActiveAudioInputCount = %d, want 0", workerMediaCAS.ActiveAudioInputCount())
		}
		if _, err := os.Stat(filepath.Join(workerDir, "state", "cas-spool", taskID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("worker cas-spool/%s was not wiped: %v", taskID, err)
		}

		passVerdict := runPanelRound(t, "whisper-large-v3-turbo", chainclient.RuntimeClassSpeechTranscribeV1, taskID, 10, 45, input, delivery, artifacts[taskID].opening,
			`{"request_id":"`+taskID+`","vote":"PASS","kind":null,"sampled":[0]}`,
			func(vt imgvid.VerifyTask) {
				if len(vt.Steps) != 0 || len(vt.Positions) != 2 {
					t.Fatalf("expected empty Steps and 2 Positions on ASR VerifyTask, got %+v", vt)
				}
				staged := filepath.Join(vt.CASDir, "cas", "audio-in", audioSHAHex)
				got, err := os.ReadFile(staged)
				if err != nil || !bytes.Equal(got, audioPlain) {
					t.Fatalf("panel verifier did not stage decrypted audio-in at %s: %v", staged, err)
				}
			})
		if passVerdict.Vote != "PASS" || panelMediaCAS.ActiveAudioInputCount() != 0 {
			t.Fatalf("ASR passVerdict=%s activeAudio=%d", passVerdict.Vote, panelMediaCAS.ActiveAudioInputCount())
		}

		rejectVerdict := runPanelRound(t, "whisper-large-v3-turbo", chainclient.RuntimeClassSpeechTranscribeV1, taskID, 10, 45, input, delivery, artifacts[taskID].opening,
			`{"request_id":"`+taskID+`","vote":"FAIL","kind":"encoder_anchor","reason":"anchor drift"}`, nil)
		if rejectVerdict.Vote != "REJECT" {
			t.Fatalf("expected encoder_anchor FAIL -> REJECT, got %s", rejectVerdict.Vote)
		}
	})

	// --- Case 3: Private LoRA via MediaCAS in task-isolated spool (never shared lora_dir) ---
	t.Run("Private LoRA via MediaCAS task-isolated spool lifecycle", func(t *testing.T) {
		taskID := strings.Repeat("3c", 32)
		input := []byte(`{"prompt":"studio portrait","negative_prompt":"","seed":"9","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraSHAHex + `","scale_milli":800}]}`)
		delivery, err := dw.Generator(regHashes["flux-lora"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
			TaskID: taskID, SessionID: strings.Repeat("03", 32), Input: input,
			Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion private LoRA: %v", err)
		}
		if workerMediaCAS.ActivePrivateLoRACount() != 0 {
			t.Fatalf("worker ActivePrivateLoRACount = %d, want 0", workerMediaCAS.ActivePrivateLoRACount())
		}
		if _, err := os.Stat(filepath.Join(workerLoraDir, imgvid.LoraFileName(loraSHAHex))); err != nil {
			t.Fatalf("expected workerLoraDir to retain staged LoRA until audit finality (R2-CX-03): %v", err)
		}
		rec, rErr := dw.tasks.get(taskID)
		if rErr != nil || len(rec.Loras) != 1 || rec.Loras[0] != loraSHAHex {
			t.Fatalf("expected record.Loras to retain %s until finality, got rec=%+v err=%v", loraSHAHex, rec.Loras, rErr)
		}

		verdict := runPanelRound(t, "flux-lora", chainclient.RuntimeClassDiffusionStepSample, taskID, 5, 120, input, delivery, artifacts[taskID].opening,
			`{"request_id":"`+taskID+`","vote":"PASS","kind":null,"sampled":[1,3],"replay":{"1":true,"3":true}}`,
			func(vt imgvid.VerifyTask) {
				got, err := os.ReadFile(filepath.Join(vt.LoraDir, imgvid.LoraFileName(loraSHAHex)))
				if err != nil || !bytes.Equal(got, loraPlain) {
					t.Fatalf("panel verifier did not stage decrypted private LoRA: %v", err)
				}
			})
		if verdict.Vote != "PASS" {
			t.Fatalf("panel LoRA verdict=%s", verdict.Vote)
		}
		if panelMediaCAS.ActivePrivateLoRACount() != 0 {
			t.Fatalf("panel ActivePrivateLoRACount = %d, want 0", panelMediaCAS.ActivePrivateLoRACount())
		}
	})

	// --- Case 4: ivc4 distilled video (RuntimeClassIVC4, guidance_milli=1000, 21-leaf IVC4, Steps+Positions) ---
	t.Run("ivc4 distilled video guidance 1000 and 21-leaf commitment", func(t *testing.T) {
		taskID := strings.Repeat("4d", 32)
		input := []byte(`{"prompt":"fastwan drone shot","negative_prompt":"","seed":"12","guidance_milli":1000}`)
		delivery, err := dw.Generator(regHashes["wan2.2-fastwan"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
			TaskID: taskID, SessionID: strings.Repeat("04", 32), Input: input,
			Generation: nodewire.GenerationContext{TaskType: 7, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 2200}},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion ivc4: %v", err)
		}
		if delivery.MediaType != "video/mp4" {
			t.Fatalf("ivc4 media type = %q, want video/mp4", delivery.MediaType)
		}
		verdict := runPanelRound(t, "wan2.2-fastwan", chainclient.RuntimeClassIVC4, taskID, 7, 2200, input, delivery, artifacts[taskID].opening,
			`{"request_id":"`+taskID+`","vote":"PASS","kind":null,"sampled":[1,3],"replay":{"1":true,"3":true}}`,
			func(vt imgvid.VerifyTask) {
				if len(vt.Steps) != 2 || vt.Steps[0] != 1 || vt.Steps[1] != 3 ||
					len(vt.Positions) != 2 || vt.Positions[0] != 17 || vt.Positions[1] != 5 {
					t.Fatalf("ivc4 panel VerifyTask missing Steps or Positions: %+v", vt)
				}
			})
		if verdict.Vote != "PASS" {
			t.Fatalf("ivc4 panel verdict = %s, want PASS", verdict.Vote)
		}
	})

	if workerCASReads.Load() != 3 || panelCASReads.Load() < 3 {
		t.Fatalf("expected authenticated MediaCAS reads (worker=3, panel>=3), got worker=%d panel=%d",
			workerCASReads.Load(), panelCASReads.Load())
	}
	_ = canonical1x1PNG
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPanelMediaCASErrorsNeverVoteOpeningUnavailableAgainstHonestWorker verifies CX-S1:
// when a Panel Verifier hits 401/403, 404, 500/503, network timeout, or bad decryption key
// on MediaCAS (voice, audio-in, or private lora), Judge/Decide MUST self-abstain (return an
// error and produce no vote) and NEVER cast OpeningUnavailable against an honest Worker
// whose opening and input are validly served, while genuine Worker opening unavailability
// still casts UNAVAILABLE.
func TestPanelMediaCASErrorsNeverVoteOpeningUnavailableAgainstHonestWorker(t *testing.T) {
	panelPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"qwen3tts-clone": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input":               "qwen-clone",
				"voice_prompt_policy": "adr0047",
				"sample_rate":         24000,
				"channels":            1,
				"chunk_samples":       48000,
				"units":               "weighted-v1",
				"languages":           []string{"English"},
			},
			"specs": []map[string]any{
				{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80},
			},
		},
		"whisper-large-v3-turbo": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input":         "speech-transcribe-v1",
				"sample_rate":   16000,
				"channels":      1,
				"chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages":         []string{"auto", "en"},
				"tasks":             []string{"transcribe"},
				"n_mels":            128,
				"chunk_seconds":     30,
				"temperature_milli": 0,
			},
			"specs": []map[string]any{
				{"max_chunks": 4, "batch_cap": 1, "work_units": 45},
			},
		},
		"flux-lora": {
			"kind":           "image",
			"calls_per_step": 1,
			"order_input": map[string]any{
				"form":               "imgvid-ref-v1",
				"guidance_milli_min": 1000,
				"guidance_milli_max": 10000,
				"negative_prompt":    "empty",
				"reference": map[string]any{
					"format":    "png-rgb8",
					"width":     1,
					"height":    1,
					"max_bytes": 4096,
				},
				"lora": map[string]any{
					"form":            "imgvid-lora-v1",
					"max_loras":       1,
					"scale_milli_min": 100,
					"scale_milli_max": 2000,
					"apply":           "dit",
					"file": map[string]any{
						"format":    "safetensors-lora-v1",
						"max_bytes": 1 << 20,
					},
				},
			},
			"specs": []map[string]any{
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 0, "loras": 1},
			},
		},
	})

	voicePlain := []byte("honest-worker-voice-prompt")
	voiceSHA := sha256.Sum256(voicePlain)
	voiceSHAHex := hex.EncodeToString(voiceSHA[:])

	audioPlain := []byte("honest-worker-audio-input")
	audioSHA := sha256.Sum256(audioPlain)
	audioSHAHex := hex.EncodeToString(audioSHA[:])

	loraPlain := []byte("honest-worker-private-lora")
	loraSHA := sha256.Sum256(loraPlain)
	loraSHAHex := hex.EncodeToString(loraSHA[:])

	var faultMode atomic.Int32
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch faultMode.Load() {
		case 401:
			w.WriteHeader(http.StatusUnauthorized)
		case 403:
			w.WriteHeader(http.StatusForbidden)
		case 404:
			http.NotFound(w, r)
		case 500:
			w.WriteHeader(http.StatusInternalServerError)
		case 503:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 996: // R3-CX-01: mid-stream truncated chunked TVP2 alg=0x02 download
			var streamBuf bytes.Buffer
			switch {
			case strings.Contains(r.URL.Path, "/voice/"):
				_ = casclient.SealTVP2Stream(&streamBuf, bytes.NewReader(voicePlain), panelPriv.PubKey(), casclient.KindVoice, voiceSHA, 8)
			case strings.Contains(r.URL.Path, "/audio-in/"):
				_ = casclient.SealTVP2Stream(&streamBuf, bytes.NewReader(audioPlain), panelPriv.PubKey(), casclient.KindAudioIn, audioSHA, 8)
			default:
				_ = casclient.SealTVP2Stream(&streamBuf, bytes.NewReader(loraPlain), panelPriv.PubKey(), casclient.KindLoRA, loraSHA, 8)
			}
			full := streamBuf.Bytes()
			_, _ = w.Write(full[:len(full)-10])
		case 997: // legacy TVP1 response from un-upgraded CAS server (R2-CX-01, R2-CX-05)
			staticKey := sha256.Sum256([]byte("legacy-tvp1-server-key"))
			var blob []byte
			switch {
			case strings.Contains(r.URL.Path, "/voice/"):
				blob, _, _ = casclient.SealPrivateCASBlob(staticKey, casclient.KindVoice, voicePlain)
			case strings.Contains(r.URL.Path, "/audio-in/"):
				blob, _, _ = casclient.SealPrivateCASBlob(staticKey, casclient.KindAudioIn, audioPlain)
			default:
				blob, _, _ = casclient.SealPrivateCASBlob(staticKey, casclient.KindLoRA, loraPlain)
			}
			_, _ = w.Write(blob)
		case 998: // timeout
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case 999: // bad decryption key (TVP2 sealed for otherPriv instead of panelPriv)
			var blob []byte
			switch {
			case strings.Contains(r.URL.Path, "/voice/"):
				blob, _, _ = casclient.SealTVP2Envelope(otherPriv.PubKey(), casclient.KindVoice, voicePlain)
			case strings.Contains(r.URL.Path, "/audio-in/"):
				blob, _, _ = casclient.SealTVP2Envelope(otherPriv.PubKey(), casclient.KindAudioIn, audioPlain)
			default:
				blob, _, _ = casclient.SealTVP2Envelope(otherPriv.PubKey(), casclient.KindLoRA, loraPlain)
			}
			_, _ = w.Write(blob)
		default:
			http.NotFound(w, r)
		}
	}))
	defer casSrv.Close()

	panelCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: panelPriv,
		RegionalHTTPClient:   &http.Client{Timeout: 40 * time.Millisecond},
	})

	modalities := []struct {
		name         string
		modelName    string
		runtimeClass string
		taskType     uint32
		workUnits    uint64
		input        []byte
		delivered    []byte
		opening      []byte
	}{
		{
			name:         "voice",
			modelName:    "qwen3tts-clone",
			runtimeClass: chainclient.RuntimeClassDiffusionStepSample,
			taskType:     8,
			workUnits:    80,
			input:        []byte(`{"text":"hello","language":"English","seed":"1","voice_prompt_sha256":"` + voiceSHAHex + `"}`),
			delivered:    canonicalTestWAV(1920),
			opening:      []byte("HONEST-WORKER-VOICE-OPENING"),
		},
		{
			name:         "audio-in",
			modelName:    "whisper-large-v3-turbo",
			runtimeClass: chainclient.RuntimeClassSpeechTranscribeV1,
			taskType:     10,
			workUnits:    45,
			input:        []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","task":"transcribe","temperature_milli":0}`),
			delivered:    []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"chunk_index":0,"end_ms":1000,"start_ms":0,"text":"ok"}],"task":"transcribe","text":"ok"}`),
			opening:      []byte("HONEST-WORKER-ASR-OPENING"),
		},
		{
			name:         "private-lora",
			modelName:    "flux-lora",
			runtimeClass: chainclient.RuntimeClassDiffusionStepSample,
			taskType:     5,
			workUnits:    120,
			input:        []byte(`{"prompt":"cat","negative_prompt":"","seed":"2","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraSHAHex + `","scale_milli":800}]}`),
			delivered:    []byte("\x89PNG-honest-worker"),
			opening:      []byte("HONEST-WORKER-LORA-OPENING"),
		},
	}

	faults := []struct {
		name      string
		code      int32
		isStorage bool
		wantErr   error
	}{
		{"401_unauthorized", 401, false, casclient.ErrCASAuthRejected},
		{"403_forbidden", 403, true, casclient.ErrCASUnauthorized},
		{"404_not_found", 404, true, casclient.ErrCASNotFound},
		{"500_server_error", 500, true, casclient.ErrCASServerFault},
		{"503_unavailable", 503, true, casclient.ErrCASServerFault},
		{"midstream_truncated_tvp2", 996, true, casclient.ErrCASServerFault},
		{"legacy_tvp1", 997, true, casclient.ErrCASLegacyTVP1Unsupported},
		{"network_timeout", 998, true, casclient.ErrCASServerFault},
		{"bad_decryption_key", 999, false, casclient.ErrCASDecryptFailed},
	}

	for _, mod := range modalities {
		for _, flt := range faults {
			t.Run(mod.name+"_"+flt.name, func(t *testing.T) {
				faultMode.Store(flt.code)
				taskID := strings.Repeat("aa", 32)
				var serveWorkerOpening atomic.Bool
				serveWorkerOpening.Store(true)

				workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/opening/" + taskID:
						if !serveWorkerOpening.Load() {
							http.NotFound(w, r)
							return
						}
						_, _ = w.Write(mod.opening)
					case "/input/" + taskID:
						_, _ = w.Write(mod.input)
					case "/lora/" + loraSHAHex:
						// Honest Worker serves every LoRA it used until audit finality (R2-CX-03).
						_, _ = w.Write(loraPlain)
					default:
						http.NotFound(w, r)
					}
				}))
				defer workerSrv.Close()

				modelID := strings.Repeat("77", 32)
				orderChain := staticPanelOrderChain{
					facts: chainclient.DiffusionOrderFacts{
						TaskID:         taskID,
						ModelID:        modelID,
						ProfileVersion: 1,
						TaskType:       mod.taskType,
						WorkUnits:      mod.workUnits,
						InputHash:      sha256.Sum256(mod.input),
						OutputHash:     sha256.Sum256(mod.delivered),
						AnchorRoot:     sha256.Sum256([]byte("root")),
					},
					profile: chainclient.CurrentModelProfileSnapshot{
						Profile: chainclient.CurrentProfileSnapshot{
							ModelID:      modelID,
							RuntimeClass: mod.runtimeClass,
							VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
								EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
									SchemaVersion: 1,
									RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
										EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
										CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
										RegistrationHash:        regHashes[mod.modelName],
									}},
								},
							},
						},
					},
				}

				panelDir := t.TempDir()
				checker := &imgvid.Checker{
					Program: "ivc", RegistryDir: panelDir, WorkDir: panelDir,
					Run: func(_ context.Context, _ string, _ []string) ([]byte, int, error) {
						if mod.name != "private-lora" || !flt.isStorage {
							t.Fatalf("checker must not run on %s/%s when MediaCAS asset fetch fails", mod.name, flt.name)
						}
						return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null,"sampled":[1,2],"replay":{"1":true,"2":true}}`), 0, nil
					},
				}
				judge := &auditduty.DiffusionJudge{
					Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
					Registry: reg,
					Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
						Chain:    orderChain,
						HTTP:     workerSrv.Client(),
						SpoolDir: filepath.Join(panelDir, "cas-spool"),
						MediaCAS: panelCAS,
					}),
					Store:   DiffusionPanelStore{Dir: filepath.Join(panelDir, "store")},
					Checker: checker,
				}
				openSum := sha256.Sum256(mod.opening)
				auditProto, err := proto.Marshal(&taskv1.AnchorAuditState{
					TaskId:           mustDecodeHex(t, taskID),
					Positions:        []uint64{1, 2},
					OpeningHash:      openSum[:],
					OpeningSizeBytes: uint64(len(mod.opening)),
					OpeningUri:       workerSrv.URL + "/opening/" + taskID,
					AnchorCommitUri:  workerSrv.URL + "/input/" + taskID,
				})
				if err != nil {
					t.Fatal(err)
				}
				verdict, ok, jErr := judge.Judge(context.Background(), auditduty.AssignmentFile{
					ChainID:          "trueopen-devnet-1",
					TaskID:           taskID,
					ModelID:          modelID,
					PanelRound:       2,
					VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
					RegistrationHash: regHashes[mod.modelName],
					AuditB64:         auditduty.EncodeAudit(auditProto),
				})
				if verdict.Vote == "UNAVAILABLE" {
					t.Fatalf("CRITICAL: MediaCAS %s on %s voted UNAVAILABLE against an honest Worker!", flt.name, mod.name)
				}
				switch {
				case !flt.isStorage:
					// Verifier's own local TVP2 decryption failure -> do NOT submit a vote (R2-CX-01).
					if jErr == nil || ok || verdict.Vote != "" {
						t.Fatalf("expected local decryption failure on %s to cast no vote, got vote=%q ok=%v err=%v",
							mod.name, verdict.Vote, ok, jErr)
					}
					if !errors.Is(jErr, flt.wantErr) {
						t.Fatalf("expected error wrapping %v, got %v", flt.wantErr, jErr)
					}
				case mod.name == "private-lora":
					// Honest Worker serves /lora/<sha> -> fetchLoras / fallback succeeds and votes PASS (R2-CX-02, R2-CX-03).
					if jErr != nil || !ok || verdict.Vote != "PASS" {
						t.Fatalf("expected LoRA fallback to honest Worker /lora/<sha> to vote PASS on %s, got vote=%q ok=%v err=%v",
							flt.name, verdict.Vote, ok, jErr)
					}
				default:
					// Storage / Gateway fault on voice or audio-in -> casts on-chain abstain("gateway_file") (R2-CX-01)!
					if jErr != nil || !ok || verdict.Vote != "NO_VERDICT" || verdict.AbstainReason != "GATEWAY_FILE" {
						t.Fatalf("expected storage fault %s on %s to cast NO_VERDICT GATEWAY_FILE, got vote=%q reason=%q ok=%v err=%v",
							flt.name, mod.name, verdict.Vote, verdict.AbstainReason, ok, jErr)
					}
				}

				// Conversely, if the Worker ITSELF fails to serve its opening, Judge MUST still vote UNAVAILABLE!
				serveWorkerOpening.Store(false)
				unavailVerdict, uOK, uErr := judge.Judge(context.Background(), auditduty.AssignmentFile{
					ChainID:          "trueopen-devnet-1",
					TaskID:           taskID,
					ModelID:          modelID,
					PanelRound:       2,
					VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
					RegistrationHash: regHashes[mod.modelName],
					AuditB64:         auditduty.EncodeAudit(auditProto),
				})
				if uErr != nil || !uOK || unavailVerdict.Vote != "UNAVAILABLE" {
					t.Fatalf("expected Worker opening 404 to cast UNAVAILABLE, got vote=%q ok=%v err=%v",
						unavailVerdict.Vote, uOK, uErr)
				}
			})
		}
	}
}

func TestServesProfileEnforcesMediaCASReadinessBeforeOfferAndSweepsStaleSpool(t *testing.T) {
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"asr-v1": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input":         "speech-transcribe-v1",
				"sample_rate":   16000,
				"channels":      1,
				"chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages":         []string{"auto", "en"},
				"tasks":             []string{"transcribe"},
				"n_mels":            128,
				"chunk_seconds":     30,
				"temperature_milli": 0,
			},
			"specs": []map[string]any{
				{"max_chunks": 4, "batch_cap": 1, "work_units": 45},
			},
		},
		"clone-cas": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input":         "qwen-clone-cas",
				"sample_rate":   24000,
				"channels":      1,
				"chunk_samples": 48000,
				"units":         "weighted-v1",
				"languages":     []string{"English"},
			},
			"specs": []map[string]any{
				{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80},
			},
		},
		"clone-default": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input":              "qwen-clone",
				"sample_rate":        24000,
				"channels":           1,
				"chunk_samples":      48000,
				"units":              "weighted-v1",
				"languages":          []string{"English"},
				"spk_emb_dim":        2048,
				"spk_emb_abs_max":    32,
				"codebook_size":      4096,
				"ref_frames":         []uint64{1, 120},
				"ref_text_max_units": 64,
			},
			"specs": []map[string]any{
				{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80},
			},
		},
		"clone-legacy": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input":               "qwen-clone",
				"voice_prompt_policy": "legacy",
				"sample_rate":         24000,
				"channels":            1,
				"chunk_samples":       48000,
				"units":               "weighted-v1",
				"languages":           []string{"English"},
				"spk_emb_dim":         2048,
				"spk_emb_abs_max":     32,
				"codebook_size":       4096,
				"ref_frames":          []uint64{1, 120},
				"ref_text_max_units":  64,
			},
			"specs": []map[string]any{
				{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80},
			},
		},
	})

	makeProfile := func(runtimeClass, regHash string) chainclient.CurrentProfileSnapshot {
		return chainclient.CurrentProfileSnapshot{
			RuntimeClass: runtimeClass,
			VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
				EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
					SchemaVersion: 1,
					RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
						EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
						CommitmentSchemaVersion: 3,
						RegistrationHash:        regHash,
					}},
				},
			},
		}
	}

	asrProf := makeProfile(chainclient.RuntimeClassSpeechTranscribeV1, regHashes["asr-v1"])
	cloneCASProf := makeProfile(chainclient.RuntimeClassDiffusionStepSample, regHashes["clone-cas"])
	cloneDefaultProf := makeProfile(chainclient.RuntimeClassDiffusionStepSample, regHashes["clone-default"])
	cloneLegacyProf := makeProfile(chainclient.RuntimeClassDiffusionStepSample, regHashes["clone-legacy"])

	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	newWorker := func(cas *casclient.Client, casDir string) *DiffusionWorker {
		dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
			Service:       &imgvid.Service{BaseURL: "http://127.0.0.1:1"},
			Registry:      reg,
			StateDir:      t.TempDir(),
			PublicBaseURL: "https://worker.trueopen.example/ivc",
			Chain:         noopAuditChain{},
			MediaCAS:      cas,
			CASDir:        casDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		return dw
	}

	// 1. Missing MediaCAS -> rejects CAS profiles, still serves legacy inline qwen-clone.
	wNoCAS := newWorker(nil, "")
	for _, p := range []chainclient.CurrentProfileSnapshot{asrProf, cloneCASProf, cloneDefaultProf} {
		if err := wNoCAS.ServesProfile(p); err == nil {
			t.Fatalf("expected ServesProfile to reject CAS profile when MediaCAS is nil")
		}
	}
	if err := wNoCAS.ServesProfile(cloneLegacyProf); err != nil {
		t.Fatalf("expected legacy inline qwen-clone profile served without MediaCAS: %v", err)
	}

	// 2. Missing SignerPrivKey (only remote SignDigest without private key for TVP2 ECDH) -> rejects CAS profiles.
	wNoKey := newWorker(casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint: "https://cas.trueopen.example",
		SpoolDir:            t.TempDir(),
		DefaultDigestSigner: func(context.Context, [32]byte) ([]byte, []byte, error) {
			return priv.PubKey().SerializeCompressed(), make([]byte, 64), nil
		},
	}), "")
	if err := wNoKey.ServesProfile(asrProf); err == nil {
		t.Fatal("expected ServesProfile to reject CAS profile without SignerPrivKey")
	}

	// 3. Missing SpoolDir -> rejects CAS profiles.
	wNoSpool := newWorker(casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  "https://cas.trueopen.example",
		DefaultSignerPrivKey: priv,
	}), "")
	if err := wNoSpool.ServesProfile(cloneCASProf); err == nil {
		t.Fatal("expected ServesProfile to reject CAS profile without SpoolDir")
	}

	// 4. Unwritable SpoolDir (file instead of directory) -> rejects CAS profiles.
	notADir := filepath.Join(t.TempDir(), "file-blocking-dir")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	wBadSpool := newWorker(casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  "https://cas.trueopen.example",
		DefaultSignerPrivKey: priv,
		SpoolDir:             filepath.Join(notADir, "spool"),
	}), "")
	if err := wBadSpool.ServesProfile(cloneDefaultProf); err == nil {
		t.Fatal("expected ServesProfile to reject CAS profile with unwritable SpoolDir")
	}

	// 5. Fully configured MediaCAS + SignerPrivKey + writable SpoolDir (with marker-tagged stale crash residue
	// AND pre-placed static file) -> sweeps ONLY marker-tagged stale spool (CX-S4, R2-CX-04) and serves all CAS profiles!
	goodSpool := t.TempDir()
	staleRoot := filepath.Join(goodSpool, "panel-stale-crash")
	staleSubdir := filepath.Join(staleRoot, "lora")
	if err := os.MkdirAll(staleSubdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := casclient.WriteSpoolMarker(staleRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleSubdir, "secret.safetensors"), []byte("CRASHED_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	preplacedFile := filepath.Join(goodSpool, "preplaced.keep")
	if err := os.WriteFile(preplacedFile, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}
	wReady := newWorker(casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  "https://cas.trueopen.example",
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: priv,
		SpoolDir:             goodSpool,
	}), goodSpool)
	if _, err := os.Stat(staleRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected marked stale crash subdir swept on startup, err=%v", err)
	}
	if gotKeep, err := os.ReadFile(preplacedFile); err != nil || string(gotKeep) != "KEEP" {
		t.Fatalf("expected preplaced unmarked file preserved by startup sweep, got=%q err=%v", string(gotKeep), err)
	}
	for _, p := range []chainclient.CurrentProfileSnapshot{asrProf, cloneCASProf, cloneDefaultProf, cloneLegacyProf} {
		if err := wReady.ServesProfile(p); err != nil {
			t.Fatalf("expected fully configured node to serve profile: %v", err)
		}
	}
}

func TestPublicLoRAFetchesAttachTaskIDAndSessionIDHeaders(t *testing.T) {
	loraBytes := []byte("public-safetensors-lora-payload")
	loraSum := sha256.Sum256(loraBytes)
	loraHex := hex.EncodeToString(loraSum[:])
	wantTaskID := strings.Repeat("ab", 32)
	wantSessionID := strings.Repeat("cd", 32)
	wantModelID := strings.Repeat("ef", 32)

	var gotTaskHdr, gotSessionHdr, gotModelHdr string
	var hdrMu sync.Mutex
	storeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		gotTaskHdr = r.Header.Get("X-Trueopen-Task-Id")
		gotSessionHdr = r.Header.Get("X-Trueopen-Session-Id")
		gotModelHdr = r.Header.Get("X-Lora-Model-Id")
		hdrMu.Unlock()
		_, _ = w.Write(loraBytes)
	}))
	defer storeSrv.Close()

	builderOp := "trueopen1builderop"
	endpoints := mapEndpoints{
		builderOp: pinnedEndpoint(builderOp, storeSrv),
	}
	stores := BuilderLoraStores{
		Endpoints: endpoints,
		Selected:  staticTaskBuilders{builderOp},
	}

	ctx := WithLoraDownloadSessionID(context.Background(), wantSessionID)
	sources, err := stores.Sources(ctx, wantTaskID, wantModelID, 2)
	if err != nil || len(sources) != 1 {
		t.Fatalf("Sources: len=%d err=%v", len(sources), err)
	}
	if _, err := imgvid.FetchLoraFile(ctx, t.TempDir(), loraHex, int64(len(loraBytes)+64), sources); err != nil {
		t.Fatalf("FetchLoraFile: %v", err)
	}
	hdrMu.Lock()
	defer hdrMu.Unlock()
	if gotTaskHdr != wantTaskID || gotSessionHdr != wantSessionID || gotModelHdr != wantModelID {
		t.Fatalf("expected X-Trueopen-Task-Id=%q X-Trueopen-Session-Id=%q X-Lora-Model-Id=%q, got task=%q session=%q model=%q",
			wantTaskID, wantSessionID, wantModelID, gotTaskHdr, gotSessionHdr, gotModelHdr)
	}
}

func TestPanelMediaCASStorageFaultAbstainsGatewayFileWhileLocalFaultDoesNotVote(t *testing.T) {
	panelPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	wrongPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"asr-v1": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input":         "speech-transcribe-v1",
				"sample_rate":   16000,
				"channels":      1,
				"chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages":         []string{"auto", "en"},
				"tasks":             []string{"transcribe"},
				"n_mels":            128,
				"chunk_seconds":     30,
				"temperature_milli": 0,
			},
			"specs": []map[string]any{
				{"max_chunks": 4, "batch_cap": 1, "work_units": 45},
			},
		},
	})

	audioPlain := []byte("asr-audio-bytes-for-r2-cx-01")
	audioSHA := sha256.Sum256(audioPlain)
	audioSHAHex := hex.EncodeToString(audioSHA[:])
	taskID := strings.Repeat("b1", 32)
	modelID := strings.Repeat("88", 32)
	input := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
	delivered := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","model":"asr-v1","segments":[{"chunk_index":0,"end_ms":1000,"start_ms":0,"text":"ok"}],"task":"transcribe","text":"ok"}`)
	opening := []byte("HONEST-WORKER-ASR-OPENING-R2")

	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/opening/" + taskID:
			_, _ = w.Write(opening)
		case "/input/" + taskID:
			_, _ = w.Write(input)
		default:
			http.NotFound(w, r)
		}
	}))
	defer workerSrv.Close()

	var casMode atomic.Int32
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch casMode.Load() {
		case 1: // 404 storage fault
			http.NotFound(w, r)
		case 2: // 503 storage fault
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3: // 403 storage fault (with local key configured)
			w.WriteHeader(http.StatusForbidden)
		case 4: // legacy TVP1 from un-upgraded CAS server
			k := sha256.Sum256([]byte("legacy-k"))
			b, _, _ := casclient.SealPrivateCASBlob(k, casclient.KindAudioIn, audioPlain)
			_, _ = w.Write(b)
		case 5: // valid TVP2 addressed to wrongPriv -> local ECDH/GCM decrypt failure
			b, _, _ := casclient.SealTVP2Envelope(wrongPriv.PubKey(), casclient.KindAudioIn, audioPlain)
			_, _ = w.Write(b)
		default:
			b, _, _ := casclient.SealTVP2Envelope(panelPriv.PubKey(), casclient.KindAudioIn, audioPlain)
			_, _ = w.Write(b)
		}
	}))
	defer casSrv.Close()

	orderChain := staticPanelOrderChain{
		facts: chainclient.DiffusionOrderFacts{
			TaskID: taskID, ModelID: modelID, ProfileVersion: 1, TaskType: 10, WorkUnits: 45,
			InputHash: sha256.Sum256(input), OutputHash: sha256.Sum256(delivered), AnchorRoot: sha256.Sum256([]byte("r")),
		},
		profile: chainclient.CurrentModelProfileSnapshot{
			Profile: chainclient.CurrentProfileSnapshot{
				ModelID: modelID, RuntimeClass: chainclient.RuntimeClassSpeechTranscribeV1,
				VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
					EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
						SchemaVersion: 1,
						RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
							CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
							RegistrationHash:        regHashes["asr-v1"],
						}},
					},
				},
			},
		},
	}
	openSum := sha256.Sum256(opening)
	auditProto, _ := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId: mustDecodeHex(t, taskID), Positions: []uint64{0, 1},
		OpeningHash: openSum[:], OpeningSizeBytes: uint64(len(opening)),
		OpeningUri: workerSrv.URL + "/opening/" + taskID, AnchorCommitUri: workerSrv.URL + "/input/" + taskID,
	})
	assign := auditduty.AssignmentFile{
		ChainID: "trueopen-devnet-1", TaskID: taskID, ModelID: modelID, PanelRound: 2,
		VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		RegistrationHash: regHashes["asr-v1"], AuditB64: auditduty.EncodeAudit(auditProto),
	}

	makeJudge := func(cas *casclient.Client, spoolDir string) *auditduty.DiffusionJudge {
		panelDir := t.TempDir()
		if spoolDir == "" {
			spoolDir = filepath.Join(panelDir, "cas-spool")
		}
		return &auditduty.DiffusionJudge{
			Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
			Registry: reg,
			Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
				Chain: orderChain, HTTP: workerSrv.Client(), SpoolDir: spoolDir, MediaCAS: cas,
			}),
			Store: DiffusionPanelStore{Dir: filepath.Join(panelDir, "store")},
			Checker: &imgvid.Checker{
				Program: "ivc", RegistryDir: panelDir, WorkDir: panelDir,
				Run: func(context.Context, string, []string) ([]byte, int, error) {
					return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null}`), 0, nil
				},
			},
		}
	}

	keyedCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: panelPriv,
	})

	// Storage faults -> MUST cast NO_VERDICT with AbstainReason == "GATEWAY_FILE"!
	for _, code := range []int32{1, 2, 3, 4} {
		casMode.Store(code)
		v, ok, jErr := makeJudge(keyedCAS, "").Judge(context.Background(), assign)
		if jErr != nil || !ok || v.Vote != "NO_VERDICT" || v.AbstainReason != "GATEWAY_FILE" {
			t.Fatalf("storage fault mode=%d expected NO_VERDICT GATEWAY_FILE, got vote=%q reason=%q ok=%v err=%v",
				code, v.Vote, v.AbstainReason, ok, jErr)
		}
	}

	// Local fault 1: TVP2 decryption failure -> NO vote!
	casMode.Store(5)
	if v, ok, jErr := makeJudge(keyedCAS, "").Judge(context.Background(), assign); jErr == nil || ok || v.Vote != "" {
		t.Fatalf("local TVP2 decrypt fault expected no vote, got vote=%q ok=%v err=%v", v.Vote, ok, jErr)
	}

	// Local fault 2: Missing local signer key -> NO vote!
	casNoKey := casclient.NewClient(casclient.ClientConfig{RegionalCASEndpoint: casSrv.URL})
	casMode.Store(1)
	if v, ok, jErr := makeJudge(casNoKey, "").Judge(context.Background(), assign); jErr == nil || ok || v.Vote != "" {
		t.Fatalf("missing local CAS key expected no vote, got vote=%q ok=%v err=%v", v.Vote, ok, jErr)
	}

	// Local fault 3: Missing MediaCAS endpoint on panelMaterial -> NO vote!
	casNoEndpoint := casclient.NewClient(casclient.ClientConfig{DefaultSignerPrivKey: panelPriv})
	if v, ok, jErr := makeJudge(casNoEndpoint, "").Judge(context.Background(), assign); jErr == nil || ok || v.Vote != "" {
		t.Fatalf("missing local CAS endpoint expected no vote, got vote=%q ok=%v err=%v", v.Vote, ok, jErr)
	}

	// Local fault 4: Unwritable local spool dir (blocked by regular file) -> NO vote!
	casMode.Store(0)
	blockerFile := filepath.Join(t.TempDir(), "file-not-dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, ok, jErr := makeJudge(keyedCAS, filepath.Join(blockerFile, "sub")).Judge(context.Background(), assign); jErr == nil || ok || v.Vote != "" {
		t.Fatalf("local spool disk error expected no vote, got vote=%q ok=%v err=%v", v.Vote, ok, jErr)
	}
}

func TestRound2LoRAPublicFallbackOn403AndWithholdingWorkerDetection(t *testing.T) {
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	panelPriv, _ := secp256k1.GeneratePrivateKey()

	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"flux-lora": {
			"kind":           "image",
			"calls_per_step": 1,
			"order_input": map[string]any{
				"form":               "imgvid-ref-v1",
				"guidance_milli_min": 1000,
				"guidance_milli_max": 10000,
				"negative_prompt":    "empty",
				"reference":          map[string]any{"format": "png-rgb8", "width": 1, "height": 1, "max_bytes": 4096},
				"lora": map[string]any{
					"form": "imgvid-lora-v1", "max_loras": 1, "scale_milli_min": 100, "scale_milli_max": 2000, "apply": "dit",
					"file": map[string]any{"format": "safetensors-lora-v1", "max_bytes": 1 << 20},
				},
			},
			"specs": []map[string]any{
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 0, "loras": 1},
			},
		},
	})

	publicLoraBytes := bytes.Repeat([]byte("PUBLIC-BUILDER-LORA-SAFETENSORS-"), 32)
	publicLoraSHA := sha256.Sum256(publicLoraBytes)
	publicLoraHex := hex.EncodeToString(publicLoraSHA[:])

	// Regional MediaCAS returns HTTP 403 Forbidden (unbound/public LoRA behavior in nexus NX-S6 / R2-CX-02)!
	cas403Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"not a participant of a task referencing this object"}`, http.StatusForbidden)
	}))
	defer cas403Srv.Close()

	// Public Builder LoRA store serves publicLoraBytes when enabled.
	var servePublicStore atomic.Bool
	servePublicStore.Store(true)
	publicStoreSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !servePublicStore.Load() {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(publicLoraBytes)
	}))
	defer publicStoreSrv.Close()

	builderOp := "trueopen1builder403test"
	stores := BuilderLoraStores{
		Endpoints: mapEndpoints{builderOp: pinnedEndpoint(builderOp, publicStoreSrv)},
		Selected:  staticTaskBuilders{builderOp},
		HTTP:      publicStoreSrv.Client(),
	}

	// (a) Worker receives 403 from CAS -> falls back to public Builder LoRA store and succeeds!
	workerLoraDir := t.TempDir()
	pngOut := []byte("\x89PNG-r2-public-fallback")
	opOut := []byte("IVO1-R2-PUBLIC-FALLBACK")
	ivcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/generate":
			var body struct {
				Request imgvid.Request `json:"request"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rid := body.Request.RequestID
			// ivc3 reads strictly from workerLoraDir ([self.lora_dir])!
			got, err := os.ReadFile(filepath.Join(workerLoraDir, imgvid.LoraFileName(publicLoraHex)))
			if err != nil || !bytes.Equal(got, publicLoraBytes) {
				http.Error(w, "lora_unavailable", http.StatusConflict)
				return
			}
			fileLeaf, _ := imgvid.FileLeafHash(rid, pngOut)
			leaves := make([][32]byte, 10)
			for i := 0; i < 9; i++ {
				leaves[i] = sha256.Sum256([]byte{byte(i), 0x55})
			}
			leaves[9] = fileLeaf
			root, path := buildRFC6962MerkleProof(leaves, 9)
			fSum, oSum := sha256.Sum256(pngOut), sha256.Sum256(opOut)
			_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
				RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: 10,
				OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(opOut)),
				FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(pngOut)),
				MediaType: "image/png", OutputFilePath: path,
			})
		case strings.HasPrefix(r.URL.Path, "/v1/file/"):
			_, _ = w.Write(pngOut)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ivcSrv.Close()

	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: ivcSrv.URL},
		Registry:      reg,
		StateDir:      t.TempDir(),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		LoraDir:       workerLoraDir,
		LoraSources:   stores.Sources,
		ChainID:       "trueopen-devnet-1",
		Chain:         noopAuditChain{},
		MediaCAS: casclient.NewClient(casclient.ClientConfig{
			RegionalCASEndpoint:  cas403Srv.URL,
			ChainID:              "trueopen-devnet-1",
			SpoolDir:             t.TempDir(),
			DefaultSignerPrivKey: workerPriv,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	taskID := strings.Repeat("c4", 32)
	input := []byte(`{"prompt":"public lora on 403 cas","negative_prompt":"","seed":"3","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + publicLoraHex + `","scale_milli":700}]}`)
	dTask := worker.DiffusionTask{
		TaskID: taskID, SessionID: strings.Repeat("12", 32), Input: input,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("99", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
	}

	var delivery worker.DiffusionDelivery
	var genErr error
	for attempt := 0; attempt < 20; attempt++ {
		delivery, genErr = dw.Generator(regHashes["flux-lora"]).GenerateDiffusion(context.Background(), dTask)
		if genErr == nil {
			break
		}
		if !builderclient.IsRetryable(genErr) {
			t.Fatalf("Worker 403 CAS fallback returned non-retryable error: %v", genErr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if genErr != nil {
		t.Fatalf("Worker failed to fall back to public LoRA store on CAS 403: %v", genErr)
	}

	// (b) Panel receives 403 from CAS -> falls back to fetchLoras and votes PASS!
	var workerWithholdsLoRA atomic.Bool
	workerDataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/opening/" + taskID:
			_, _ = w.Write(opOut)
		case "/input/" + taskID:
			_, _ = w.Write(input)
		case "/lora/" + publicLoraHex:
			if workerWithholdsLoRA.Load() {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(publicLoraBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer workerDataSrv.Close()

	modelID := strings.Repeat("99", 32)
	orderChain := staticPanelOrderChain{
		facts: chainclient.DiffusionOrderFacts{
			TaskID: taskID, ModelID: modelID, ProfileVersion: 1, TaskType: 5, WorkUnits: 120,
			InputHash: sha256.Sum256(input), OutputHash: sha256.Sum256(delivery.File), AnchorRoot: delivery.AnchorRoot,
		},
		profile: chainclient.CurrentModelProfileSnapshot{
			Profile: chainclient.CurrentProfileSnapshot{
				ModelID: modelID, RuntimeClass: chainclient.RuntimeClassDiffusionStepSample,
				VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
					EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
						SchemaVersion: 1,
						RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
							CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
							RegistrationHash:        regHashes["flux-lora"],
						}},
					},
				},
			},
		},
	}
	panelDir := t.TempDir()
	panelCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  cas403Srv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: panelPriv,
	})
	judge := &auditduty.DiffusionJudge{
		Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
		Registry: reg,
		Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
			Chain:     orderChain,
			Builders:  staticTaskBuilders{builderOp},
			Endpoints: mapEndpoints{builderOp: pinnedEndpoint(builderOp, publicStoreSrv)},
			LoraHTTP:  publicStoreSrv.Client(),
			HTTP:      workerDataSrv.Client(),
			SpoolDir:  filepath.Join(panelDir, "cas-spool"),
			MediaCAS:  panelCAS,
		}),
		Store: DiffusionPanelStore{Dir: filepath.Join(panelDir, "store"), LoraCacheBytes: 8 << 20},
		Checker: &imgvid.Checker{
			Program: "ivc", RegistryDir: panelDir, WorkDir: panelDir,
			Run: func(context.Context, string, []string) ([]byte, int, error) {
				return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null,"sampled":[1,2],"replay":{"1":true,"2":true}}`), 0, nil
			},
		},
	}
	openSum := sha256.Sum256(opOut)
	auditProto, _ := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId: mustDecodeHex(t, taskID), Positions: []uint64{1, 2},
		OpeningHash: openSum[:], OpeningSizeBytes: uint64(len(opOut)),
		OpeningUri: workerDataSrv.URL + "/opening/" + taskID, AnchorCommitUri: workerDataSrv.URL + "/input/" + taskID,
	})
	assign := auditduty.AssignmentFile{
		ChainID: "trueopen-devnet-1", TaskID: taskID, ModelID: modelID, PanelRound: 2,
		VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		RegistrationHash: regHashes["flux-lora"], AuditB64: auditduty.EncodeAudit(auditProto),
	}

	vPass, ok, jErr := judge.Judge(context.Background(), assign)
	if jErr != nil || !ok || vPass.Vote != "PASS" {
		t.Fatalf("Panel 403 CAS fallback expected PASS, got vote=%q ok=%v err=%v", vPass.Vote, ok, jErr)
	}

	// (c) Panel receives 403 from CAS, public store lacks the LoRA, AND dishonest Worker withholds /lora/<sha> -> MUST vote UNAVAILABLE!
	servePublicStore.Store(false)
	workerWithholdsLoRA.Store(true)
	panelDir2 := t.TempDir()
	judge2 := *judge
	judge2.Store = DiffusionPanelStore{Dir: filepath.Join(panelDir2, "store"), LoraCacheBytes: 8 << 20}
	vUnavail, uOK, uErr := judge2.Judge(context.Background(), assign)
	if uErr != nil || !uOK || vUnavail.Vote != "UNAVAILABLE" {
		t.Fatalf("expected dishonest LoRA-withholding Worker to receive UNAVAILABLE on CAS 403, got vote=%q ok=%v err=%v",
			vUnavail.Vote, uOK, uErr)
	}
}

func TestWorkerTVP1ProtocolMismatchTripsHandraiseCircuitBreaker(t *testing.T) {
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"asr-v1": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input": "speech-transcribe-v1", "sample_rate": 16000, "channels": 1, "chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages": []string{"auto", "en"}, "tasks": []string{"transcribe"},
				"n_mels": 128, "chunk_seconds": 30, "temperature_milli": 0,
			},
			"specs": []map[string]any{{"max_chunks": 4, "batch_cap": 1, "work_units": 45}},
		},
		"clone-legacy": {
			"kind":              "speech",
			"samples_per_frame": 1920,
			"speech": map[string]any{
				"input": "qwen-clone", "voice_prompt_policy": "legacy",
				"sample_rate": 24000, "channels": 1, "chunk_samples": 48000, "units": "weighted-v1",
				"languages": []string{"English"}, "spk_emb_dim": 2048, "spk_emb_abs_max": 32,
				"codebook_size": 4096, "ref_frames": []uint64{1, 120}, "ref_text_max_units": 64,
			},
			"specs": []map[string]any{{"max_units": 64, "batch_cap": 1, "max_frames": 232, "work_units": 80}},
		},
	})

	audioPlain := []byte("legacy-tvp1-audio")
	audioSHA := sha256.Sum256(audioPlain)
	audioHex := hex.EncodeToString(audioSHA[:])
	var serverMode atomic.Int32 // 0 = old nexus (rejects V2 with 401, accepts V1 -> serves TVP1); 1 = hard 401
	tvp1Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serverMode.Load() == 1 || r.Header.Get(casclient.HeaderCASAuthVersion) == casclient.CASAuthVersionV2 {
			http.Error(w, "v1-only or auth rejected", http.StatusUnauthorized)
			return
		}
		k := sha256.Sum256([]byte("old-shared-key"))
		blob, _, _ := casclient.SealPrivateCASBlob(k, casclient.KindAudioIn, audioPlain)
		_, _ = w.Write(blob)
	}))
	defer tvp1Server.Close()

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	advanceClock := func(d time.Duration) {
		nowMu.Lock()
		curNow = curNow.Add(d)
		nowMu.Unlock()
	}

	spoolDir := t.TempDir()
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: "http://127.0.0.1:1"},
		Registry:      reg,
		StateDir:      t.TempDir(),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		CASDir:        spoolDir,
		ChainID:       "trueopen-devnet-1",
		Chain:         noopAuditChain{},
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		},
		MediaCAS: casclient.NewClient(casclient.ClientConfig{
			RegionalCASEndpoint:  tvp1Server.URL,
			ChainID:              "trueopen-devnet-1",
			SpoolDir:             spoolDir,
			DefaultSignerPrivKey: workerPriv,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	asrProf := chainclient.CurrentProfileSnapshot{
		RuntimeClass: chainclient.RuntimeClassSpeechTranscribeV1,
		VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
			EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
				SchemaVersion: 1,
				RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
					EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening), CommitmentSchemaVersion: 3, RegistrationHash: regHashes["asr-v1"],
				}},
			},
		},
	}
	legacyProf := chainclient.CurrentProfileSnapshot{
		RuntimeClass: chainclient.RuntimeClassDiffusionStepSample,
		VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
			EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
				SchemaVersion: 1,
				RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
					EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening), CommitmentSchemaVersion: 3, RegistrationHash: regHashes["clone-legacy"],
				}},
			},
		},
	}

	if err := dw.ServesProfile(asrProf); err != nil {
		t.Fatalf("before TVP1 mismatch, ServesProfile should pass: %v", err)
	}

	_, gErr := dw.Generator(regHashes["asr-v1"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: strings.Repeat("d5", 32), SessionID: strings.Repeat("15", 32),
		Input:      []byte(`{"audio_sha256":"` + audioHex + `","language":"en","task":"transcribe","temperature_milli":0}`),
		Generation: nodewire.GenerationContext{TaskType: 10, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 45}},
	})
	if !errors.Is(gErr, casclient.ErrCASLegacyTVP1Unsupported) {
		t.Fatalf("expected ErrCASLegacyTVP1Unsupported, got %v", gErr)
	}
	if !dw.CASProtocolIncompatible() {
		t.Fatal("expected CASProtocolIncompatible() == true after legacy TVP1 response")
	}
	if err := dw.ServesProfile(asrProf); err == nil {
		t.Fatal("expected ServesProfile to pause CAS profile handraises after TVP1 protocol mismatch")
	}
	if err := dw.ServesProfile(legacyProf); err != nil {
		t.Fatalf("expected non-CAS legacy profile to remain servable: %v", err)
	}

	// R3-CX-04: Advancing past the 5-minute TTL automatically recovers CAS profile handraises without process restart!
	advanceClock(6 * time.Minute)
	if dw.CASProtocolIncompatible() {
		t.Fatal("expected CASProtocolIncompatible() to auto-recover after 5m TTL")
	}
	if err := dw.ServesProfile(asrProf); err != nil {
		t.Fatalf("expected ServesProfile to auto-recover after 5m TTL: %v", err)
	}

	// Consecutive hard 401 rejections (where V1 retry ALSO returns 401) pause handraises for 5m and auto-recover!
	serverMode.Store(1)
	for i := 0; i < 2; i++ {
		_, err401 := dw.Generator(regHashes["asr-v1"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
			TaskID: strings.Repeat("e6", 32), SessionID: strings.Repeat("16", 32),
			Input:      []byte(`{"audio_sha256":"` + audioHex + `","language":"en","task":"transcribe","temperature_milli":0}`),
			Generation: nodewire.GenerationContext{TaskType: 10, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 45}},
		})
		if !errors.Is(err401, casclient.ErrCASAuthRejected) {
			t.Fatalf("expected ErrCASAuthRejected on hard 401, got %v", err401)
		}
	}
	if err := dw.ServesProfile(asrProf); err == nil {
		t.Fatal("expected consecutive 401 rejections on audio-in to temporarily pause CAS profile handraises")
	}
	advanceClock(6 * time.Minute)
	if err := dw.ServesProfile(asrProf); err != nil {
		t.Fatalf("expected consecutive-401 pause to auto-recover after 5m TTL: %v", err)
	}
}

func TestRound3TruncatedStreamMultiLoRAFallbackAndTempSweep(t *testing.T) {
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"asr-v1": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input": "speech-transcribe-v1", "sample_rate": 16000, "channels": 1, "chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages": []string{"auto", "en"}, "tasks": []string{"transcribe"},
				"n_mels": 128, "chunk_seconds": 30, "temperature_milli": 0,
			},
			"specs": []map[string]any{{"max_chunks": 4, "batch_cap": 1, "work_units": 45}},
		},
		"flux-2lora": {
			"kind":           "image",
			"calls_per_step": 1,
			"order_input": map[string]any{
				"form":               "imgvid-ref-v1",
				"guidance_milli_min": 1000,
				"guidance_milli_max": 10000,
				"negative_prompt":    "empty",
				"reference":          map[string]any{"format": "png-rgb8", "width": 1, "height": 1, "max_bytes": 4096},
				"lora": map[string]any{
					"form": "imgvid-lora-v1", "max_loras": 2, "scale_milli_min": 100, "scale_milli_max": 2000, "apply": "dit",
					"file": map[string]any{"format": "safetensors-lora-v1", "max_bytes": 1 << 20},
				},
			},
			"specs": []map[string]any{
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 0, "loras": 1},
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 140, "references": 0, "loras": 2},
			},
		},
	})

	audioPlain := bytes.Repeat([]byte("ASR-TRUNCATED-TEST-AUDIO-"), 64)
	audioSHA := sha256.Sum256(audioPlain)
	audioHex := hex.EncodeToString(audioSHA[:])
	var audioChunked bytes.Buffer
	if err := casclient.SealTVP2Stream(&audioChunked, bytes.NewReader(audioPlain), workerPriv.PubKey(), casclient.KindAudioIn, audioSHA, 128); err != nil {
		t.Fatal(err)
	}
	truncatedAudioEnv := audioChunked.Bytes()[:len(audioChunked.Bytes())/2]

	lora1Bytes := bytes.Repeat([]byte("CACHED-LORA-1-SAFETENSORS-"), 32)
	lora1SHA := sha256.Sum256(lora1Bytes)
	lora1Hex := hex.EncodeToString(lora1SHA[:])

	lora2Bytes := bytes.Repeat([]byte("PUBLIC-LORA-2-SAFETENSORS-"), 32)
	lora2SHA := sha256.Sum256(lora2Bytes)
	lora2Hex := hex.EncodeToString(lora2SHA[:])

	privateLora3Bytes := bytes.Repeat([]byte("PRIVATE-LORA-3-RETRY-CACHE-"), 32)
	privateLora3SHA := sha256.Sum256(privateLora3Bytes)
	privateLora3Hex := hex.EncodeToString(privateLora3SHA[:])
	privateLora3Env, _, err := casclient.SealTVP2Envelope(workerPriv.PubKey(), casclient.KindLoRA, privateLora3Bytes)
	if err != nil {
		t.Fatal(err)
	}

	var casStatusForLora2 atomic.Int32
	casStatusForLora2.Store(http.StatusForbidden) // 403 first, then 503
	var lora3CASDownloads atomic.Int32

	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/audio-in/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(truncatedAudioEnv)
		case strings.HasSuffix(r.URL.Path, "/"+privateLora3Hex):
			lora3CASDownloads.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(privateLora3Env)
		default:
			w.WriteHeader(int(casStatusForLora2.Load()))
		}
	}))
	defer casSrv.Close()

	publicStoreSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/"+lora1Hex):
			_, _ = w.Write(lora1Bytes)
		case strings.HasSuffix(r.URL.Path, "/"+lora2Hex):
			_, _ = w.Write(lora2Bytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer publicStoreSrv.Close()

	builderOp := "trueopen1r3builder"
	stores := BuilderLoraStores{
		Endpoints: mapEndpoints{builderOp: pinnedEndpoint(builderOp, publicStoreSrv)},
		Selected:  staticTaskBuilders{builderOp},
		HTTP:      publicStoreSrv.Client(),
	}

	workerLoraDir := t.TempDir()
	// Pre-place LoRA #1 in local cache AND a stale .cas-stream-*.tmp file to verify R3-CX-06 startup sweep!
	if err := os.WriteFile(filepath.Join(workerLoraDir, imgvid.LoraFileName(lora1Hex)), lora1Bytes, 0o644); err != nil {
		t.Fatal(err)
	}
	staleStreamTmp := filepath.Join(workerLoraDir, ".cas-stream-crashed99.tmp")
	if err := os.WriteFile(staleStreamTmp, []byte("PARTIAL_ORPHAN_STREAM"), 0o600); err != nil {
		t.Fatal(err)
	}

	pngOut := []byte("\x89PNG-r3-multi-lora")
	opOut := []byte("IVO1-R3-MULTI-LORA")
	var failFirstLora3Generate atomic.Bool
	failFirstLora3Generate.Store(true)

	ivcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/generate":
			var body struct {
				Request imgvid.Request `json:"request"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, lr := range body.Request.Loras {
				if _, err := os.Stat(filepath.Join(workerLoraDir, imgvid.LoraFileName(lr.SHA256))); err != nil {
					http.Error(w, "lora_unavailable", http.StatusConflict)
					return
				}
			}
			if len(body.Request.Loras) == 1 && body.Request.Loras[0].SHA256 == privateLora3Hex && failFirstLora3Generate.CompareAndSwap(true, false) {
				http.Error(w, "service busy loading weights", http.StatusServiceUnavailable)
				return
			}
			rid := body.Request.RequestID
			fileLeaf, _ := imgvid.FileLeafHash(rid, pngOut)
			leaves := make([][32]byte, 10)
			for i := 0; i < 9; i++ {
				leaves[i] = sha256.Sum256([]byte{byte(i), 0x71})
			}
			leaves[9] = fileLeaf
			root, path := buildRFC6962MerkleProof(leaves, 9)
			fSum, oSum := sha256.Sum256(pngOut), sha256.Sum256(opOut)
			_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
				RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: 10,
				OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(opOut)),
				FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(pngOut)),
				MediaType: "image/png", OutputFilePath: path,
			})
		case strings.HasPrefix(r.URL.Path, "/v1/file/"):
			_, _ = w.Write(pngOut)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ivcSrv.Close()

	spoolDir := t.TempDir()
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: ivcSrv.URL},
		Registry:      reg,
		StateDir:      t.TempDir(),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		LoraDir:       workerLoraDir,
		LoraSources:   stores.Sources,
		CASDir:        spoolDir,
		ChainID:       "trueopen-devnet-1",
		Chain:         noopAuditChain{},
		MediaCAS: casclient.NewClient(casclient.ClientConfig{
			RegionalCASEndpoint:  casSrv.URL,
			ChainID:              "trueopen-devnet-1",
			SpoolDir:             spoolDir,
			DefaultSignerPrivKey: workerPriv,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// R3-CX-06: Stale .cas-stream-*.tmp MUST be swept on startup while valid cached LoRA #1 remains intact!
	if _, err := os.Stat(staleStreamTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale .cas-stream-*.tmp swept on startup, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(workerLoraDir, imgvid.LoraFileName(lora1Hex))); err != nil {
		t.Fatalf("expected pre-cached LoRA #1 preserved on startup: %v", err)
	}

	// 1. R3-CX-01 (Worker): Mid-stream truncated TVP2 alg=0x02 download MUST be classified as retryable ErrCASServerFault!
	_, truncErr := dw.Generator(regHashes["asr-v1"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: strings.Repeat("f1", 32), SessionID: strings.Repeat("21", 32),
		Input:      []byte(`{"audio_sha256":"` + audioHex + `","language":"en","task":"transcribe","temperature_milli":0}`),
		Generation: nodewire.GenerationContext{TaskType: 10, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 45}},
	})
	if !builderclient.IsRetryable(truncErr) || !errors.Is(truncErr, casclient.ErrCASServerFault) || errors.Is(truncErr, casclient.ErrCASDecryptFailed) {
		t.Fatalf("expected mid-stream truncated TVP2 on Worker to be retryable ErrCASServerFault (NOT ErrCASDecryptFailed), got retryable=%v err=%v",
			builderclient.IsRetryable(truncErr), truncErr)
	}

	// 2. R3-CX-02 (a): 2-LoRA order where LoRA #1 hits local cache and LoRA #2 returns 403 from CAS -> falls back to public store!
	twoLoraInput := []byte(`{"prompt":"two loras","negative_prompt":"","seed":"1","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + lora1Hex + `","scale_milli":700},{"sha256":"` + lora2Hex + `","scale_milli":600}]}`)
	twoLoraTask := worker.DiffusionTask{
		TaskID: strings.Repeat("f2", 32), SessionID: strings.Repeat("22", 32), Input: twoLoraInput,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("55", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 140}},
	}
	var genErr error
	for attempt := 0; attempt < 20; attempt++ {
		_, genErr = dw.Generator(regHashes["flux-2lora"]).GenerateDiffusion(context.Background(), twoLoraTask)
		if genErr == nil {
			break
		}
		if !builderclient.IsRetryable(genErr) {
			t.Fatalf("2-LoRA order (cached #1 + 403 #2) failed permanently instead of falling back: %v", genErr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if genErr != nil {
		t.Fatalf("2-LoRA order failed to complete via public fallback: %v", genErr)
	}

	// 3. R3-CX-02 (b): Remove LoRA #2 from local cache and switch MediaCAS to 503 -> falls back to public store and succeeds!
	_ = os.Remove(filepath.Join(workerLoraDir, imgvid.LoraFileName(lora2Hex)))
	casStatusForLora2.Store(http.StatusServiceUnavailable)
	singleLora2Input := []byte(`{"prompt":"503 cas public fallback","negative_prompt":"","seed":"2","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + lora2Hex + `","scale_milli":600}]}`)
	singleLora2Task := worker.DiffusionTask{
		TaskID: strings.Repeat("f3", 32), SessionID: strings.Repeat("23", 32), Input: singleLora2Input,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("55", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
	}
	for attempt := 0; attempt < 20; attempt++ {
		_, genErr = dw.Generator(regHashes["flux-2lora"]).GenerateDiffusion(context.Background(), singleLora2Task)
		if genErr == nil {
			break
		}
		if !builderclient.IsRetryable(genErr) {
			t.Fatalf("503 CAS fallback returned non-retryable error: %v", genErr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if genErr != nil {
		t.Fatalf("503 CAS failed to fall back to public Builder LoRA store: %v", genErr)
	}

	// 4. R3-CX-06: Retryable generate failure retains already-verified staged private LoRA without re-downloading!
	lora3Input := []byte(`{"prompt":"retry keeps staged lora","negative_prompt":"","seed":"4","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + privateLora3Hex + `","scale_milli":800}]}`)
	lora3Task := worker.DiffusionTask{
		TaskID: strings.Repeat("f4", 32), SessionID: strings.Repeat("24", 32), Input: lora3Input,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("55", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
	}
	_, firstErr := dw.Generator(regHashes["flux-2lora"]).GenerateDiffusion(context.Background(), lora3Task)
	if !builderclient.IsRetryable(firstErr) {
		t.Fatalf("expected first attempt 503 from ivc service to be retryable, got %v", firstErr)
	}
	if _, secondErr := dw.Generator(regHashes["flux-2lora"]).GenerateDiffusion(context.Background(), lora3Task); secondErr != nil {
		t.Fatalf("expected second attempt to succeed, got %v", secondErr)
	}
	if gotDownloads := lora3CASDownloads.Load(); gotDownloads != 1 {
		t.Fatalf("expected private LoRA downloaded only ONCE across retryable generate failure, got %d downloads", gotDownloads)
	}
}

type mutableHeightAuditChain struct {
	height atomic.Uint64
}

func (m *mutableHeightAuditChain) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

func (m *mutableHeightAuditChain) CommittedHeight(context.Context) (uint64, error) {
	return m.height.Load(), nil
}

// TestRound4PrivateLoRADeadlineCrashSweepAndPanelLocalFaultAttribution covers:
//   - R4-CX-01 (a): private CAS LoRA is zero-wiped immediately when a retryable attempt terminates
//     on context cancellation/deadline OR past InferDeadlineHeight, and swept by Step /
//     SweepExpiredPrivateCASLoRAs when backoff expires without another GenerateDiffusion call;
//   - R4-CX-01 (b): crash leaving <sha>.safetensors + .private-cas-<sha>.marker without a persisted
//     task record is zero-wiped on the next NewDiffusionWorker startup (while public LoRAs and
//     persisted-record private CAS LoRAs remain intact);
//   - R4-CX-02: local signer failures and local disk dispatch.ErrTVP2OutputWrite errors wrapped in
//     casclient.ErrCASFetchFailed do NOT cast abstain("gateway_file");
//   - R4-CX-04: BuildRuntimeWithOptions ignores and clears DeprecatedCASKeyHex without error.
func TestRound4PrivateLoRADeadlineCrashSweepAndPanelLocalFaultAttribution(t *testing.T) {
	workerPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, regHashes := buildTestRegistry(t, map[string]map[string]any{
		"asr-r4": {
			"kind":   "speech",
			"engine": "transcribe",
			"speech": map[string]any{
				"input": "speech-transcribe-v1", "sample_rate": 16000, "channels": 1, "chunk_samples": 480000,
			},
			"transcribe": map[string]any{
				"languages": []string{"auto", "en"}, "tasks": []string{"transcribe"},
				"n_mels": 128, "chunk_seconds": 30, "temperature_milli": 0,
			},
			"specs": []map[string]any{{"max_chunks": 4, "batch_cap": 1, "work_units": 45}},
		},
		"flux-r4": {
			"kind":           "image",
			"calls_per_step": 1,
			"order_input": map[string]any{
				"form":               "imgvid-ref-v1",
				"guidance_milli_min": 1000,
				"guidance_milli_max": 10000,
				"negative_prompt":    "empty",
				"reference":          map[string]any{"format": "png-rgb8", "width": 1, "height": 1, "max_bytes": 4096},
				"lora": map[string]any{
					"form": "imgvid-lora-v1", "max_loras": 2, "scale_milli_min": 100, "scale_milli_max": 2000, "apply": "dit",
					"file": map[string]any{"format": "safetensors-lora-v1", "max_bytes": 1 << 20},
				},
			},
			"specs": []map[string]any{
				{"width": 512, "height": 512, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 0, "loras": 1},
			},
		},
	})
	fluxRegHash := regHashes["flux-r4"]
	asrRegHash := regHashes["asr-r4"]

	loraCancelPlain := bytes.Repeat([]byte("PRIVATE_LORA_CANCEL_SECRET!"), 64)
	loraCancelBlob, loraCancelSHA, err := casclient.SealTVP2Envelope(workerPriv.PubKey(), casclient.KindLoRA, loraCancelPlain)
	if err != nil {
		t.Fatal(err)
	}
	loraCancelHex := hex.EncodeToString(loraCancelSHA[:])

	loraSweepPlain := bytes.Repeat([]byte("PRIVATE_LORA_SWEEP_SECRET!!"), 64)
	loraSweepBlob, loraSweepSHA, err := casclient.SealTVP2Envelope(workerPriv.PubKey(), casclient.KindLoRA, loraSweepPlain)
	if err != nil {
		t.Fatal(err)
	}
	loraSweepHex := hex.EncodeToString(loraSweepSHA[:])

	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/cas/lora/" + loraCancelHex:
			_, _ = w.Write(loraCancelBlob)
		case "/v1/cas/lora/" + loraSweepHex:
			_, _ = w.Write(loraSweepBlob)
		default:
			http.NotFound(w, r)
		}
	}))
	defer casSrv.Close()

	var cancelDuringGenerate atomic.Value // stores context.CancelFunc
	ivcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fn, ok := cancelDuringGenerate.Load().(context.CancelFunc); ok && fn != nil {
			fn()
		}
		http.Error(w, "service overloaded", http.StatusServiceUnavailable)
	}))
	defer ivcSrv.Close()

	nowMu := sync.Mutex{}
	curTime := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advanceClock := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}

	chain := &mutableHeightAuditChain{}
	chain.height.Store(100)
	stateDir := t.TempDir()
	loraDir := t.TempDir()
	spoolDir := t.TempDir()

	makeWorker := func() *DiffusionWorker {
		dw, wErr := NewDiffusionWorker(DiffusionWorkerConfig{
			Service:       &imgvid.Service{BaseURL: ivcSrv.URL},
			Registry:      reg,
			StateDir:      stateDir,
			PublicBaseURL: "https://worker.trueopen.example/ivc",
			LoraDir:       loraDir,
			CASDir:        spoolDir,
			ChainID:       "trueopen-devnet-1",
			Chain:         chain,
			Now:           nowFn,
			MediaCAS: casclient.NewClient(casclient.ClientConfig{
				RegionalCASEndpoint:  casSrv.URL,
				ChainID:              "trueopen-devnet-1",
				SpoolDir:             spoolDir,
				DefaultSignerPrivKey: workerPriv,
			}),
		})
		if wErr != nil {
			t.Fatalf("NewDiffusionWorker: %v", wErr)
		}
		return dw
	}

	dw := makeWorker()

	// R4-CX-01 (a.1): Retryable failure ending with cancelled/expired task context MUST zero-wipe private LoRA immediately!
	taskCtx, cancelTask := context.WithCancel(context.Background())
	cancelDuringGenerate.Store(cancelTask)
	cancelInput := []byte(`{"prompt":"deadline cancel","negative_prompt":"","seed":"1","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraCancelHex + `","scale_milli":800}]}`)
	_, err = dw.Generator(fluxRegHash).GenerateDiffusion(taskCtx, worker.DiffusionTask{
		TaskID: strings.Repeat("c1", 32), SessionID: strings.Repeat("31", 32), Input: cancelInput,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("55", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
	})
	cancelDuringGenerate.Store(context.CancelFunc(func() {}))
	if err == nil {
		t.Fatalf("expected GenerateDiffusion failure when ivc returns 503 and context cancels")
	}
	if _, statErr := os.Stat(filepath.Join(loraDir, imgvid.LoraFileName(loraCancelHex))); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected private CAS LoRA zero-wiped immediately when task context cancels, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(privateCASLoRAMarkerPath(loraDir, loraCancelHex)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected private CAS LoRA marker removed when task context cancels, statErr=%v", statErr)
	}

	// R4-CX-01 (a.2): Retryable 503 within deadline keeps staged LoRA for fast retry, then Step() past
	// InferDeadlineHeight / wall-clock expiry zero-wipes it even if GenerateDiffusion is never called again!
	sweepInput := []byte(`{"prompt":"backoff expires","negative_prompt":"","seed":"2","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraSweepHex + `","scale_milli":800}]}`)
	_, err = dw.Generator(fluxRegHash).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: strings.Repeat("c2", 32), SessionID: strings.Repeat("32", 32), Input: sweepInput,
		InferDeadlineHeight: 110, InferDeadlineRecorded: true,
		Generation: nodewire.GenerationContext{ModelID: strings.Repeat("55", 32), ProfileVersion: 1, TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
	})
	if !builderclient.IsRetryable(err) {
		t.Fatalf("expected retryable 503 error within deadline, got %v", err)
	}
	sweepLoraPath := filepath.Join(loraDir, imgvid.LoraFileName(loraSweepHex))
	if _, statErr := os.Stat(sweepLoraPath); statErr != nil {
		t.Fatalf("expected private CAS LoRA retained during active retry window: %v", statErr)
	}
	// Advance chain height past InferDeadlineHeight (110 -> 115) and run Step(): must zero-wipe!
	chain.height.Store(115)
	advanceClock(time.Minute)
	if sErr := dw.Step(context.Background()); sErr != nil {
		t.Fatalf("dw.Step: %v", sErr)
	}
	if _, statErr := os.Stat(sweepLoraPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected expired unpersisted private CAS LoRA swept on Step() past deadline height, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(privateCASLoRAMarkerPath(loraDir, loraSweepHex)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected expired private CAS LoRA marker removed on Step(), statErr=%v", statErr)
	}

	// R4-CX-01 (b): Simulate a crash after writing .private-cas-<sha>.marker + <sha>.safetensors
	// before persisting any task record; next NewDiffusionWorker startup MUST zero-wipe the orphan
	// while keeping pre-cached public LoRAs untouched!
	crashPlain := bytes.Repeat([]byte("CRASH_ORPHAN_PRIVATE_LORA!"), 32)
	crashSHA := sha256.Sum256(crashPlain)
	crashHex := hex.EncodeToString(crashSHA[:])
	crashPath := filepath.Join(loraDir, imgvid.LoraFileName(crashHex))
	if err := writePrivateCASLoRAMarker(loraDir, crashHex, nowFn().Add(10*time.Minute), 200); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crashPath, crashPlain, 0o644); err != nil {
		t.Fatal(err)
	}
	crashFD, err := os.Open(crashPath)
	if err != nil {
		t.Fatal(err)
	}
	defer crashFD.Close()

	pubPlain := bytes.Repeat([]byte("PUBLIC_CACHED_LORA"), 16)
	pubSHA := sha256.Sum256(pubPlain)
	pubHex := hex.EncodeToString(pubSHA[:])
	pubPath := filepath.Join(loraDir, imgvid.LoraFileName(pubHex))
	if err := os.WriteFile(pubPath, pubPlain, 0o644); err != nil {
		t.Fatal(err)
	}

	_ = makeWorker()
	if _, statErr := os.Stat(crashPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected crash-orphaned private CAS LoRA unlinked on startup, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(privateCASLoRAMarkerPath(loraDir, crashHex)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected crash-orphaned private CAS LoRA marker unlinked on startup, statErr=%v", statErr)
	}
	wipedBytes := make([]byte, len(crashPlain))
	if n, rErr := crashFD.ReadAt(wipedBytes, 0); rErr != nil || n != len(crashPlain) {
		t.Fatalf("ReadAt on open fd after startup zero-wipe: n=%d err=%v", n, rErr)
	}
	for i, b := range wipedBytes {
		if b != 0 {
			t.Fatalf("expected crash-orphaned private CAS LoRA zero-overwritten before unlink, byte[%d]=0x%02x", i, b)
		}
	}
	if _, statErr := os.Stat(pubPath); statErr != nil {
		t.Fatalf("expected pre-cached public LoRA preserved on startup: %v", statErr)
	}

	// R4-CX-02: Local signer failure and local disk ErrTVP2OutputWrite wrapped inside ErrCASFetchFailed
	// MUST NOT be classified as imgvid.ErrCASGatewayFileUnavailable (abstain("gateway_file"))!
	localDiskErr := fmt.Errorf("%w: %w: ENOSPC writing local spool", casclient.ErrCASFetchFailed, dispatch.ErrTVP2OutputWrite)
	if got := classifyPanelVoiceOrAudioCASErr(localDiskErr); errors.Is(got, imgvid.ErrCASGatewayFileUnavailable) {
		t.Fatalf("local disk ErrTVP2OutputWrite must NOT classify as GATEWAY_FILE abstention, got %v", got)
	}
	localSignerErr := fmt.Errorf("%w: casclient: SignDigest failed: hardware token offline", casclient.ErrCASFetchFailed)
	if got := classifyPanelVoiceOrAudioCASErr(localSignerErr); errors.Is(got, imgvid.ErrCASGatewayFileUnavailable) {
		t.Fatalf("local signer failure must NOT classify as GATEWAY_FILE abstention, got %v", got)
	}

	// Also verify end-to-end through DiffusionJudge when the panel's DefaultDigestSigner fails locally!
	audioPlain := []byte("RIFF-r4-audio")
	audioSHA := sha256.Sum256(audioPlain)
	audioHex := hex.EncodeToString(audioSHA[:])
	asrInput := []byte(`{"audio_sha256":"` + audioHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
	asrDelivered := []byte(`{"schema":"trueopen.speech_transcribe.v1","language":"en","duration_ms":1000,"text":"ok","segments":[{"id":0,"start_ms":0,"end_ms":1000,"text":"ok"}]}`)
	asrOpening := []byte("IVO1-R4-ASR")
	taskID := strings.Repeat("d4", 32)
	modelID := strings.Repeat("78", 32)

	workerOpenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/opening/" + taskID:
			_, _ = w.Write(asrOpening)
		case "/input/" + taskID:
			_, _ = w.Write(asrInput)
		default:
			http.NotFound(w, r)
		}
	}))
	defer workerOpenSrv.Close()

	brokenSignerCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint: casSrv.URL,
		ChainID:             "trueopen-devnet-1",
		SpoolDir:            t.TempDir(),
		DefaultDigestSigner: func(context.Context, [32]byte) ([]byte, []byte, error) {
			return nil, nil, errors.New("local remote-signer UDS disconnected")
		},
		DefaultDecryptionPrivKey: workerPriv,
	})
	orderChain := staticPanelOrderChain{
		facts: chainclient.DiffusionOrderFacts{
			TaskID: taskID, ModelID: modelID, ProfileVersion: 1, TaskType: 10, WorkUnits: 45,
			InputHash: sha256.Sum256(asrInput), OutputHash: sha256.Sum256(asrDelivered), AnchorRoot: sha256.Sum256([]byte("root")),
		},
		profile: chainclient.CurrentModelProfileSnapshot{
			Profile: chainclient.CurrentProfileSnapshot{
				ModelID: modelID, RuntimeClass: chainclient.RuntimeClassSpeechTranscribeV1,
				VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
					EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
						SchemaVersion: 1,
						RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
							CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
							RegistrationHash:        asrRegHash,
						}},
					},
				},
			},
		},
	}
	panelDir := t.TempDir()
	judge := &auditduty.DiffusionJudge{
		Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
		Registry: reg,
		Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
			Chain: orderChain, HTTP: workerOpenSrv.Client(), SpoolDir: filepath.Join(panelDir, "spool"), MediaCAS: brokenSignerCAS,
		}),
		Store: DiffusionPanelStore{Dir: filepath.Join(panelDir, "store")},
		Checker: &imgvid.Checker{
			Program: "ivc", RegistryDir: panelDir, WorkDir: panelDir,
			Run: func(context.Context, string, []string) ([]byte, int, error) {
				t.Fatalf("checker must not execute when local signer fails")
				return nil, 1, nil
			},
		},
	}
	openSum := sha256.Sum256(asrOpening)
	auditProto, err := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId:           mustDecodeHex(t, taskID),
		Positions:        []uint64{1, 2},
		OpeningHash:      openSum[:],
		OpeningSizeBytes: uint64(len(asrOpening)),
		OpeningUri:       workerOpenSrv.URL + "/opening/" + taskID,
		AnchorCommitUri:  workerOpenSrv.URL + "/input/" + taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	verdict, decided, jErr := judge.Judge(context.Background(), auditduty.AssignmentFile{
		ChainID:          "trueopen-devnet-1",
		TaskID:           taskID,
		ModelID:          modelID,
		PanelRound:       2,
		VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		RegistrationHash: asrRegHash,
		AuditB64:         auditduty.EncodeAudit(auditProto),
	})
	if decided || jErr == nil || verdict.Vote != "" {
		t.Fatalf("expected local signer failure to return (decided=false, err!=nil) without casting GATEWAY_FILE, got decided=%v verdict=%+v err=%v", decided, verdict, jErr)
	}

	// Also verify the LoRA panel path (diffusion_panel.go:474) does NOT cast GATEWAY_FILE on local signer failure!
	loraTaskID := strings.Repeat("d5", 32)
	loraPanelInput := []byte(`{"prompt":"panel signer fail","negative_prompt":"","seed":"1","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraCancelHex + `","scale_milli":800}]}`)
	loraOpenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/opening/" + loraTaskID:
			_, _ = w.Write(asrOpening)
		case "/input/" + loraTaskID:
			_, _ = w.Write(loraPanelInput)
		default:
			http.NotFound(w, r)
		}
	}))
	defer loraOpenSrv.Close()
	loraOrderChain := staticPanelOrderChain{
		facts: chainclient.DiffusionOrderFacts{
			TaskID: loraTaskID, ModelID: modelID, ProfileVersion: 1, TaskType: 5, WorkUnits: 120,
			InputHash: sha256.Sum256(loraPanelInput), OutputHash: sha256.Sum256([]byte("\x89PNG")), AnchorRoot: sha256.Sum256([]byte("root")),
		},
		profile: chainclient.CurrentModelProfileSnapshot{
			Profile: chainclient.CurrentProfileSnapshot{
				ModelID: modelID, RuntimeClass: chainclient.RuntimeClassDiffusionStepSample,
				VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
					EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
						SchemaVersion: 1,
						RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
							CommitmentSchemaVersion: auditduty.DiffusionCommitmentSchemaVersion,
							RegistrationHash:        fluxRegHash,
						}},
					},
				},
			},
		},
	}
	loraAuditProto, err := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId:           mustDecodeHex(t, loraTaskID),
		Positions:        []uint64{1, 2},
		OpeningHash:      openSum[:],
		OpeningSizeBytes: uint64(len(asrOpening)),
		OpeningUri:       loraOpenSrv.URL + "/opening/" + loraTaskID,
		AnchorCommitUri:  loraOpenSrv.URL + "/input/" + loraTaskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loraJudge := &auditduty.DiffusionJudge{
		Order:    DiffusionPanelOrders{Chain: loraOrderChain, Profiles: loraOrderChain},
		Registry: reg,
		Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
			Chain: loraOrderChain, HTTP: loraOpenSrv.Client(), SpoolDir: filepath.Join(panelDir, "lora-spool"), MediaCAS: brokenSignerCAS,
		}),
		Store:   DiffusionPanelStore{Dir: filepath.Join(panelDir, "lora-store")},
		Checker: judge.Checker,
	}
	lVerdict, lDecided, lErr := loraJudge.Judge(context.Background(), auditduty.AssignmentFile{
		ChainID: "trueopen-devnet-1", TaskID: loraTaskID, ModelID: modelID, PanelRound: 2,
		VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		RegistrationHash: fluxRegHash, AuditB64: auditduty.EncodeAudit(loraAuditProto),
	})
	if lDecided || lErr == nil || lVerdict.Vote != "" {
		t.Fatalf("expected LoRA panel local signer failure to return (decided=false, err!=nil) without casting GATEWAY_FILE, got decided=%v verdict=%+v err=%v", lDecided, lVerdict, lErr)
	}

	// R4-CX-04 (runtime): BuildRuntimeWithOptions accepts DeprecatedCASKeyHex without error and ignores it.
	rtCfg := baseADR0047FakeRuntimeConfig(t)
	legacyKey := sha256.Sum256([]byte("deprecated-runtime-cas-key"))
	rtCfg.ADR0047.MediaCAS = config.ADR0047MediaCASConfig{
		RegionalCASEndpoint: casSrv.URL,
		DeprecatedCASKeyHex: hex.EncodeToString(legacyKey[:]),
	}
	rt, rErr := BuildRuntimeWithOptions(context.Background(), rtCfg, RuntimeOptions{})
	if rErr != nil {
		t.Fatalf("BuildRuntimeWithOptions with DeprecatedCASKeyHex failed: %v", rErr)
	}
	_ = rt.Close()
}
