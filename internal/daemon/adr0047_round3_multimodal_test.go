package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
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
				// CX-S5: Private CAS LoRA MUST be staged ONLY in the per-execution task-isolated 0700 LoraDir
				// and NEVER written into the shared workerLoraDir!
				if filepath.Clean(body.LoraDir) == filepath.Clean(workerLoraDir) || body.LoraDir == "" {
					http.Error(w, "expected task-isolated lora_dir distinct from shared workerLoraDir", http.StatusInternalServerError)
					return
				}
				if _, sharedErr := os.Stat(filepath.Join(workerLoraDir, imgvid.LoraFileName(body.Request.Loras[0].SHA256))); !errors.Is(sharedErr, os.ErrNotExist) {
					http.Error(w, "CRITICAL CX-S5: private LoRA written into shared workerLoraDir!", http.StatusInternalServerError)
					return
				}
				stagedLoRA := filepath.Join(body.LoraDir, imgvid.LoraFileName(body.Request.Loras[0].SHA256))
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
		if _, err := os.Stat(filepath.Join(workerLoraDir, imgvid.LoraFileName(loraSHAHex))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("shared workerLoraDir should never hold private CAS LoRAs: %v", err)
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
		name    string
		code    int32
		wantErr error
	}{
		{"401_unauthorized", 401, casclient.ErrCASUnauthorized},
		{"403_forbidden", 403, casclient.ErrCASUnauthorized},
		{"404_not_found", 404, casclient.ErrCASNotFound},
		{"500_server_error", 500, casclient.ErrCASServerFault},
		{"503_unavailable", 503, casclient.ErrCASServerFault},
		{"network_timeout", 998, casclient.ErrCASServerFault},
		{"bad_decryption_key", 999, casclient.ErrCASDecryptFailed},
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
					case "/opening":
						if !serveWorkerOpening.Load() {
							http.NotFound(w, r)
							return
						}
						_, _ = w.Write(mod.opening)
					case "/input":
						_, _ = w.Write(mod.input)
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
						t.Fatal("checker must not run when MediaCAS asset fetch fails")
						return nil, 0, nil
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
					OpeningUri:       workerSrv.URL + "/opening",
					AnchorCommitUri:  workerSrv.URL + "/input",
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
				if jErr == nil || ok || verdict.Vote != "" {
					t.Fatalf("CRITICAL: MediaCAS %s on %s produced vote=%q ok=%v err=%v instead of Verifier self-abstain!",
						flt.name, mod.name, verdict.Vote, ok, jErr)
				}
				if !errors.Is(jErr, flt.wantErr) {
					t.Fatalf("expected error wrapping %v, got %v", flt.wantErr, jErr)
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

	// 5. Fully configured MediaCAS + SignerPrivKey + writable SpoolDir (with stale crash residue) -> sweeps stale spool (CX-S4) and serves all CAS profiles!
	goodSpool := t.TempDir()
	staleSubdir := filepath.Join(goodSpool, "panel-stale-crash", "lora")
	if err := os.MkdirAll(staleSubdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleSubdir, "secret.safetensors"), []byte("CRASHED_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	wReady := newWorker(casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  "https://cas.trueopen.example",
		DefaultSignerPrivKey: priv,
		SpoolDir:             goodSpool,
	}), goodSpool)
	if _, err := os.Stat(filepath.Join(goodSpool, "panel-stale-crash")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale crash subdir swept on startup, err=%v", err)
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
