package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/lorahotswap"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"google.golang.org/protobuf/proto"
)

func isAllZeroBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func countResidualEntries(t *testing.T, root string) (regularFiles int, subDirs int, names []string) {
	t.Helper()
	info, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		t.Fatalf("stat %s: %v", root, err)
	}
	if !info.IsDir() {
		return 1, 0, []string{root}
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if filepath.Clean(path) == filepath.Clean(root) {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		names = append(names, rel)
		if d.IsDir() {
			subDirs++
		} else {
			regularFiles++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return regularFiles, subDirs, names
}

func round4TaskID(prefix byte, idx int) string {
	var raw [32]byte
	raw[0] = prefix
	raw[1] = byte(idx >> 8)
	raw[2] = byte(idx)
	for i := 3; i < 32; i++ {
		raw[i] = prefix ^ byte(i*17+idx)
	}
	return hex.EncodeToString(raw[:])
}

// TestRound4ConcurrentMediaCASAndPrivateLoRAIsolationUnderConfiguredSpoolDir reproduces the
// production cmd/cortexd/diffusion.go configuration where BOTH d.cfg.CASDir (adr0047.media_cas.spool_dir)
// AND d.cfg.LoraDir (diffusion.lora_dir) are explicitly non-empty directories, and hammers the Worker
// simultaneously with:
//   - 16 concurrent qwen3tts-clone tasks sharing the EXACT SAME voice_prompt_sha256 (including same-TaskID retries)
//   - 16 concurrent TaskType=10 ASR tasks sharing the EXACT SAME audio_sha256 (including same-TaskID retries)
//   - 16 concurrent private LoRA tasks sharing the EXACT SAME LoRA SHA-256 (overlapping fast 0ms + delayed 25ms reads)
//   - 16 concurrent private LoRA tasks with CleanBaseWeightShadow active (exercising pre-lease CAS staging + 0-ulp restore)
func TestRound4ConcurrentMediaCASAndPrivateLoRAIsolationUnderConfiguredSpoolDir(t *testing.T) {
	workerKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	casKey := sha256.Sum256([]byte("round4-p1-r3-cortex-01-cas-dek"))

	voicePlain := bytes.Repeat([]byte("BIOMETRIC-VOICE-PROMPT-BF16-NONZERO-"), 128)
	voiceEnv, voiceSHA, err := casclient.SealPrivateCASBlob(casKey, casclient.KindVoice, voicePlain)
	if err != nil {
		t.Fatal(err)
	}
	voiceSHAHex := hex.EncodeToString(voiceSHA[:])

	audioPlain := bytes.Repeat([]byte("RIFF-16KHZ-PCM-ASR-AUDIO-INPUT-NONZERO-"), 128)
	audioEnv, audioSHA, err := casclient.SealPrivateCASBlobWithAlg(casclient.TVP1AlgAES256GCM, casKey, casclient.KindAudioIn, audioPlain)
	if err != nil {
		t.Fatal(err)
	}
	audioSHAHex := hex.EncodeToString(audioSHA[:])

	loraPlain := bytes.Repeat([]byte("PRIVATE-SAFETENSORS-LORA-ADAPTER-WEIGHTS-"), 128)
	loraEnv, loraSHA, err := casclient.SealPrivateCASBlob(casKey, casclient.KindLoRA, loraPlain)
	if err != nil {
		t.Fatal(err)
	}
	loraSHAHex := hex.EncodeToString(loraSHA[:])

	casBlobs := map[string][]byte{
		"voice/" + voiceSHAHex:    voiceEnv,
		"audio-in/" + audioSHAHex: audioEnv,
		"lora/" + loraSHAHex:      loraEnv,
	}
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
		}
		if err := casclient.VerifyMediaCASReadRequest(r, kind, objSHA, acl, 5*time.Minute, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		blob, ok := casBlobs[parts[0]+"/"+parts[1]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer casSrv.Close()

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
	})

	// Explicit non-empty CASDir and non-empty LoraDir matching production cmd/cortexd/diffusion.go:67!
	configuredCASDir := t.TempDir()
	configuredLoraDir := t.TempDir()
	stateDir := t.TempDir()

	workerMediaCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		SpoolDir:             configuredCASDir,
		DefaultCASKey:        casKey,
		HasDefaultCASKey:     true,
		DefaultSignerPrivKey: workerKey,
	})

	type storedOut struct {
		file    []byte
		opening []byte
		input   []byte
	}
	var artifactsMu sync.RWMutex
	artifacts := make(map[string]storedOut)

	var enoentReads, zeroizeCorruptReads, shaMismatchReads, sharedDirViolations atomic.Int64
	var voiceGenSeq, audioGenSeq, loraGenSeq atomic.Uint64
	var seenCASDirs sync.Map

	verifyStagedBytes := func(path string, wantPlain []byte, wantSHA [32]byte) error {
		got, rErr := os.ReadFile(path)
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				enoentReads.Add(1)
			}
			return fmt.Errorf("read %s: %w", path, rErr)
		}
		if isAllZeroBytes(got) || bytes.HasPrefix(got, make([]byte, 32)) {
			zeroizeCorruptReads.Add(1)
			return fmt.Errorf("read zeroized 0x00 bytes from %s", path)
		}
		if gotSHA := sha256.Sum256(got); gotSHA != wantSHA || !bytes.Equal(got, wantPlain) {
			shaMismatchReads.Add(1)
			return fmt.Errorf("sha256_mismatch on %s: got %x want %x", path, gotSHA, wantSHA)
		}
		return nil
	}

	checkIsolatedCASSubdir := func(casDir string) error {
		cleanGot := filepath.Clean(casDir)
		cleanBase := filepath.Clean(configuredCASDir)
		if cleanGot == "" || cleanGot == cleanBase || filepath.Dir(cleanGot) != cleanBase {
			sharedDirViolations.Add(1)
			return fmt.Errorf("cas_dir %q is not an isolated subdirectory of %q", casDir, configuredCASDir)
		}
		info, stErr := os.Stat(cleanGot)
		if stErr != nil {
			return stErr
		}
		if info.Mode().Perm() != 0o700 {
			sharedDirViolations.Add(1)
			return fmt.Errorf("cas_dir %q permissions = %o, want 0700", cleanGot, info.Mode().Perm())
		}
		if _, loaded := seenCASDirs.LoadOrStore(cleanGot, true); loaded {
			sharedDirViolations.Add(1)
			return fmt.Errorf("cas_dir %q was reused across two executions", cleanGot)
		}
		return nil
	}

	ivcWorkerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/generate":
			var body struct {
				Request  imgvid.Request `json:"request"`
				InputHex string         `json:"input_hex"`
				CASDir   string         `json:"cas_dir"`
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
				if err := checkIsolatedCASSubdir(body.CASDir); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				seq := voiceGenSeq.Add(1)
				// Half return immediately (triggering defer cleanupCAS() ZeroizeAndRemoveFile),
				// half delay 25ms (>= 20ms) before reading <cas_dir>/cas/voice/<sha>!
				if seq%2 == 0 {
					time.Sleep(25 * time.Millisecond)
				}
				staged := filepath.Join(body.CASDir, "cas", "voice", body.Request.Speech.VoicePromptSHA256)
				if err := verifyStagedBytes(staged, voicePlain, voiceSHA); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				wav := canonicalTestWAV(1920 * 2)
				fileLeaf, _ := imgvid.SpeechFileLeafHash(rid, wav)
				leaves := [][32]byte{sha256.Sum256([]byte("tts-head")), sha256.Sum256([]byte("tts-chunk0")), fileLeaf}
				root, path := buildRFC6962MerkleProof(leaves, len(leaves)-1)
				op := []byte("ATO-TTS-ROUND4-OPENING")
				artifactsMu.Lock()
				artifacts[rid] = storedOut{file: wav, opening: op, input: inBytes}
				artifactsMu.Unlock()
				fSum, oSum := sha256.Sum256(wav), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: uint64(len(leaves)),
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(wav)),
					MediaType: "audio/wav", OutputFilePath: path,
				})

			case "whisper-large-v3-turbo":
				if err := checkIsolatedCASSubdir(body.CASDir); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				seq := audioGenSeq.Add(1)
				if seq%2 == 0 {
					time.Sleep(25 * time.Millisecond)
				}
				staged := filepath.Join(body.CASDir, "cas", "audio-in", body.Request.Transcribe.AudioSHA256)
				if err := verifyStagedBytes(staged, audioPlain, audioSHA); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				transcript := []byte(`{"audio_sha256":"` + body.Request.Transcribe.AudioSHA256 + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"chunk_index":0,"end_ms":12000,"start_ms":0,"text":"round4 concurrent asr"}],"task":"` + body.Request.Transcribe.Task + `","text":"round4 concurrent asr"}`)
				fileLeaf, _ := imgvid.TranscribeFileLeafHash(rid, transcript)
				leaves := [][32]byte{sha256.Sum256([]byte("asr-head")), sha256.Sum256([]byte("asr-seg0")), fileLeaf}
				root, path := buildRFC6962MerkleProof(leaves, len(leaves)-1)
				op := []byte("ATO1-ASR-ROUND4-OPENING")
				artifactsMu.Lock()
				artifacts[rid] = storedOut{file: transcript, opening: op, input: inBytes}
				artifactsMu.Unlock()
				fSum, oSum := sha256.Sum256(transcript), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: uint64(len(leaves)),
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(transcript)),
					MediaType: "application/json", OutputFilePath: path,
				})

			case "flux-lora":
				seq := loraGenSeq.Add(1)
				if seq%2 == 0 {
					time.Sleep(25 * time.Millisecond)
				}
				stagedLoRA := filepath.Join(configuredLoraDir, imgvid.LoraFileName(body.Request.Loras[0].SHA256))
				if err := verifyStagedBytes(stagedLoRA, loraPlain, loraSHA); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				pngBytes := []byte("\x89PNG-round4-concurrent-private-lora")
				fileLeaf, _ := imgvid.FileLeafHash(rid, pngBytes)
				leaves := make([][32]byte, 10)
				for i := 0; i < 9; i++ {
					leaves[i] = sha256.Sum256([]byte{byte(i), 0x77})
				}
				leaves[9] = fileLeaf
				root, path := buildRFC6962MerkleProof(leaves, 9)
				op := []byte("IVO1-LORA-ROUND4-OPENING")
				artifactsMu.Lock()
				artifacts[rid] = storedOut{file: pngBytes, opening: op, input: inBytes}
				artifactsMu.Unlock()
				fSum, oSum := sha256.Sum256(pngBytes), sha256.Sum256(op)
				_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
					RequestID: rid, Root: hex.EncodeToString(root[:]), NLeaves: 10,
					OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
					FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(pngBytes)),
					MediaType: "image/png", OutputFilePath: path,
				})
			default:
				http.NotFound(w, r)
			}

		case strings.HasPrefix(r.URL.Path, "/v1/file/"):
			rid := strings.TrimPrefix(r.URL.Path, "/v1/file/")
			artifactsMu.RLock()
			out := artifacts[rid].file
			artifactsMu.RUnlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ivcWorkerSrv.Close()

	// Phase A: Simultaneous 16 voice + 16 ASR + 16 overlapping private LoRA tasks on one DiffusionWorker
	// with explicit non-empty CASDir and LoraDir!
	dwParallel, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: ivcWorkerSrv.URL},
		Registry:      reg,
		StateDir:      filepath.Join(stateDir, "parallel"),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		LoraDir:       configuredLoraDir,
		CASDir:        configuredCASDir,
		ChainID:       "trueopen-devnet-1",
		Operator:      "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		Chain:         noopAuditChain{},
		MediaCAS:      workerMediaCAS,
	})
	if err != nil {
		t.Fatalf("NewDiffusionWorker(dwParallel): %v", err)
	}

	const concurrency = 16
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, concurrency*3)

	voiceInput := []byte(`{"text":"concurrent voice clone stress","language":"English","seed":"7","voice_prompt_sha256":"` + voiceSHAHex + `"}`)
	asrInput := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
	loraInput := []byte(`{"prompt":"concurrent private lora stress","negative_prompt":"","seed":"9","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraSHAHex + `","scale_milli":800}]}`)

	// Note: indices 0 & 1 intentionally share the EXACT SAME TaskID (`idx/2` for first 4)
	// to prove even concurrent retries of the identical request_id cannot collide or wipe each other!
	taskIDFor := func(prefix byte, idx int) string {
		if idx < 4 {
			return round4TaskID(prefix, idx/2)
		}
		return round4TaskID(prefix, idx)
	}

	for i := 0; i < concurrency; i++ {
		idx := i
		wg.Add(3)

		// 1) 16 concurrent qwen3tts-clone tasks sharing voice_prompt_sha256
		go func() {
			defer wg.Done()
			<-startBarrier
			tid := taskIDFor(0xA1, idx)
			delivery, gErr := dwParallel.Generator(regHashes["qwen3tts-clone"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
				TaskID: tid, SessionID: round4TaskID(0x11, idx), Input: voiceInput,
				Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 80}},
			})
			if gErr != nil {
				errCh <- fmt.Errorf("voice[%d] (%s): %w", idx, tid, gErr)
				return
			}
			if delivery.MediaType != "audio/wav" || len(delivery.File) == 0 {
				errCh <- fmt.Errorf("voice[%d] unexpected delivery media=%q len=%d", idx, delivery.MediaType, len(delivery.File))
			}
		}()

		// 2) 16 concurrent TaskType=10 ASR tasks sharing audio_sha256
		go func() {
			defer wg.Done()
			<-startBarrier
			tid := taskIDFor(0xB2, idx)
			delivery, gErr := dwParallel.Generator(regHashes["whisper-large-v3-turbo"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
				TaskID: tid, SessionID: round4TaskID(0x22, idx), Input: asrInput,
				Generation: nodewire.GenerationContext{TaskType: 10, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 45}},
			})
			if gErr != nil {
				errCh <- fmt.Errorf("asr[%d] (%s): %w", idx, tid, gErr)
				return
			}
			if delivery.MediaType != "application/json" || len(delivery.File) == 0 {
				errCh <- fmt.Errorf("asr[%d] unexpected delivery media=%q len=%d", idx, delivery.MediaType, len(delivery.File))
			}
		}()

		// 3) 16 concurrent private LoRA tasks sharing loraSHAHex with overlapping fast/delayed reads
		go func() {
			defer wg.Done()
			<-startBarrier
			tid := taskIDFor(0xC3, idx)
			delivery, gErr := dwParallel.Generator(regHashes["flux-lora"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
				TaskID: tid, SessionID: round4TaskID(0x33, idx), Input: loraInput,
				Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
			})
			if gErr != nil {
				errCh <- fmt.Errorf("lora-parallel[%d] (%s): %w", idx, tid, gErr)
				return
			}
			if delivery.MediaType != "image/png" || len(delivery.File) == 0 {
				errCh <- fmt.Errorf("lora-parallel[%d] unexpected delivery media=%q len=%d", idx, delivery.MediaType, len(delivery.File))
			}
		}()
	}

	close(startBarrier)
	wg.Wait()
	close(errCh)

	for e := range errCh {
		t.Errorf("Phase A concurrent worker failure: %v", e)
	}
	if enoentReads.Load() != 0 || zeroizeCorruptReads.Load() != 0 || shaMismatchReads.Load() != 0 || sharedDirViolations.Load() != 0 {
		t.Fatalf("Phase A CAS/LoRA isolation race detected: enoent=%d zeroCorrupt=%d shaMismatch=%d dirViolations=%d",
			enoentReads.Load(), zeroizeCorruptReads.Load(), shaMismatchReads.Load(), sharedDirViolations.Load())
	}

	// Phase B: 16 concurrent private LoRA tasks WITH CleanBaseWeightShadow active (exercising concurrent
	// prepareWorkerTaskCAS staging ahead of LoRAShadow.AcquireLoRALease + 0-ulp base weight restoration).
	workerShadow, err := lorahotswap.NewDefaultRuntimeShadow("round4-flux-lora-shadow")
	if err != nil {
		t.Fatal(err)
	}
	dwShadow, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: ivcWorkerSrv.URL},
		Registry:      reg,
		StateDir:      filepath.Join(stateDir, "shadow"),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		LoraDir:       configuredLoraDir,
		CASDir:        configuredCASDir,
		ChainID:       "trueopen-devnet-1",
		Operator:      "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		Chain:         noopAuditChain{},
		MediaCAS:      workerMediaCAS,
		LoRAShadow:    workerShadow,
	})
	if err != nil {
		t.Fatalf("NewDiffusionWorker(dwShadow): %v", err)
	}

	shadowBarrier := make(chan struct{})
	shadowErrCh := make(chan error, concurrency)
	var shadowWG sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		idx := i
		shadowWG.Add(1)
		go func() {
			defer shadowWG.Done()
			<-shadowBarrier
			tid := round4TaskID(0xD4, idx)
			if _, gErr := dwShadow.Generator(regHashes["flux-lora"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
				TaskID: tid, SessionID: round4TaskID(0x44, idx), Input: loraInput,
				Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 120}},
			}); gErr != nil {
				shadowErrCh <- fmt.Errorf("lora-shadow[%d] (%s): %w", idx, tid, gErr)
			}
		}()
	}
	close(shadowBarrier)
	shadowWG.Wait()
	close(shadowErrCh)

	for e := range shadowErrCh {
		t.Errorf("Phase B concurrent shadow LoRA failure: %v", e)
	}
	if enoentReads.Load() != 0 || zeroizeCorruptReads.Load() != 0 || shaMismatchReads.Load() != 0 || sharedDirViolations.Load() != 0 {
		t.Fatalf("Phase B CAS/LoRA isolation race detected: enoent=%d zeroCorrupt=%d shaMismatch=%d dirViolations=%d",
			enoentReads.Load(), zeroizeCorruptReads.Load(), shaMismatchReads.Load(), sharedDirViolations.Load())
	}
	if err := workerShadow.VerifyFullModelZeroULP(); err != nil {
		t.Fatalf("workerShadow 0-ulp audit after 16 concurrent mounts: %v", err)
	}
	if stats := workerShadow.Stats(); stats.State != lorahotswap.StateCleanReady || stats.TotalMounts != concurrency || stats.TotalZeroULPRestores != concurrency {
		t.Fatalf("unexpected workerShadow stats: %+v", stats)
	}

	// Verify 0 active in-RAM secret buffers and 0 residual plaintext files or subdirectories on disk!
	if workerMediaCAS.ActiveVoicePromptCount() != 0 || workerMediaCAS.ActiveAudioInputCount() != 0 || workerMediaCAS.ActivePrivateLoRACount() != 0 {
		t.Fatalf("active secret buffers leaked in RAM: voice=%d audio=%d lora=%d",
			workerMediaCAS.ActiveVoicePromptCount(), workerMediaCAS.ActiveAudioInputCount(), workerMediaCAS.ActivePrivateLoRACount())
	}
	for _, checkDir := range []string{
		configuredCASDir,
		configuredLoraDir,
		filepath.Join(stateDir, "parallel", "cas-spool"),
		filepath.Join(stateDir, "shadow", "cas-spool"),
	} {
		files, dirs, names := countResidualEntries(t, checkDir)
		if files != 0 || dirs != 0 {
			t.Fatalf("residual plaintext files/dirs left under %s: files=%d dirs=%d entries=%v", checkDir, files, dirs, names)
		}
	}
}

// TestRound4ConcurrentPanelSameTaskIDAndSharedSpoolDirIsolation verifies that diffusion_panel.go
// creates a per-execution unique 0700 directory (panel-<requestID>-*) under SpoolDir so even 16
// concurrent panel Judge invocations for the EXACT SAME taskID (e.g. retries / overlapping rounds)
// never overwrite, zeroize, or unlink each other's decrypted voice, audio-in, or private LoRA files.
func TestRound4ConcurrentPanelSameTaskIDAndSharedSpoolDirIsolation(t *testing.T) {
	panelKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	casKey := sha256.Sum256([]byte("round4-panel-isolation-dek"))

	voicePlain := bytes.Repeat([]byte("PANEL-VOICE-PROMPT-BF16-"), 96)
	voiceEnv, voiceSHA, err := casclient.SealPrivateCASBlob(casKey, casclient.KindVoice, voicePlain)
	if err != nil {
		t.Fatal(err)
	}
	voiceSHAHex := hex.EncodeToString(voiceSHA[:])

	audioPlain := bytes.Repeat([]byte("PANEL-ASR-AUDIO-INPUT-"), 96)
	audioEnv, audioSHA, err := casclient.SealPrivateCASBlobWithAlg(casclient.TVP1AlgAES256GCM, casKey, casclient.KindAudioIn, audioPlain)
	if err != nil {
		t.Fatal(err)
	}
	audioSHAHex := hex.EncodeToString(audioSHA[:])

	loraPlain := bytes.Repeat([]byte("PANEL-PRIVATE-LORA-WEIGHTS-"), 96)
	loraEnv, loraSHA, err := casclient.SealPrivateCASBlob(casKey, casclient.KindLoRA, loraPlain)
	if err != nil {
		t.Fatal(err)
	}
	loraSHAHex := hex.EncodeToString(loraSHA[:])

	casBlobs := map[string][]byte{
		"voice/" + voiceSHAHex:    voiceEnv,
		"audio-in/" + audioSHAHex: audioEnv,
		"lora/" + loraSHAHex:      loraEnv,
	}
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/v1/cas/")
		parts := strings.Split(trimmed, "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		objSHA, _ := decodeHexHash32(parts[1])
		taskIDHdr, _ := decodeHexHash32(r.Header.Get(casclient.HeaderCASTaskID))
		acl := casclient.TaskAccessACL{
			ChainID: "trueopen-devnet-1",
			TaskID:  taskIDHdr,
			PanelPubKeys: [3][]byte{
				panelKey.PubKey().SerializeCompressed(),
			},
		}
		if err := casclient.VerifyMediaCASReadRequest(r, casclient.ObjectKind(parts[0]), objSHA, acl, 5*time.Minute, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(casBlobs[parts[0]+"/"+parts[1]])
	}))
	defer casSrv.Close()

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

	panelMediaCAS := casclient.NewClient(casclient.ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultCASKey:        casKey,
		HasDefaultCASKey:     true,
		DefaultSignerPrivKey: panelKey,
	})

	sharedPanelSpoolDir := t.TempDir()
	const concurrency = 16

	runConcurrentSameTaskPanel := func(t *testing.T, modelName, runtimeClass string, taskType uint32, workUnits uint64, taskID string, input, delivered, opening []byte, verdictJSON string, verifyStaged func(vt imgvid.VerifyTask) error) {
		t.Helper()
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

		modelID := strings.Repeat("88", 32)
		orderChain := staticPanelOrderChain{
			facts: chainclient.DiffusionOrderFacts{
				TaskID:         taskID,
				ModelID:        modelID,
				ProfileVersion: 1,
				TaskType:       taskType,
				WorkUnits:      workUnits,
				InputHash:      sha256.Sum256(input),
				OutputHash:     sha256.Sum256(delivered),
				AnchorRoot:     sha256.Sum256([]byte("anchor-root")),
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

		openSum := sha256.Sum256(opening)
		auditProto, err := proto.Marshal(&taskv1.AnchorAuditState{
			TaskId:           mustDecodeHex(t, taskID),
			Positions:        []uint64{11, 3},
			OpeningHash:      openSum[:],
			OpeningSizeBytes: uint64(len(opening)),
			OpeningUri:       matSrv.URL + "/opening",
			AnchorCommitUri:  matSrv.URL + "/input",
		})
		if err != nil {
			t.Fatal(err)
		}

		var seq atomic.Uint64
		var seenPanelDirs sync.Map
		start := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, concurrency)

		for i := 0; i < concurrency; i++ {
			idx := i
			workDir := t.TempDir()
			storeDir := t.TempDir()
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				checker := &imgvid.Checker{
					Program: "ivc", RegistryDir: workDir, WorkDir: workDir,
					Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
						var tasksPath string
						for j := 0; j+1 < len(args); j++ {
							if args[j] == "--tasks" {
								tasksPath = args[j+1]
							}
						}
						raw, rErr := os.ReadFile(tasksPath)
						if rErr != nil {
							return nil, -1, rErr
						}
						var tasks []imgvid.VerifyTask
						if uErr := json.Unmarshal(raw, &tasks); uErr != nil || len(tasks) != 1 {
							return nil, -1, fmt.Errorf("decode tasks: %v", uErr)
						}
						vt := tasks[0]
						dirKey := vt.CASDir
						if dirKey == "" {
							dirKey = vt.LoraDir
						}
						if _, dup := seenPanelDirs.LoadOrStore(dirKey, true); dup {
							return nil, -1, fmt.Errorf("duplicate panel dir %q across concurrent same-taskID executions", dirKey)
						}
						if seq.Add(1)%2 == 0 {
							time.Sleep(25 * time.Millisecond)
						}
						if vErr := verifyStaged(vt); vErr != nil {
							return nil, -1, vErr
						}
						return []byte(verdictJSON), 0, nil
					},
				}
				judge := &auditduty.DiffusionJudge{
					Order:    DiffusionPanelOrders{Chain: orderChain, Profiles: orderChain},
					Registry: reg,
					Material: NewDiffusionPanelMaterial(DiffusionPanelConfig{
						Chain:    orderChain,
						HTTP:     matSrv.Client(),
						SpoolDir: sharedPanelSpoolDir,
						MediaCAS: panelMediaCAS,
					}),
					Store:   DiffusionPanelStore{Dir: storeDir},
					Checker: checker,
				}
				verdict, ok, jErr := judge.Judge(context.Background(), auditduty.AssignmentFile{
					ChainID:          "trueopen-devnet-1",
					TaskID:           taskID,
					ModelID:          modelID,
					PanelRound:       2,
					VerifierOperator: "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
					RegistrationHash: regHashes[modelName],
					AuditB64:         auditduty.EncodeAudit(auditProto),
				})
				if jErr != nil || !ok || verdict.Vote != "PASS" {
					errCh <- fmt.Errorf("panel[%d] ok=%v vote=%s err=%v", idx, ok, verdict.Vote, jErr)
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Errorf("%s concurrent panel failure: %v", modelName, e)
		}
	}

	sameVoiceTaskID := strings.Repeat("5e", 32)
	voiceIn := []byte(`{"text":"panel retry isolation","language":"English","seed":"3","voice_prompt_sha256":"` + voiceSHAHex + `"}`)
	runConcurrentSameTaskPanel(t, "qwen3tts-clone", chainclient.RuntimeClassDiffusionStepSample, 8, 80, sameVoiceTaskID, voiceIn, canonicalTestWAV(1920), []byte("ATO-PANEL-VOICE"),
		`{"request_id":"`+sameVoiceTaskID+`","vote":"PASS","kind":null}`,
		func(vt imgvid.VerifyTask) error {
			got, err := os.ReadFile(filepath.Join(vt.CASDir, "cas", "voice", voiceSHAHex))
			if err != nil {
				return err
			}
			if isAllZeroBytes(got) || sha256.Sum256(got) != voiceSHA {
				return fmt.Errorf("corrupted panel voice_prompt bytes")
			}
			return nil
		})

	sameASRTaskID := strings.Repeat("5f", 32)
	asrIn := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
	asrTranscript := []byte(`{"audio_sha256":"` + audioSHAHex + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"chunk_index":0,"end_ms":5000,"start_ms":0,"text":"ok"}],"task":"transcribe","text":"ok"}`)
	runConcurrentSameTaskPanel(t, "whisper-large-v3-turbo", chainclient.RuntimeClassSpeechTranscribeV1, 10, 45, sameASRTaskID, asrIn, asrTranscript, []byte("ATO1-PANEL-ASR"),
		`{"request_id":"`+sameASRTaskID+`","vote":"PASS","kind":null,"sampled":[0]}`,
		func(vt imgvid.VerifyTask) error {
			got, err := os.ReadFile(filepath.Join(vt.CASDir, "cas", "audio-in", audioSHAHex))
			if err != nil {
				return err
			}
			if isAllZeroBytes(got) || sha256.Sum256(got) != audioSHA {
				return fmt.Errorf("corrupted panel audio-in bytes")
			}
			return nil
		})

	sameLoraTaskID := strings.Repeat("6f", 32)
	loraIn := []byte(`{"prompt":"panel lora retry isolation","negative_prompt":"","seed":"5","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":"` + loraSHAHex + `","scale_milli":800}]}`)
	runConcurrentSameTaskPanel(t, "flux-lora", chainclient.RuntimeClassDiffusionStepSample, 5, 120, sameLoraTaskID, loraIn, []byte("\x89PNG-panel"), []byte("IVO1-PANEL-LORA"),
		`{"request_id":"`+sameLoraTaskID+`","vote":"PASS","kind":null,"sampled":[1,3],"replay":{"1":true,"3":true}}`,
		func(vt imgvid.VerifyTask) error {
			got, err := os.ReadFile(filepath.Join(vt.LoraDir, imgvid.LoraFileName(loraSHAHex)))
			if err != nil {
				return err
			}
			if isAllZeroBytes(got) || sha256.Sum256(got) != loraSHA {
				return fmt.Errorf("corrupted panel private LoRA bytes")
			}
			return nil
		})

	files, dirs, names := countResidualEntries(t, sharedPanelSpoolDir)
	if files != 0 || dirs != 0 {
		t.Fatalf("panel SpoolDir retained residual files=%d dirs=%d entries=%v", files, dirs, names)
	}
	if panelMediaCAS.ActiveVoicePromptCount() != 0 || panelMediaCAS.ActiveAudioInputCount() != 0 || panelMediaCAS.ActivePrivateLoRACount() != 0 {
		t.Fatalf("panel active secret buffers leaked: voice=%d audio=%d lora=%d",
			panelMediaCAS.ActiveVoicePromptCount(), panelMediaCAS.ActiveAudioInputCount(), panelMediaCAS.ActivePrivateLoRACount())
	}
}

// TestRound4StaticReadOnlyCASDirWithoutMediaCASPreserved verifies compatibility with local
// read-only static tests where MediaCAS is nil and caller pre-populates a static CASDir:
// CASDir is forwarded read-only to /v1/generate and pre-staged files are NOT zeroized or removed.
func TestRound4StaticReadOnlyCASDirWithoutMediaCASPreserved(t *testing.T) {
	staticCASDir := t.TempDir()
	voicePlain := []byte("static-prestaged-voice-prompt-do-not-delete")
	voiceSHA := sha256.Sum256(voicePlain)
	voiceSHAHex := hex.EncodeToString(voiceSHA[:])

	staticVoicePath := filepath.Join(staticCASDir, "cas", "voice", voiceSHAHex)
	if err := os.MkdirAll(filepath.Dir(staticVoicePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staticVoicePath, voicePlain, 0o600); err != nil {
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
	})

	taskID := strings.Repeat("7a", 32)
	wav := canonicalTestWAV(1920)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/generate":
			var body struct {
				Request imgvid.Request `json:"request"`
				CASDir  string         `json:"cas_dir"`
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			if body.CASDir != staticCASDir {
				http.Error(w, fmt.Sprintf("cas_dir = %q, want %q", body.CASDir, staticCASDir), http.StatusInternalServerError)
				return
			}
			got, err := os.ReadFile(filepath.Join(body.CASDir, "cas", "voice", voiceSHAHex))
			if err != nil || !bytes.Equal(got, voicePlain) {
				http.Error(w, "static voice missing", http.StatusInternalServerError)
				return
			}
			fileLeaf, _ := imgvid.SpeechFileLeafHash(taskID, wav)
			leaves := [][32]byte{sha256.Sum256([]byte("h")), sha256.Sum256([]byte("c0")), fileLeaf}
			root, path := buildRFC6962MerkleProof(leaves, 2)
			op := []byte("ATO-STATIC")
			fSum, oSum := sha256.Sum256(wav), sha256.Sum256(op)
			_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{
				RequestID: taskID, Root: hex.EncodeToString(root[:]), NLeaves: 3,
				OpeningSHA256: hex.EncodeToString(oSum[:]), OpeningBytes: uint64(len(op)),
				FileSHA256: hex.EncodeToString(fSum[:]), FileBytes: uint64(len(wav)),
				MediaType: "audio/wav", OutputFilePath: path,
			})
		case "/v1/file/" + taskID:
			_, _ = w.Write(wav)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: srv.URL},
		Registry:      reg,
		StateDir:      t.TempDir(),
		PublicBaseURL: "https://worker.trueopen.example/ivc",
		CASDir:        staticCASDir,
		MediaCAS:      nil, // explicitly nil MediaCAS
		Chain:         noopAuditChain{},
	})
	if err != nil {
		t.Fatal(err)
	}

	input := []byte(`{"text":"static local test","language":"English","seed":"1","voice_prompt_sha256":"` + voiceSHAHex + `"}`)
	if _, err := dw.Generator(regHashes["qwen3tts-clone"]).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: taskID, SessionID: strings.Repeat("09", 32), Input: input,
		Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 80}},
	}); err != nil {
		t.Fatalf("GenerateDiffusion static CASDir: %v", err)
	}

	// Static pre-staged file MUST remain intact and un-zeroized!
	after, err := os.ReadFile(staticVoicePath)
	if err != nil || !bytes.Equal(after, voicePlain) {
		t.Fatalf("static pre-staged CAS file was modified or deleted: err=%v got=%q", err, after)
	}
}
