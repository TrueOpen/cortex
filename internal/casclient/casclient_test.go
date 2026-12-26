package casclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestUnifiedTVP1EnvelopeCASAuthV1FallbackAndZeroization(t *testing.T) {
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	roguePriv, _ := secp256k1.GeneratePrivateKey()

	var panelPrivs [3]*secp256k1.PrivateKey
	var panelPubs [3][]byte
	for i := 0; i < 3; i++ {
		pk, _ := secp256k1.GeneratePrivateKey()
		panelPrivs[i] = pk
		panelPubs[i] = pk.PubKey().SerializeCompressed()
	}

	taskID := sha256.Sum256([]byte("qwen3-tts-voice-clone-task-tvp1"))

	// 1. Seal voice_prompt with TVP1 alg=1 (ChaCha20-Poly1305) and private LoRA with TVP1 alg=2 (AES-256-GCM)!
	voiceKey := sha256.Sum256([]byte("voice-cek-tvp1"))
	voicePlain := []byte("PRIVATE_BIOMETRIC_2048D_SPK_EMB_AND_REF_CODES_DO_NOT_LEAK")
	wantVoicePlainSHA := sha256.Sum256(voicePlain)
	encVoiceTVP1, voicePlainSHA, err := SealPrivateCASBlobWithAlg(dispatch.TVP1AlgChaCha20Poly1305, voiceKey, KindVoice, voicePlain)
	if err != nil {
		t.Fatal(err)
	}
	if voicePlainSHA != wantVoicePlainSHA {
		t.Fatalf("expected CAS address to equal canonical plaintext SHA-256")
	}
	if string(encVoiceTVP1[:4]) != dispatch.TVP1EnvelopeMagic || encVoiceTVP1[4] != dispatch.TVP1AlgChaCha20Poly1305 {
		t.Fatalf("unexpected voice TVP1 header: %x", encVoiceTVP1[:5])
	}

	loraKey := sha256.Sum256([]byte("lora-cek-tvp1-aesgcm"))
	loraPlain := bytes.Repeat([]byte("USER_PRIVATE_FLUX_LORA_SAFETENSORS_"), 128)
	wantLoRAPlainSHA := sha256.Sum256(loraPlain)
	encLoRATVP1, loraPlainSHA, err := SealPrivateCASBlobWithAlg(dispatch.TVP1AlgAES256GCM, loraKey, KindLoRA, loraPlain)
	if err != nil {
		t.Fatal(err)
	}
	if loraPlainSHA != wantLoRAPlainSHA {
		t.Fatalf("expected LoRA CAS address to equal canonical plaintext SHA-256")
	}
	if string(encLoRATVP1[:4]) != dispatch.TVP1EnvelopeMagic || encLoRATVP1[4] != dispatch.TVP1AlgAES256GCM {
		t.Fatalf("unexpected LoRA TVP1 header: %x", encLoRATVP1[:5])
	}

	acl := TaskAccessACL{
		ChainID:            "trueopen-devnet-1",
		TaskID:             taskID,
		WinnerWorkerPubKey: workerPriv.PubKey().SerializeCompressed(),
		PanelPubKeys:       panelPubs,
	}

	blobsByKey := map[string][]byte{
		"voice/" + hex.EncodeToString(voicePlainSHA[:]): encVoiceTVP1,
		"lora/" + hex.EncodeToString(loraPlainSHA[:]):   encLoRATVP1,
	}

	var v1Requests atomic.Uint64
	var legacyFallbackRequests atomic.Uint64

	// makeCASHandler supports either `/v1/cas/{kind}/{sha256}` (`serveV1=true`)
	// or legacy-only `/cas/{kind}/{sha256}` returning 404 on `/v1/cas/...` (`serveV1=false`) to prove 404 fallback!
	makeCASHandler := func(serveV1 bool, corruptBytes bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			trimmed := strings.Trim(r.URL.Path, "/")
			var kindStr, hashHex string
			switch {
			case strings.HasPrefix(trimmed, "v1/cas/"):
				v1Requests.Add(1)
				if !serveV1 {
					http.NotFound(w, r)
					return
				}
				parts := strings.Split(trimmed, "/")
				if len(parts) != 4 {
					http.NotFound(w, r)
					return
				}
				kindStr, hashHex = parts[2], parts[3]
			case strings.HasPrefix(trimmed, "cas/"):
				legacyFallbackRequests.Add(1)
				parts := strings.Split(trimmed, "/")
				if len(parts) != 3 {
					http.NotFound(w, r)
					return
				}
				kindStr, hashHex = parts[1], parts[2]
			default:
				http.NotFound(w, r)
				return
			}

			if hashHex != strings.ToLower(hashHex) || len(hashHex) != 64 {
				http.Error(w, "sha256 must be 64 lowercase hex", http.StatusBadRequest)
				return
			}
			rawHash, err := hex.DecodeString(hashHex)
			if err != nil || len(rawHash) != 32 {
				http.Error(w, "bad sha256", http.StatusBadRequest)
				return
			}
			var plainHash [32]byte
			copy(plainHash[:], rawHash)

			// Verify exact wire/dispatch TRUEOPEN_CAS_AUTH_V2 headers directly (including re-signed path on /cas/... fallback)!
			if gotVer := r.Header.Get(dispatch.HeaderCASAuthVersion); gotVer != dispatch.CASAuthVersionV2 {
				http.Error(w, "expected CASAuthV2 header, got "+gotVer, http.StatusForbidden)
				return
			}
			chainHdr := r.Header.Get(HeaderCASChainID)
			pub, _ := hex.DecodeString(r.Header.Get(dispatch.HeaderCASPubKey))
			sig, _ := hex.DecodeString(r.Header.Get(dispatch.HeaderCASSignature))
			tsSec, _ := strconv.ParseUint(r.Header.Get(dispatch.HeaderCASTimestamp), 10, 64)
			roleHdr := r.Header.Get(dispatch.HeaderCASRole)
			if err := dispatch.VerifyCASParticipantAuthV2At(
				pub,
				chainHdr,
				r.Host,
				r.Method,
				r.URL.Path,
				kindStr,
				plainHash,
				taskID,
				roleHdr,
				pub,
				tsSec,
				uint64(time.Now().Unix()),
				300,
				sig,
			); err != nil {
				http.Error(w, "dispatch V2 auth failed: "+err.Error(), http.StatusForbidden)
				return
			}
			if err := VerifyMediaCASReadRequest(r, ObjectKind(kindStr), plainHash, acl, 5*time.Minute, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}

			blob, ok := blobsByKey[kindStr+"/"+hashHex]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if corruptBytes {
				bad := append([]byte(nil), blob...)
				bad[len(bad)-1] ^= 0xFF // corrupt AEAD tag inside TVP1 envelope
				_, _ = w.Write(bad)
				return
			}
			_, _ = w.Write(blob)
		}
	}

	// P2P Peer 1 serves `/v1/cas/...` with corrupted TVP1 AEAD tag -> must fail OpenTVP1Envelope and fall back!
	// Regional MediaCAS intentionally serves ONLY legacy `/cas/...` (404 on `/v1/cas/...`) -> proves 404 path fallback!
	corruptP2P := httptest.NewServer(makeCASHandler(true, true))
	defer corruptP2P.Close()
	legacyRegionalCAS := httptest.NewServer(makeCASHandler(false, false))
	defer legacyRegionalCAS.Close()

	client := NewClient(ClientConfig{
		ChainID:              "trueopen-devnet-1",
		P2PNeighborEndpoints: []string{corruptP2P.URL, "http://127.0.0.1:1"},
		RegionalCASEndpoint:  legacyRegionalCAS.URL,
	})

	// 2. Rogue / unauthorized miner MUST be rejected (403)!
	rogueCred := AuthCredential{
		Role:          RoleWinnerWorker,
		ChainID:       "trueopen-devnet-1",
		TaskID:        taskID,
		SignerPrivKey: roguePriv,
	}
	if _, err := client.FetchVoicePrompt(context.Background(), voicePlainSHA, voiceKey, rogueCred); err == nil {
		t.Fatalf("CRITICAL: unauthorized miner fetched private voice_prompt!")
	}

	// 3. Authorized WinnerWorker fetches voice_prompt (ChaCha20-Poly1305 alg=1), rejects corruptP2P,
	// hits 404 on `/v1/cas/voice/...` at legacyRegionalCAS and automatically falls back to `/cas/voice/...`!
	workerCred := AuthCredential{
		Role:          RoleWinnerWorker,
		ChainID:       "trueopen-devnet-1",
		TaskID:        taskID,
		SignerPrivKey: workerPriv,
	}
	voiceSecret, err := client.FetchVoicePrompt(context.Background(), voicePlainSHA, voiceKey, workerCred)
	if err != nil {
		t.Fatalf("WinnerWorker FetchVoicePrompt: %v", err)
	}
	if legacyFallbackRequests.Load() == 0 {
		t.Fatalf("expected automatic 404 fallback from /v1/cas/... to /cas/...")
	}
	if client.ActiveVoicePromptCount() != 1 {
		t.Fatalf("expected ActiveVoicePromptCount == 1 while TTS task running")
	}
	gotVoice, err := voiceSecret.Bytes()
	if err != nil || !bytes.Equal(gotVoice, voicePlain) {
		t.Fatalf("decrypted TVP1 alg=1 voice_prompt mismatch: err=%v", err)
	}

	backingVoiceSlice := voiceSecret.rawRef
	if err := voiceSecret.Close(); err != nil {
		t.Fatal(err)
	}
	if client.ActiveVoicePromptCount() != 0 {
		t.Fatalf("expected ActiveVoicePromptCount == 0 after Close()")
	}
	if _, err := voiceSecret.Bytes(); !errors.Is(err, ErrSecretAlreadyErased) {
		t.Fatalf("expected ErrSecretAlreadyErased after Close(), got %v", err)
	}
	if !allZero(backingVoiceSlice) {
		t.Fatalf("CRITICAL: biometric voice_prompt plaintext left non-zero bytes in RAM after Close()!")
	}

	// 4. Stand up `/v1/cas/...` P2P peer and verify concurrent `-race` reads of AES-256-GCM (`alg=2`) TVP1 LoRA by Panel Verifier V2!
	v1P2P := httptest.NewServer(makeCASHandler(true, false))
	defer v1P2P.Close()
	p2pFirstClient := NewClient(ClientConfig{
		ChainID:              "trueopen-devnet-1",
		P2PNeighborEndpoints: []string{v1P2P.URL},
		RegionalCASEndpoint:  legacyRegionalCAS.URL,
	})
	panelCred := AuthCredential{
		Role:          RolePanelVerifier,
		ChainID:       "trueopen-devnet-1",
		TaskID:        taskID,
		VerifierIndex: 1,
		SignerPrivKey: panelPrivs[1],
	}

	beforeLegacy := legacyFallbackRequests.Load()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loraSecret, err := p2pFirstClient.FetchPrivateLoRA(context.Background(), loraPlainSHA, loraKey, panelCred)
			if err != nil {
				t.Errorf("Panel Verifier FetchPrivateLoRA (TVP1 alg=2 AES-GCM): %v", err)
				return
			}
			b, err := loraSecret.Bytes()
			if err != nil || !bytes.Equal(b, loraPlain) {
				t.Errorf("decrypted TVP1 alg=2 LoRA mismatch")
			}
			rawLoRARef := loraSecret.rawRef
			_ = loraSecret.Close()
			if !allZero(rawLoRARef) {
				t.Errorf("decrypted LoRA backing buffer was not zeroized on Close()")
			}
		}()
	}
	wg.Wait()

	if legacyFallbackRequests.Load() != beforeLegacy {
		t.Fatalf("expected /v1/cas/lora/... primary path to succeed without /cas/... fallback when v1 is mounted")
	}
	p2pHits, regFallbacks := p2pFirstClient.Metrics()
	if p2pHits != 8 || regFallbacks != 0 {
		t.Fatalf("expected 8 datacenter P2P hits and 0 regional fallbacks, got p2p=%d regional=%d", p2pHits, regFallbacks)
	}
	if p2pFirstClient.ActivePrivateLoRACount() != 0 {
		t.Fatalf("expected 0 active private LoRA buffers after Close()")
	}
}

func TestSharedStagedFileTableConcurrentLeaseRefCountAndZeroization(t *testing.T) {
	var table SharedStagedFileTable
	sharedPath := filepath.Join(t.TempDir(), "loras", strings.Repeat("ab", 32)+".safetensors")
	plain := bytes.Repeat([]byte{0x4D, 0x91, 0xE7, 0x3C, 0xA5, 0x5A, 0xF0, 0x19}, 512)
	wantSHA := sha256.Sum256(plain)

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	var enoentCount, zeroReadCount, mismatchCount atomic.Int64

	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			bufCopy := append([]byte(nil), plain...)
			secret := &EphemeralSecretBuffer{buf: bufCopy, rawRef: bufCopy}
			release, err := table.Acquire(sharedPath, secret)
			if err != nil {
				t.Errorf("worker %d Acquire: %v", idx, err)
				return
			}
			defer func() {
				if rErr := release(); rErr != nil {
					t.Errorf("worker %d release: %v", idx, rErr)
				}
			}()

			// Half of the goroutines finish immediately (triggering release()),
			// while the other half wait 25ms and then read sharedPath from disk.
			if idx%2 == 1 {
				time.Sleep(25 * time.Millisecond)
			}
			diskBytes, rErr := os.ReadFile(sharedPath)
			if rErr != nil {
				if errors.Is(rErr, os.ErrNotExist) {
					enoentCount.Add(1)
				}
				t.Errorf("worker %d ReadFile: %v", idx, rErr)
				return
			}
			if len(diskBytes) > 0 && allZero(diskBytes) {
				zeroReadCount.Add(1)
				t.Errorf("worker %d read all-zero zeroized file while lease still active!", idx)
				return
			}
			if sha256.Sum256(diskBytes) != wantSHA {
				mismatchCount.Add(1)
				t.Errorf("worker %d SHA-256 mismatch on leased file", idx)
			}
		}()
	}
	close(start)
	wg.Wait()

	if enoentCount.Load() != 0 || zeroReadCount.Load() != 0 || mismatchCount.Load() != 0 {
		t.Fatalf("concurrent lease violations: enoent=%d zero=%d mismatch=%d",
			enoentCount.Load(), zeroReadCount.Load(), mismatchCount.Load())
	}
	if table.ActiveLeasePaths() != 0 {
		t.Fatalf("ActiveLeasePaths = %d, want 0", table.ActiveLeasePaths())
	}
	if _, err := os.Stat(sharedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sharedPath still exists after all leases released: %v", err)
	}
}

func TestTVP2AsymmetricEnvelopeTypedErrorsNoRedirectAndCleanStaleSpool(t *testing.T) {
	workerPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	verifierPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	wrongPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	taskID := sha256.Sum256([]byte("tvp2-asymmetric-task-01"))

	// 1. Exact TVP2 layout & round-trip verification.
	voicePlain := []byte("TVP2_PER_RECIPIENT_VOICE_PROMPT_PAYLOAD")
	tvp2Blob, voiceSHA, err := SealTVP2Envelope(verifierPriv.PubKey(), KindVoice, voicePlain)
	if err != nil {
		t.Fatalf("SealTVP2Envelope: %v", err)
	}
	if len(tvp2Blob) != TVP2MinEnvelopeBytes+len(voicePlain) {
		t.Fatalf("TVP2 wire len = %d, want %d", len(tvp2Blob), TVP2MinEnvelopeBytes+len(voicePlain))
	}
	if string(tvp2Blob[:4]) != TVP2EnvelopeMagic || tvp2Blob[4] != TVP2AlgSecp256k1AES256GCM {
		t.Fatalf("unexpected TVP2 header: %x", tvp2Blob[:5])
	}
	opened, err := OpenTVP2Envelope(verifierPriv, KindVoice, voiceSHA, tvp2Blob)
	if err != nil || !bytes.Equal(opened, voicePlain) {
		t.Fatalf("OpenTVP2Envelope mismatch: err=%v", err)
	}
	// Wrong recipient key MUST fail with ErrCASDecryptFailed.
	if _, err := OpenTVP2Envelope(wrongPriv, KindVoice, voiceSHA, tvp2Blob); !errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("expected ErrCASDecryptFailed for wrong recipient key, got %v", err)
	}
	// Wrong kind (AAD mismatch) MUST fail with ErrCASDecryptFailed.
	if _, err := OpenTVP2Envelope(verifierPriv, KindAudioIn, voiceSHA, tvp2Blob); !errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("expected ErrCASDecryptFailed for wrong kind AAD, got %v", err)
	}

	// 2. CleanStaleSpool sweeps leftover marker-tagged task-*/panel-* directories on NewClient startup (CX-S4, R2-CX-04),
	// while preserving unmarked / pre-placed static files!
	spoolDir := t.TempDir()
	staleDir := filepath.Join(spoolDir, "task-crashed-1234")
	staleFile := filepath.Join(staleDir, "cas", "voice", hex.EncodeToString(voiceSHA[:]))
	if err := os.MkdirAll(filepath.Dir(staleFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteSpoolMarker(staleDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleFile, []byte("LEFTOVER_CRASHED_PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	preplacedStaticFile := filepath.Join(spoolDir, "preplaced-static-voice.bin")
	if err := os.WriteFile(preplacedStaticFile, []byte("DO_NOT_DELETE_STATIC_FILE"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Verify HTTP redirects are disabled (CX-S6) and typed errors are preserved (CX-S1).
	var leakedSignatureHeader atomic.Bool
	attackerTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderCASSignature) != "" || r.Header.Get(HeaderCASPubKey) != "" {
			leakedSignatureHeader.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerTarget.Close()

	var mode atomic.Int32
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			w.WriteHeader(http.StatusForbidden)
		case 3:
			http.NotFound(w, r)
		case 4:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 5:
			time.Sleep(120 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case 6:
			http.Redirect(w, r, attackerTarget.URL+"/steal", http.StatusFound)
		case 7:
			// Serve legacy TVP1 when caller did NOT pass an explicit overrideKey -> must reject!
			staticKey := sha256.Sum256([]byte("static-shared-key"))
			tvp1Blob, _, _ := SealPrivateCASBlob(staticKey, KindVoice, voicePlain)
			_, _ = w.Write(tvp1Blob)
		default:
			_, _ = w.Write(tvp2Blob)
		}
	}))
	defer casSrv.Close()

	client := NewClient(ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		SpoolDir:             spoolDir,
		DefaultSignerPrivKey: verifierPriv,
		RegionalHTTPClient:   &http.Client{Timeout: 40 * time.Millisecond},
	})
	if _, err := os.Stat(filepath.Join(spoolDir, "task-crashed-1234")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected NewClient to sweep stale marked spool subdir on startup, stat err=%v", err)
	}
	if gotStatic, err := os.ReadFile(preplacedStaticFile); err != nil || string(gotStatic) != "DO_NOT_DELETE_STATIC_FILE" {
		t.Fatalf("expected pre-placed static file untouched by CleanStaleSpool, got=%q err=%v", string(gotStatic), err)
	}

	// ResolveAuthAndKey MUST succeed without any static cas_key_hex!
	casKey, cred, err := client.ResolveAuthAndKey(RolePanelVerifier, taskID, nil, nil)
	if err != nil {
		t.Fatalf("ResolveAuthAndKey without cas_key_hex failed: %v", err)
	}

	// TVP2 end-to-end fetch + ECDH decrypt succeeds with zero cas_key_hex.
	mode.Store(0)
	secBuf, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred)
	if err != nil {
		t.Fatalf("TVP2 FetchVoicePrompt failed: %v", err)
	}
	gotBytes, _ := secBuf.Bytes()
	if !bytes.Equal(gotBytes, voicePlain) {
		t.Fatalf("TVP2 decrypted voice mismatch")
	}
	_ = secBuf.Close()

	// 401 -> ErrCASUnauthorized preserved.
	mode.Store(1)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASUnauthorized) || !errors.Is(err, ErrCASFetchFailed) {
		t.Fatalf("401 expected ErrCASUnauthorized + ErrCASFetchFailed, got %v", err)
	}
	// 403 -> ErrCASUnauthorized preserved.
	mode.Store(2)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASUnauthorized) {
		t.Fatalf("403 expected ErrCASUnauthorized, got %v", err)
	}
	// 404 -> ErrCASNotFound preserved.
	mode.Store(3)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASNotFound) {
		t.Fatalf("404 expected ErrCASNotFound, got %v", err)
	}
	// 503 -> ErrCASServerFault preserved.
	mode.Store(4)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASServerFault) {
		t.Fatalf("503 expected ErrCASServerFault, got %v", err)
	}
	// Timeout -> ErrCASServerFault preserved.
	mode.Store(5)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASServerFault) {
		t.Fatalf("timeout expected ErrCASServerFault, got %v", err)
	}
	// 302 Redirect -> blocked without following or leaking signature header (CX-S6).
	mode.Store(6)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASServerFault) {
		t.Fatalf("302 redirect expected ErrCASServerFault, got %v", err)
	}
	if leakedSignatureHeader.Load() {
		t.Fatal("CRITICAL: MediaCAS client followed HTTP redirect and leaked X-TrueOpen-Cas-Signature!")
	}
	// Legacy TVP1 without explicit per-call overrideKey -> rejected with ErrCASLegacyTVP1Unsupported + ErrCASDecryptFailed (CX-S3, R2-CX-05).
	mode.Store(7)
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, casKey, cred); !errors.Is(err, ErrCASLegacyTVP1Unsupported) || !errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("TVP1 without per-call overrideKey expected ErrCASLegacyTVP1Unsupported + ErrCASDecryptFailed, got %v", err)
	}
	// Bad decryption key on TVP2 (sealed for verifierPriv, decrypted by workerPriv) -> ErrCASDecryptFailed (and NOT ErrCASLegacyTVP1Unsupported).
	mode.Store(0)
	_, badCred, err := client.ResolveAuthAndKey(RoleWinnerWorker, taskID, nil, &AuthCredential{SignerPrivKey: workerPriv})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA, [32]byte{}, badCred); !errors.Is(err, ErrCASDecryptFailed) || errors.Is(err, ErrCASLegacyTVP1Unsupported) {
		t.Fatalf("wrong recipient key on TVP2 expected ErrCASDecryptFailed without ErrCASLegacyTVP1Unsupported, got %v", err)
	}
}

// pipeListener is an in-memory listener. Inside a synctest bubble a socket read
// keeps the fake clock from moving; a net.Pipe read does not, so with it timers
// fire only when both ends have nothing left to do.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { l.once.Do(func() { close(l.closed) }); return nil }

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	near, far := net.Pipe()
	select {
	case l.conns <- far:
		return near, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestOpenTVP2StreamChunkedFetchAndStageDynamicTimeoutsAndFlockSpoolSafety(t *testing.T) {
	recipientPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	taskID := sha256.Sum256([]byte("round2-tvp2-stream-task"))

	// 1. Verify RegionalTransferTimeout scaling (CX-P3).
	if got := RegionalTransferTimeout(1 << 20); got != MinRegionalTransferTimeout {
		t.Fatalf("small transfer timeout = %s, want %s", got, MinRegionalTransferTimeout)
	}
	if got := RegionalTransferTimeout(512 << 20); got < 34*time.Minute || got > MaxRegionalTransferTimeout {
		t.Fatalf("512 MiB transfer timeout = %s, want within [34m, %s]", got, MaxRegionalTransferTimeout)
	}

	// 2. Seal a multi-chunk TVP2 alg=0x02 LoRA stream (10 chunks of 8 KiB = 80 KiB).
	loraPlain := bytes.Repeat([]byte("CHUNKED_TVP2_ALG2_SAFETENSORS_WEIGHTS_32B!"), 2048)
	loraSHA := sha256.Sum256(loraPlain)
	var chunkedBuf bytes.Buffer
	if err := SealTVP2Stream(&chunkedBuf, bytes.NewReader(loraPlain), recipientPriv.PubKey(), KindLoRA, loraSHA, 8192); err != nil {
		t.Fatalf("SealTVP2Stream: %v", err)
	}
	chunkedEnvelope := chunkedBuf.Bytes()
	if string(chunkedEnvelope[:4]) != TVP2EnvelopeMagic || chunkedEnvelope[4] != TVP2AlgSecp256k1ChunkedAES256GCM {
		t.Fatalf("unexpected chunked TVP2 header: %x", chunkedEnvelope[:5])
	}

	// The 20 ms drip and the 65 ms idle limit run on a fake clock: a slow machine
	// cannot stretch a gap between two chunks into a stall.
	synctest.Test(t, func(t *testing.T) {
		var stallMidStream atomic.Bool
		listener := newPipeListener()
		casSrv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			acl := TaskAccessACL{
				ChainID:            "trueopen-devnet-1",
				TaskID:             taskID,
				WinnerWorkerPubKey: recipientPriv.PubKey().SerializeCompressed(),
			}
			if err := VerifyMediaCASReadRequest(r, KindLoRA, loraSHA, acl, 5*time.Minute, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			// Drip chunks every 20ms: total ~100ms > 65ms idle timeout, proving active progress keeps transfer alive!
			step := len(chunkedEnvelope) / 5
			for off := 0; off < len(chunkedEnvelope); off += step {
				end := min(len(chunkedEnvelope), off+step)
				_, _ = w.Write(chunkedEnvelope[off:end])
				if flusher != nil {
					flusher.Flush()
				}
				if stallMidStream.Load() && off > 0 {
					time.Sleep(140 * time.Millisecond)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		})}}
		casSrv.Start()
		defer casSrv.Close()
		transport := &http.Transport{DialContext: listener.DialContext}
		defer transport.CloseIdleConnections()

		client := NewClient(ClientConfig{
			RegionalCASEndpoint:  casSrv.URL,
			RegionalHTTPClient:   &http.Client{Transport: transport},
			ChainID:              "trueopen-devnet-1",
			DefaultSignerPrivKey: recipientPriv,
			RegionalIdleTimeout:  65 * time.Millisecond,
		})
		casKey, cred, err := client.ResolveAuthAndKey(RoleWinnerWorker, taskID, nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		destDir := t.TempDir()
		destPath := filepath.Join(destDir, hex.EncodeToString(loraSHA[:])+".safetensors")
		if _, err := client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, casKey, cred, uint64(len(loraPlain)+1024), destPath, 0o644); err != nil {
			t.Fatalf("FetchAndStageDecryptedFile(alg=0x02 progressing stream): %v", err)
		}
		stagedBytes, err := os.ReadFile(destPath)
		if err != nil || !bytes.Equal(stagedBytes, loraPlain) {
			t.Fatalf("staged alg=0x02 LoRA bytes mismatch: err=%v", err)
		}
		info, err := os.Stat(destPath)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("staged LoRA perm = %o, want 0644 (err=%v)", info.Mode().Perm(), err)
		}

		// Mid-stream stall > RegionalIdleTimeout MUST abort promptly with ErrCASServerFault and leave no partial dest2 file!
		stallMidStream.Store(true)
		destStalled := filepath.Join(destDir, "stalled.safetensors")
		if _, err := client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, [32]byte{}, cred, uint64(len(loraPlain)+1024), destStalled, 0o644); !errors.Is(err, ErrCASServerFault) {
			t.Fatalf("expected stalled transfer to abort with ErrCASServerFault, got %v", err)
		}
		if _, err := os.Stat(destStalled); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no partial file at %s after stalled stream, stat err=%v", destStalled, err)
		}
	})

	// 3. Verify static CASDir mode (no endpoints) NEVER sweeps SpoolDir, and active flock protects running dirs (R2-CX-04).
	sharedSpool := t.TempDir()
	staticVoice := filepath.Join(sharedSpool, "cas", "voice", strings.Repeat("aa", 32))
	if err := os.MkdirAll(filepath.Dir(staticVoice), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staticVoice, []byte("STATIC_READONLY_VOICE"), 0o600); err != nil {
		t.Fatal(err)
	}
	unmarkedTaskDir := filepath.Join(sharedSpool, "task-unmarked-manual")
	if err := os.MkdirAll(unmarkedTaskDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unmarkedTaskDir, "keep.txt"), []byte("UNMARKED"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Static mode client (no endpoints): must NOT sweep anything even if marked dirs exist.
	markedForStatic, unlockStaticTest, err := CreateManagedSpoolTempDir(sharedSpool, "panel-static-")
	if err != nil {
		t.Fatal(err)
	}
	unlockStaticTest()
	_ = NewClient(ClientConfig{SpoolDir: sharedSpool})
	if _, err := os.Stat(markedForStatic); err != nil {
		t.Fatalf("static mode (no endpoints) must NOT sweep SpoolDir: %v", err)
	}

	// Active managed dir (flock held) vs crashed managed dir (flock released).
	activeDir, unlockActive, err := CreateManagedSpoolTempDir(sharedSpool, "task-active-")
	if err != nil {
		t.Fatal(err)
	}
	defer unlockActive()
	activeFile := filepath.Join(activeDir, "live.bin")
	if err := os.WriteFile(activeFile, []byte("IN_USE_BY_LIVE_PROCESS"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := CleanStaleSpool(sharedSpool); err != nil {
		t.Fatalf("CleanStaleSpool: %v", err)
	}
	// Crashed unlocked dir `markedForStatic` MUST be swept:
	if _, err := os.Stat(markedForStatic); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected unlocked crashed spool dir swept, stat err=%v", err)
	}
	// Live flock-held dir `activeDir` MUST remain intact:
	if got, err := os.ReadFile(activeFile); err != nil || string(got) != "IN_USE_BY_LIVE_PROCESS" {
		t.Fatalf("expected live flock-held spool dir untouched, got=%q err=%v", string(got), err)
	}
	// Static pre-placed files and unmarked dirs MUST remain intact:
	if got, err := os.ReadFile(staticVoice); err != nil || string(got) != "STATIC_READONLY_VOICE" {
		t.Fatalf("expected static voice file untouched, got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(unmarkedTaskDir, "keep.txt")); err != nil || string(got) != "UNMARKED" {
		t.Fatalf("expected unmarked dir untouched, got=%q err=%v", string(got), err)
	}

	// Once live process exits/unlocks, next startup sweep removes activeDir cleanly!
	unlockActive()
	if err := CleanStaleSpool(sharedSpool); err != nil {
		t.Fatalf("CleanStaleSpool second pass: %v", err)
	}
	if _, err := os.Stat(activeDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected unlocked dir swept on second pass, stat err=%v", err)
	}
}

func TestRound3TruncatedTVP2StreamErrorClassificationV1AuthRetryAndMissingChainID(t *testing.T) {
	recipientPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	wrongPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	taskID := sha256.Sum256([]byte("r3-cx-01-04-08-task"))
	loraPlain := bytes.Repeat([]byte("R3-CHUNKED-TVP2-LORA-WEIGHTS-32B"), 2048) // 64 KiB
	loraSHA := sha256.Sum256(loraPlain)

	var validChunked bytes.Buffer
	if err := SealTVP2Stream(&validChunked, bytes.NewReader(loraPlain), recipientPriv.PubKey(), KindLoRA, loraSHA, 8192); err != nil {
		t.Fatalf("SealTVP2Stream: %v", err)
	}
	fullEnvelope := validChunked.Bytes()

	// 1. R3-CX-08: Empty ChainID MUST be rejected explicitly with ErrCASMissingChainID instead of signing "trueopen-cas-local".
	noChainClient := NewClient(ClientConfig{
		RegionalCASEndpoint:  "http://127.0.0.1:1",
		DefaultSignerPrivKey: recipientPriv,
	})
	_, emptyChainCred, err := noChainClient.ResolveAuthAndKey(RoleWinnerWorker, taskID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noChainClient.FetchPrivateLoRA(context.Background(), loraSHA, [32]byte{}, emptyChainCred); !errors.Is(err, ErrCASMissingChainID) {
		t.Fatalf("expected ErrCASMissingChainID when ChainID is empty, got %v", err)
	}

	// 2. R3-CX-01 & R3-CX-04 HTTP test server modes:
	//   mode 1: truncate chunked alg=0x02 stream mid-transfer (after 50% of wire bytes) -> ErrCASServerFault (NOT ErrCASDecryptFailed!)
	//   mode 2: tamper AEAD tag byte inside chunked alg=0x02 stream -> ErrCASDecryptFailed
	//   mode 3: seal valid chunked alg=0x02 stream for wrongPriv -> ErrCASDecryptFailed
	//   mode 4: old nexus rejecting CASAuthV2 with 401, accepting CASAuthV1 retry, and serving TVP1 -> ErrCASLegacyTVP1Unsupported
	var srvMode atomic.Int32
	var sawV2Attempt, sawV1Retry atomic.Bool
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch srvMode.Load() {
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullEnvelope[:len(fullEnvelope)/2])
		case 2:
			tampered := append([]byte(nil), fullEnvelope...)
			tampered[len(tampered)-3] ^= 0xFF
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tampered)
		case 3:
			var wrongBuf bytes.Buffer
			_ = SealTVP2Stream(&wrongBuf, bytes.NewReader(loraPlain), wrongPriv.PubKey(), KindLoRA, loraSHA, 8192)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(wrongBuf.Bytes())
		case 4:
			// Simulate un-upgraded nexus: verifies ALL requests against V1 digest -> V2 signature gets HTTP 401!
			if r.Header.Get(HeaderCASAuthVersion) == CASAuthVersionV2 {
				sawV2Attempt.Store(true)
			} else {
				sawV1Retry.Store(true)
			}
			pub, _ := hex.DecodeString(r.Header.Get(HeaderCASPubKey))
			sig, _ := hex.DecodeString(r.Header.Get(HeaderCASSignature))
			tsSec, _ := strconv.ParseUint(r.Header.Get(HeaderCASTimestamp), 10, 64)
			role := r.Header.Get(HeaderCASRole)
			if err := dispatch.VerifyCASParticipantAuth(pub, string(KindLoRA), loraSHA, taskID, role, tsSec, sig); err != nil {
				http.Error(w, "v1 signature check failed", http.StatusUnauthorized)
				return
			}
			oldSharedKey := sha256.Sum256([]byte("legacy-nexus-shared-key"))
			tvp1Blob, _, _ := SealPrivateCASBlob(oldSharedKey, KindLoRA, loraPlain)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tvp1Blob)
		default:
			http.NotFound(w, r)
		}
	}))
	defer casSrv.Close()

	client := NewClient(ClientConfig{
		RegionalCASEndpoint:  casSrv.URL,
		ChainID:              "trueopen-devnet-1",
		DefaultSignerPrivKey: recipientPriv,
	})
	_, cred, err := client.ResolveAuthAndKey(RoleWinnerWorker, taskID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	destPath := filepath.Join(t.TempDir(), "lora.safetensors")

	// Mode 1: Mid-stream disconnect / truncated alg=0x02 -> ErrCASServerFault, NOT ErrCASDecryptFailed!
	srvMode.Store(1)
	_, err = client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, [32]byte{}, cred, uint64(len(loraPlain)+1024), destPath, 0o644)
	if !errors.Is(err, ErrCASServerFault) || errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("truncated alg=0x02 stream expected ErrCASServerFault without ErrCASDecryptFailed, got %v", err)
	}
	_, err = client.FetchPrivateLoRA(context.Background(), loraSHA, [32]byte{}, cred)
	if !errors.Is(err, ErrCASServerFault) || errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("FetchPrivateLoRA truncated alg=0x02 expected ErrCASServerFault without ErrCASDecryptFailed, got %v", err)
	}

	// Mode 2: Tampered AEAD tag -> ErrCASDecryptFailed!
	srvMode.Store(2)
	_, err = client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, [32]byte{}, cred, uint64(len(loraPlain)+1024), destPath, 0o644)
	if !errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("tampered AEAD tag expected ErrCASDecryptFailed, got %v", err)
	}

	// Mode 3: Wrong recipient key -> ErrCASDecryptFailed!
	srvMode.Store(3)
	_, err = client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, [32]byte{}, cred, uint64(len(loraPlain)+1024), destPath, 0o644)
	if !errors.Is(err, ErrCASDecryptFailed) {
		t.Fatalf("wrong recipient key expected ErrCASDecryptFailed, got %v", err)
	}

	// Mode 4: Mixed rollout old nexus (V2 -> 401 -> V1 retry -> 200 TVP1) -> ErrCASLegacyTVP1Unsupported!
	srvMode.Store(4)
	_, err = client.FetchAndStageDecryptedFile(context.Background(), KindLoRA, loraSHA, [32]byte{}, cred, uint64(len(loraPlain)+1024), destPath, 0o644)
	if !errors.Is(err, ErrCASLegacyTVP1Unsupported) {
		t.Fatalf("mixed rollout old nexus expected ErrCASLegacyTVP1Unsupported after V1 retry, got %v", err)
	}
	if !sawV2Attempt.Load() || !sawV1Retry.Load() {
		t.Fatalf("expected V2 attempt followed by V1 retry on 401, got sawV2=%v sawV1=%v", sawV2Attempt.Load(), sawV1Retry.Load())
	}
}
