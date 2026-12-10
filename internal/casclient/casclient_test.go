package casclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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

func TestMediaCASP2PFallbackLeastPrivilegeAuthAndVoicePromptZeroization(t *testing.T) {
	const (
		chainID    = "trueopen-devnet-1"
		nexusAddr  = "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut"
		workerAddr = "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc"
	)

	nexusPriv, _ := secp256k1.GeneratePrivateKey()
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	roguePriv, _ := secp256k1.GeneratePrivateKey()

	var panelPrivs [3]*secp256k1.PrivateKey
	var panelPubs [3][]byte
	for i := 0; i < 3; i++ {
		pk, _ := secp256k1.GeneratePrivateKey()
		panelPrivs[i] = pk
		panelPubs[i] = pk.PubKey().SerializeCompressed()
	}

	taskID := sha256.Sum256([]byte("qwen3-tts-voice-clone-task-01"))
	ticket := dispatch.PreDispatchTicket{
		ChainID:            chainID,
		SessionID:          sha256.Sum256([]byte("sess-voice")),
		SubLeaseDigest:     sha256.Sum256([]byte("sublease-voice")),
		NexusOperator:      nexusAddr,
		WorkerOperator:     workerAddr,
		TicketSeq:          77,
		MaxFeeMicro:        12_000,
		MaxAuditWorkTokens: 1024,
		IssuedHeight:       100,
		ExpiryHeight:       200,
		InputPromptHash:    sha256.Sum256([]byte("tts-input-with-only-voice_prompt_sha256")),
	}
	if err := ticket.Sign(nexusPriv); err != nil {
		t.Fatal(err)
	}
	ticketDig, err := ticket.Digest()
	if err != nil {
		t.Fatal(err)
	}

	// Seal private biometric voice_prompt (2048-d spk_emb + ref_codes) & private user LoRA.
	voiceKey := sha256.Sum256([]byte("voice-cek-01"))
	voicePlain := []byte("PRIVATE_BIOMETRIC_2048D_SPK_EMB_AND_REF_CODES_DO_NOT_LEAK")
	encVoiceBlob, voiceSHA256, err := SealPrivateCASBlob(voiceKey, KindVoice, voicePlain)
	if err != nil {
		t.Fatal(err)
	}

	loraKey := sha256.Sum256([]byte("lora-cek-01"))
	loraPlain := bytes.Repeat([]byte("USER_PRIVATE_FLUX_LORA_SAFETENSORS_"), 128)
	encLoRABlob, loraSHA256, err := SealPrivateCASBlob(loraKey, KindLoRA, loraPlain)
	if err != nil {
		t.Fatal(err)
	}

	acl := TaskAccessACL{
		ChainID:               chainID,
		TaskID:                taskID,
		WinnerWorkerPubKey:    workerPriv.PubKey().SerializeCompressed(),
		AllowedTicketDigests:  map[[32]byte]bool{ticketDig: true},
		PanelPubKeys:          panelPubs,
		AuthorizedPanelRounds: map[uint32]bool{2: true},
	}

	objects := map[string][]byte{
		"/cas/voice/" + hex.EncodeToString(voiceSHA256[:]): encVoiceBlob,
		"/cas/lora/" + hex.EncodeToString(loraSHA256[:]):   encLoRABlob,
	}

	makeCASHandler := func(corruptBytes bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			if len(parts) != 3 || parts[0] != "cas" {
				http.NotFound(w, r)
				return
			}
			kind := ObjectKind(parts[1])
			rawHash, err := hex.DecodeString(parts[2])
			if err != nil || len(rawHash) != 32 {
				http.Error(w, "bad sha256", http.StatusBadRequest)
				return
			}
			var objHash [32]byte
			copy(objHash[:], rawHash)

			if err := VerifyMediaCASReadRequest(r, kind, objHash, acl, 5*time.Minute, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			blob, ok := objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if corruptBytes {
				bad := append([]byte(nil), blob...)
				bad[0] ^= 0xFF
				_, _ = w.Write(bad)
				return
			}
			_, _ = w.Write(blob)
		}
	}

	// P2P Peer 1 serves corrupted bytes (must fail SHA-256 check and fallback!);
	// P2P Peer 2 is offline; Regional MediaCAS serves authentic encrypted blobs!
	corruptP2P := httptest.NewServer(makeCASHandler(true))
	defer corruptP2P.Close()
	regionalCAS := httptest.NewServer(makeCASHandler(false))
	defer regionalCAS.Close()

	client := NewClient(ClientConfig{
		P2PNeighborEndpoints: []string{corruptP2P.URL, "http://127.0.0.1:1"},
		RegionalCASEndpoint:  regionalCAS.URL,
	})

	// 1. Rogue / unauthorized miner without valid WinnerWorker or 3-Verifier Panel identity MUST be rejected (403)!
	rogueCred := AuthCredential{
		Role:              RoleWinnerWorker,
		ChainID:           chainID,
		TaskID:            taskID,
		PreDispatchTicket: &ticket,
		SignerPrivKey:     roguePriv,
	}
	if _, err := client.FetchVoicePrompt(context.Background(), voiceSHA256, voiceKey, rogueCred); err == nil {
		t.Fatalf("CRITICAL: unauthorized miner fetched private voice_prompt!")
	}

	// 2. Authorized WinnerWorker holding PreDispatchTicket fetches & decrypts voice_prompt in RAM,
	// seamlessly rejecting corruptP2P's tampered bytes and falling back to Regional MediaCAS!
	workerCred := AuthCredential{
		Role:              RoleWinnerWorker,
		ChainID:           chainID,
		TaskID:            taskID,
		PreDispatchTicket: &ticket,
		SignerPrivKey:     workerPriv,
	}
	voiceSecret, err := client.FetchVoicePrompt(context.Background(), voiceSHA256, voiceKey, workerCred)
	if err != nil {
		t.Fatalf("WinnerWorker FetchVoicePrompt: %v", err)
	}
	if client.ActiveVoicePromptCount() != 1 {
		t.Fatalf("expected ActiveVoicePromptCount == 1 while TTS task running")
	}
	gotVoice, err := voiceSecret.Bytes()
	if err != nil || !bytes.Equal(gotVoice, voicePlain) {
		t.Fatalf("decrypted voice_prompt mismatch: err=%v", err)
	}
	// Hold raw backing reference to prove literal 0x00 memory wipe on Close().
	backingVoiceSlice := voiceSecret.rawRef
	if err := voiceSecret.Close(); err != nil {
		t.Fatal(err)
	}
	if client.ActiveVoicePromptCount() != 0 {
		t.Fatalf("expected ActiveVoicePromptCount == 0 after task completion")
	}
	if _, err := voiceSecret.Bytes(); !errors.Is(err, ErrSecretAlreadyErased) {
		t.Fatalf("expected ErrSecretAlreadyErased after Close(), got %v", err)
	}
	if !allZero(backingVoiceSlice) {
		t.Fatalf("CRITICAL: biometric voice_prompt plaintext left residual non-zero bytes in RAM after Close()!")
	}

	// 3. Now stand up an authentic datacenter P2P cache peer and test 3-Verifier Panel member V2 pulling private LoRA via P2P hit!
	goodP2P := httptest.NewServer(makeCASHandler(false))
	defer goodP2P.Close()
	p2pFirstClient := NewClient(ClientConfig{
		P2PNeighborEndpoints: []string{goodP2P.URL},
		RegionalCASEndpoint:  regionalCAS.URL,
	})
	panelCred := AuthCredential{
		Role:          RolePanelVerifier,
		ChainID:       chainID,
		TaskID:        taskID,
		PanelRound:    2,
		VerifierIndex: 1, // V2
		SignerPrivKey: panelPrivs[1],
	}

	// Run concurrent -race reads by Panel Verifier V2.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loraSecret, err := p2pFirstClient.FetchPrivateLoRA(context.Background(), loraSHA256, loraKey, panelCred)
			if err != nil {
				t.Errorf("Panel Verifier FetchPrivateLoRA: %v", err)
				return
			}
			b, err := loraSecret.Bytes()
			if err != nil || !bytes.Equal(b, loraPlain) {
				t.Errorf("decrypted LoRA mismatch")
			}
			_ = loraSecret.Close()
		}()
	}
	wg.Wait()

	p2pHits, regFallbacks := p2pFirstClient.Metrics()
	if p2pHits != 8 || regFallbacks != 0 {
		t.Fatalf("expected 8 datacenter P2P hits and 0 regional fallbacks, got p2p=%d regional=%d", p2pHits, regFallbacks)
	}
	if p2pFirstClient.ActivePrivateLoRACount() != 0 {
		t.Fatalf("expected 0 active private LoRA buffers after Close()")
	}
}
