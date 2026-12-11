package openingda

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestFivePartyKCTagQuorumDAReceiptAndAuthenticatedRelayChunkPull(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	taskID := sha256.Sum256([]byte("task-h-plus-2-opening-da"))
	segDigest := sha256.Sum256([]byte("segment-256-tok-sampled"))
	openingPlaintext := bytes.Repeat([]byte("SELF_CONTAINED_SEGMENT_OPENING_146MB_SIM_"), 1200) // ~49.2 KB multi-chunk test payload

	workerPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	workerPub := workerPriv.PubKey().SerializeCompressed()

	var partyPrivs [dispatch.FivePartyCount]*secp256k1.PrivateKey
	var partyPubs [dispatch.FivePartyCount][]byte
	var servers [dispatch.FivePartyCount]*RelayCustodyServer
	var httpSrvs [dispatch.FivePartyCount]*httptest.Server

	for i := 0; i < dispatch.FivePartyCount; i++ {
		pk, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		partyPrivs[i] = pk
		partyPubs[i] = pk.PubKey().SerializeCompressed()
		srv, err := NewRelayCustodyServer(chainID, i, pk)
		if err != nil {
			t.Fatal(err)
		}
		servers[i] = srv
		httpSrvs[i] = httptest.NewServer(srv.Handler())
		defer httpSrvs[i].Close()
	}

	for i := 0; i < dispatch.FivePartyCount; i++ {
		servers[i].AuthorizeSegmentPeers(taskID, segDigest, partyPubs, workerPub)
	}

	// Simulate V3 (index 4 -> panel index 2) and Backup Prover P2 (index 1) offline during Worker's initial push!
	transport := &HTTPOpeningTransport{
		SenderPrivKey: workerPriv,
		PanelEndpoints: [3]string{
			httpSrvs[dispatch.PartyIndexVerifier1].URL,
			httpSrvs[dispatch.PartyIndexVerifier2].URL,
			"http://127.0.0.1:1", // V3 offline; 2/3 {V1, V2} quorum MUST still succeed immediately!
		},
		ProverEndpoints: [2]string{
			httpSrvs[dispatch.PartyIndexPrimaryProv].URL,
			"http://127.0.0.1:1", // Backup Prover P2 offline during initial push; will pull from relay_peers!
		},
	}

	var discharged atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := DistributeSampledOpening(
		ctx,
		SampledOpeningJob{
			ChainID:       chainID,
			TaskID:        taskID,
			SegmentDigest: segDigest,
			FivePartyPubs: partyPubs,
			OpeningBlob:   openingPlaintext,
		},
		transport,
		transport,
		func(r dispatch.OpeningDAReceipt) {
			discharged.Store(true)
		},
	)
	if err != nil {
		t.Fatalf("DistributeSampledOpening failed despite 2/3 staked panel online: %v", err)
	}
	if !discharged.Load() {
		t.Fatalf("expected Worker timeout liability discharged callback on 2/3 OpeningDAReceipt")
	}
	panelPubs := ExtractPanelPubKeys(partyPubs)
	if err := res.DAReceipt.VerifyQuorum(panelPubs); err != nil {
		t.Fatalf("OpeningDAReceipt VerifyQuorum: %v", err)
	}
	if res.PrimaryAck == nil {
		t.Fatalf("expected Primary Prover P1 ProverCustodyAck")
	}
	if err := res.PrimaryAck.Verify(partyPubs[dispatch.PartyIndexPrimaryProv]); err != nil {
		t.Fatalf("PrimaryAck Verify: %v", err)
	}
	if !IsPrimaryProverMissSlashEligible(chainID, taskID, res.Envelope, res.PrimaryAck, &res.DAReceipt, partyPubs[0], panelPubs) {
		t.Fatalf("expected ProverMissSlash eligible once P1 acked and >=2/3 Panel signed")
	}

	// Now Worker is gone. Backup Prover P2 pulls the envelope in 8 KiB chunks across relay_peers
	// (with first relay peer dead to test failover to V1/V2!).
	relayPeers := []string{
		"http://127.0.0.1:1",
		httpSrvs[dispatch.PartyIndexVerifier1].URL,
		httpSrvs[dispatch.PartyIndexVerifier2].URL,
	}
	pulledEnv, decryptedBlob, p2Ack, err := PullEnvelopeFromRelayPeers(
		ctx,
		nil,
		relayPeers,
		chainID,
		taskID,
		segDigest,
		dispatch.PartyIndexBackupProv,
		partyPrivs[dispatch.PartyIndexBackupProv],
		8192, // 8 KiB ranged chunks -> ~7 authenticated chunk requests
	)
	if err != nil {
		t.Fatalf("Backup Prover P2 PullEnvelopeFromRelayPeers: %v", err)
	}
	if pulledEnv.KCTag != res.Envelope.KCTag || !bytes.Equal(decryptedBlob, openingPlaintext) {
		t.Fatalf("Backup Prover P2 reassembled opening mismatch")
	}
	if err := ValidateProverCustodyAck(p2Ack, chainID, taskID, res.Envelope, true, partyPubs[dispatch.PartyIndexBackupProv]); err != nil {
		t.Fatalf("Backup Prover P2 CustodyAck invalid: %v", err)
	}

	// Unauthorized / unstaked 3rd-party node attempting to pull chunks from V1 MUST get 403 Forbidden!
	roguePriv, _ := secp256k1.GeneratePrivateKey()
	_, _, _, rogueErr := PullEnvelopeFromRelayPeers(
		ctx,
		nil,
		[]string{httpSrvs[dispatch.PartyIndexVerifier1].URL},
		chainID,
		taskID,
		segDigest,
		dispatch.PartyIndexBackupProv,
		roguePriv,
		8192,
	)
	if rogueErr == nil {
		t.Fatalf("CRITICAL: unauthorized unstaked peer succeeded in pulling opening chunks!")
	}
}

func TestMaliciousWorkerFakeHPKEWrapTriggers96ByteDLEQFaultProof(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	taskID := sha256.Sum256([]byte("task-malicious-worker-wrap"))
	segDigest := sha256.Sum256([]byte("segment-bad-prover-wrap"))

	workerPriv, _ := secp256k1.GeneratePrivateKey()
	workerPub := workerPriv.PubKey().SerializeCompressed()

	var partyPrivs [dispatch.FivePartyCount]*secp256k1.PrivateKey
	var partyPubs [dispatch.FivePartyCount][]byte
	for i := 0; i < dispatch.FivePartyCount; i++ {
		pk, _ := secp256k1.GeneratePrivateKey()
		partyPrivs[i] = pk
		partyPubs[i] = pk.PubKey().SerializeCompressed()
	}

	p1Srv, err := NewRelayCustodyServer(chainID, dispatch.PartyIndexPrimaryProv, partyPrivs[0])
	if err != nil {
		t.Fatal(err)
	}
	p1Srv.AuthorizeSegmentPeers(taskID, segDigest, partyPubs, workerPub)
	httpP1 := httptest.NewServer(p1Srv.Handler())
	defer httpP1.Close()

	// Seal a valid envelope first, then maliciously flip a bit in P1's WrappedCEK to frame P1!
	env, err := SealSampledSegmentOpening(SampledOpeningJob{
		ChainID:       chainID,
		TaskID:        taskID,
		SegmentDigest: segDigest,
		FivePartyPubs: partyPubs,
		OpeningBlob:   []byte("valid opening plaintext"),
	})
	if err != nil {
		t.Fatal(err)
	}
	env.Recipients[dispatch.PartyIndexPrimaryProv].WrappedCEK[0] ^= 0xFF

	transport := &HTTPOpeningTransport{
		SenderPrivKey:   workerPriv,
		ProverEndpoints: [2]string{httpP1.URL, ""},
	}
	_, pushErr := transport.PushToProver(context.Background(), false, chainID, taskID, env)
	if pushErr == nil {
		t.Fatalf("expected P1 to reject tampered WrappedCEK")
	}
	var df *DecryptionFaultError
	if !errors.As(pushErr, &df) {
		t.Fatalf("expected DecryptionFaultError carrying 96B DLEQ proof, got %T: %v", pushErr, pushErr)
	}

	// Verify L5 Chain & Panel objectively confirm the 96-byte Chaum-Pedersen DLEQ fault proof -> slash Worker 25%!
	if err := dispatch.VerifyDLEQDecryptionFault(env, dispatch.PartyIndexPrimaryProv, partyPubs[0], df.DLEQProof); err != nil {
		t.Fatalf("VerifyDLEQDecryptionFault failed on objective Worker wrap fault (proof=%s): %v", hex.EncodeToString(df.DLEQProof[:]), err)
	}

	// Verify ProverMissSlash is NOT eligible when neither P1 acked nor >=2/3 Panel signed!
	panelPubs := ExtractPanelPubKeys(partyPubs)
	if IsPrimaryProverMissSlashEligible(chainID, taskID, env, nil, nil, partyPubs[0], panelPubs) {
		t.Fatalf("ProverMissSlash must be false when no custody ack or panel quorum exists")
	}
}

func TestUnstakedPanelVoteForgeryRejected(t *testing.T) {
	var panelPubs [3][]byte
	for i := 0; i < 3; i++ {
		pk, _ := secp256k1.GeneratePrivateKey()
		panelPubs[i] = pk.PubKey().SerializeCompressed()
	}
	rogue1, _ := secp256k1.GeneratePrivateKey()
	rogue2, _ := secp256k1.GeneratePrivateKey()

	r := dispatch.OpeningDAReceipt{
		ChainID:          "trueopen-devnet-1",
		TaskID:           sha256.Sum256([]byte("t1")),
		SegmentDigest:    sha256.Sum256([]byte("s1")),
		CiphertextSHA256: sha256.Sum256([]byte("c1")),
		KCTag:            sha256.Sum256([]byte("k1")),
	}
	d := r.Digest()
	r.Votes = []dispatch.PanelCustodyVote{
		{VerifierIndex: 0, Signature: dispatch.SignDigest(rogue1, d)},
		{VerifierIndex: 1, Signature: dispatch.SignDigest(rogue2, d)},
	}
	if err := r.VerifyQuorum(panelPubs); err == nil {
		t.Fatalf("expected unstaked non-panel signatures to fail VerifyQuorum")
	}
	_ = http.StatusOK
}

type failIfBodyReadPastHeaderReader struct {
	hdr      []byte
	offset   int
	readPast atomic.Bool
}

func (f *failIfBodyReadPastHeaderReader) Read(p []byte) (int, error) {
	if f.offset < len(f.hdr) {
		n := copy(p, f.hdr[f.offset:])
		f.offset += n
		return n, nil
	}
	f.readPast.Store(true)
	return len(p), nil
}

func TestOpeningDAPushAuthenticatesBeforeReadingCiphertextAndBoundsStoreCapacity(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	workerPub := workerPriv.PubKey().SerializeCompressed()
	roguePriv, _ := secp256k1.GeneratePrivateKey()
	roguePub := roguePriv.PubKey().SerializeCompressed()

	var partyPrivs [dispatch.FivePartyCount]*secp256k1.PrivateKey
	var partyPubs [dispatch.FivePartyCount][]byte
	for i := 0; i < dispatch.FivePartyCount; i++ {
		partyPrivs[i], _ = secp256k1.GeneratePrivateKey()
		partyPubs[i] = partyPrivs[i].PubKey().SerializeCompressed()
	}

	srv, err := NewRelayCustodyServer(chainID, dispatch.PartyIndexVerifier1, partyPrivs[dispatch.PartyIndexVerifier1])
	if err != nil {
		t.Fatal(err)
	}
	srv.MaxStoredRecords = 3
	srv.MaxStoredBytes = 4096

	taskID := sha256.Sum256([]byte("c-s3-auth-task"))
	segDigest := sha256.Sum256([]byte("c-s3-auth-seg"))
	srv.AuthorizeSegmentPeers(taskID, segDigest, partyPubs, workerPub)

	env, err := SealSampledSegmentOpening(SampledOpeningJob{
		ChainID:       chainID,
		TaskID:        taskID,
		SegmentDigest: segDigest,
		FivePartyPubs: partyPubs,
		OpeningBlob:   bytes.Repeat([]byte("A"), 512),
	})
	if err != nil {
		t.Fatal(err)
	}
	hdr := MarshalEnvelopeHeader(env)

	// 1. Rogue sender push MUST be rejected with 403 Forbidden BEFORE reading past the 437B header!
	bodyTracker := &failIfBodyReadPastHeaderReader{hdr: hdr}
	rogueDig := openingPushSigningDigest(chainID, taskID, env.SegmentDigest, env.CiphertextSHA256, env.KCTag, roguePub)
	rogueSig := dispatch.SignDigest(roguePriv, rogueDig)
	req := httptest.NewRequest(http.MethodPost, "/v1/openingda/push", bodyTracker)
	req.Header.Set(HeaderRelayChainID, chainID)
	req.Header.Set(HeaderRelayTaskID, hex.EncodeToString(taskID[:]))
	req.Header.Set(HeaderRelayPubKey, hex.EncodeToString(roguePub))
	req.Header.Set(HeaderRelaySignature, hex.EncodeToString(rogueSig))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for unauthorized sender, got %d", rec.Code)
	}
	if bodyTracker.readPast.Load() {
		t.Fatal("CRITICAL C-S3: handlePush read ciphertext body bytes from unauthorized sender!")
	}

	// 2. Authorized pubkey with forged signature MUST be rejected with 403 BEFORE reading ciphertext!
	badSigTracker := &failIfBodyReadPastHeaderReader{hdr: hdr}
	req2 := httptest.NewRequest(http.MethodPost, "/v1/openingda/push", badSigTracker)
	req2.Header.Set(HeaderRelayChainID, chainID)
	req2.Header.Set(HeaderRelayTaskID, hex.EncodeToString(taskID[:]))
	req2.Header.Set(HeaderRelayPubKey, hex.EncodeToString(workerPub))
	req2.Header.Set(HeaderRelaySignature, hex.EncodeToString(rogueSig))
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden || badSigTracker.readPast.Load() {
		t.Fatalf("expected 403 without reading ciphertext on forged signature, code=%d readPast=%v",
			rec2.Code, badSigTracker.readPast.Load())
	}

	// 3. Oversized body exceeding MaxStoredBytes / MaxBytesReader MUST be rejected with 413!
	bigEnv, err := SealSampledSegmentOpening(SampledOpeningJob{
		ChainID:       chainID,
		TaskID:        taskID,
		SegmentDigest: segDigest,
		FivePartyPubs: partyPubs,
		OpeningBlob:   bytes.Repeat([]byte("B"), 8192), // > srv.MaxStoredBytes (4096)
	})
	if err != nil {
		t.Fatal(err)
	}
	bigHdr := MarshalEnvelopeHeader(bigEnv)
	bigTracker := &failIfBodyReadPastHeaderReader{hdr: bigHdr}
	wDig := openingPushSigningDigest(chainID, taskID, bigEnv.SegmentDigest, bigEnv.CiphertextSHA256, bigEnv.KCTag, workerPub)
	wSig := dispatch.SignDigest(workerPriv, wDig)
	req3 := httptest.NewRequest(http.MethodPost, "/v1/openingda/push", bigTracker)
	req3.Header.Set(HeaderRelayChainID, chainID)
	req3.Header.Set(HeaderRelayTaskID, hex.EncodeToString(taskID[:]))
	req3.Header.Set(HeaderRelayPubKey, hex.EncodeToString(workerPub))
	req3.Header.Set(HeaderRelaySignature, hex.EncodeToString(wSig))
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusRequestEntityTooLarge || bigTracker.readPast.Load() {
		t.Fatalf("expected 413 Request Entity Too Large before reading ciphertext, got code=%d readPast=%v",
			rec3.Code, bigTracker.readPast.Load())
	}

	// 4. Verify bounded store capacity (MaxStoredRecords = 3) evicts oldest custody records.
	for i := 0; i < 6; i++ {
		sd := sha256.Sum256([]byte{byte(i), 0x99})
		srv.AuthorizeSegmentPeers(taskID, sd, partyPubs, workerPub)
		e, err := SealSampledSegmentOpening(SampledOpeningJob{
			ChainID:       chainID,
			TaskID:        taskID,
			SegmentDigest: sd,
			FivePartyPubs: partyPubs,
			OpeningBlob:   bytes.Repeat([]byte{byte(i + 1)}, 256),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srv.IngestAndVerifyEnvelope(taskID, e, [][]byte{workerPub}); err != nil {
			t.Fatalf("IngestAndVerifyEnvelope(%d): %v", i, err)
		}
	}
	if got := srv.StoredRecordCount(); got > 3 {
		t.Fatalf("StoredRecordCount = %d, expected bounded <= 3", got)
	}
}

func TestOpeningDAPendingAuthIsolationDuplicatePushAccountingAndTaskIDCheck(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	workerPub := workerPriv.PubKey().SerializeCompressed()

	var partyPrivs [dispatch.FivePartyCount]*secp256k1.PrivateKey
	var partyPubs [dispatch.FivePartyCount][]byte
	for i := 0; i < dispatch.FivePartyCount; i++ {
		partyPrivs[i], _ = secp256k1.GeneratePrivateKey()
		partyPubs[i] = partyPrivs[i].PubKey().SerializeCompressed()
	}

	srv, err := NewRelayCustodyServer(chainID, dispatch.PartyIndexVerifier1, partyPrivs[dispatch.PartyIndexVerifier1])
	if err != nil {
		t.Fatal(err)
	}
	srv.MaxStoredRecords = 2
	srv.MaxStoredBytes = 2048

	// 1. Store one valid custody record first.
	task1 := sha256.Sum256([]byte("r2-cx-08-task-1"))
	seg1 := sha256.Sum256([]byte("r2-cx-08-seg-1"))
	srv.AuthorizeSegmentPeers(task1, seg1, partyPubs, workerPub)
	env1, err := SealSampledSegmentOpening(SampledOpeningJob{
		ChainID: chainID, TaskID: task1, SegmentDigest: seg1, FivePartyPubs: partyPubs,
		OpeningBlob: bytes.Repeat([]byte("X"), 600),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.IngestAndVerifyEnvelope(task1, env1, nil); err != nil {
		t.Fatalf("ingest seg1: %v", err)
	}
	wantSeg1Bytes := uint64(len(env1.Ciphertext))
	if srv.StoredRecordCount() != 1 || srv.StoredBytes() != wantSeg1Bytes {
		t.Fatalf("unexpected initial custody stats: count=%d bytes=%d wantBytes=%d", srv.StoredRecordCount(), srv.StoredBytes(), wantSeg1Bytes)
	}

	// 2. Flood 500 pending AuthorizeSegmentPeers events (> MaxStoredRecords = 2):
	//    MUST NOT evict stored seg1 OR consume custody slots (R2-CX-08)!
	for i := 0; i < 500; i++ {
		ti := sha256.Sum256([]byte(fmt.Sprintf("pending-task-%d", i)))
		si := sha256.Sum256([]byte(fmt.Sprintf("pending-seg-%d", i)))
		srv.AuthorizeSegmentPeers(ti, si, partyPubs, workerPub)
	}
	if srv.StoredRecordCount() != 1 || srv.StoredBytes() != wantSeg1Bytes {
		t.Fatalf("pending AuthorizeSegmentPeers polluted custody quota! count=%d bytes=%d", srv.StoredRecordCount(), srv.StoredBytes())
	}

	// 3. Push with wrong TaskID MUST be rejected with 403 Forbidden BEFORE reading ciphertext (R2-CX-08)!
	wrongTask := sha256.Sum256([]byte("forged-wrong-task-id"))
	seg2 := sha256.Sum256([]byte("pending-seg-499"))
	rightTask2 := sha256.Sum256([]byte("pending-task-499"))
	env2, err := SealSampledSegmentOpening(SampledOpeningJob{
		ChainID: chainID, TaskID: rightTask2, SegmentDigest: seg2, FivePartyPubs: partyPubs,
		OpeningBlob: bytes.Repeat([]byte("Y"), 600),
	})
	if err != nil {
		t.Fatal(err)
	}
	hdr2 := MarshalEnvelopeHeader(env2)
	wrongTaskTracker := &failIfBodyReadPastHeaderReader{hdr: hdr2}
	forgedDig := openingPushSigningDigest(chainID, wrongTask, env2.SegmentDigest, env2.CiphertextSHA256, env2.KCTag, workerPub)
	forgedSig := dispatch.SignDigest(workerPriv, forgedDig)
	req := httptest.NewRequest(http.MethodPost, "/v1/openingda/push", wrongTaskTracker)
	req.Header.Set(HeaderRelayChainID, chainID)
	req.Header.Set(HeaderRelayTaskID, hex.EncodeToString(wrongTask[:]))
	req.Header.Set(HeaderRelayPubKey, hex.EncodeToString(workerPub))
	req.Header.Set(HeaderRelaySignature, hex.EncodeToString(forgedSig))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || wrongTaskTracker.readPast.Load() {
		t.Fatalf("expected 403 Forbidden before reading ciphertext on mismatched TaskID, got code=%d readPast=%v",
			rec.Code, wrongTaskTracker.readPast.Load())
	}

	// 4. Duplicate push + byte-cap eviction MUST maintain exact StoredBytes accounting (never double-subtract)!
	for rep := 0; rep < 3; rep++ {
		if _, _, err := srv.IngestAndVerifyEnvelope(task1, env1, nil); err != nil {
			t.Fatalf("duplicate ingest rep=%d: %v", rep, err)
		}
		if srv.StoredBytes() != wantSeg1Bytes {
			t.Fatalf("duplicate ingest rep=%d corrupted StoredBytes: got %d want %d", rep, srv.StoredBytes(), wantSeg1Bytes)
		}
	}
	if _, _, err := srv.IngestAndVerifyEnvelope(rightTask2, env2, nil); err != nil {
		t.Fatalf("ingest seg2: %v", err)
	}
	wantTotal := wantSeg1Bytes + uint64(len(env2.Ciphertext))
	if srv.StoredBytes() != wantTotal {
		t.Fatalf("StoredBytes after seg2 = %d, want %d", srv.StoredBytes(), wantTotal)
	}
}
