package openingda

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	HeaderRelayChainID   = "X-TrueOpen-Chain-Id"
	HeaderRelayTaskID    = "X-TrueOpen-Task-Id"
	HeaderRelayPubKey    = "X-TrueOpen-Peer-Pubkey"
	HeaderRelaySignature = "X-TrueOpen-Peer-Signature"

	MaxOpeningEnvelopeBytes          = 512 << 20 // 512 MiB upper safety cap
	EnvelopeHeaderWireBytes          = 437
	DefaultMaxStoredRelayRecords     = 256
	DefaultMaxStoredRelayBytes       = 512 << 20
	DefaultMaxPendingAuthorizations  = 4096
	DefaultMaxConcurrentOpeningPush  = 4
)

type pendingSegmentAuth struct {
	TaskID       [32]byte
	AllowedPeers [][]byte
}

// StoredRelayRecord holds one verified KeyCommittingOpeningEnvelope and its authorized H+2 peer pubkeys.
type StoredRelayRecord struct {
	ChainID       string
	TaskID        [32]byte
	Envelope      dispatch.KeyCommittingOpeningEnvelope
	AllowedPeers  [][]byte // 33-byte compressed secp256k1 pubkeys ({Worker, P1, P2, V1, V2, V3})
}

// DecryptionFaultError wraps a 96-byte Chaum-Pedersen DLEQ fault proof generated when a malicious
// Worker feeds an invalid HPKE wrap or corrupted KC_tag to a Prover or Panel Verifier.
type DecryptionFaultError struct {
	PartyIndex int
	DLEQProof  [dispatch.DLEQFaultProofWireSize]byte
	Cause      error
}

func (e *DecryptionFaultError) Error() string {
	return fmt.Sprintf("openingda: party %d objective decryption fault (96B DLEQ proof generated): %v", e.PartyIndex, e.Cause)
}

func relayPullSigningDigest(chainID string, taskID, segDigest [32]byte, offset, limit uint64, peerPub []byte) [32]byte {
	return dispatch.HashFields(
		DomainOpeningRelayPullAuthV1,
		[]byte(chainID),
		taskID[:],
		segDigest[:],
		dispatch.Uint64(offset),
		dispatch.Uint64(limit),
		peerPub,
	)
}

func openingPushSigningDigest(chainID string, taskID, segDigest, ctHash, kcTag [32]byte, senderPub []byte) [32]byte {
	return dispatch.HashFields(
		DomainOpeningPushAuthV1,
		[]byte(chainID),
		taskID[:],
		segDigest[:],
		ctHash[:],
		kcTag[:],
		senderPub,
	)
}

func isAllowedPeer(peerPub []byte, allowlist [][]byte) bool {
	if len(peerPub) != 33 {
		return false
	}
	for _, allowed := range allowlist {
		if bytes.Equal(peerPub, allowed) {
			return true
		}
	}
	return false
}

// RelayCustodyServer serves authenticated Worker pushes (producing PanelCustodyVote or ProverCustodyAck)
// and authenticated peer-to-peer ranged chunk pulls for {P1, P2, V1, V2, V3} relay_peers.
type RelayCustodyServer struct {
	ChainID string
	// PartyIndex in [0..4]: 0=P1, 1=P2, 2=V1, 3=V2, 4=V3.
	PartyIndex int
	PrivKey    *secp256k1.PrivateKey
	// CheckOpeningOnly is an optional <0.5s pure-CPU opening syntax/Merkle check hook.
	CheckOpeningOnly func(segmentDigest [32]byte, plaintext []byte) error
	// MaxStoredRecords and MaxStoredBytes bound stored-ciphertext custody memory usage (0 uses safe defaults).
	MaxStoredRecords         int
	MaxStoredBytes           uint64
	MaxPendingAuthorizations int
	MaxConcurrentPushes      int

	mu          sync.RWMutex
	records     map[[32]byte]*StoredRelayRecord
	fifo        [][32]byte
	storedBytes uint64
	pendingAuth map[[32]byte]pendingSegmentAuth
	pendingFIFO [][32]byte

	pushSemOnce sync.Once
	pushSem     chan struct{}
}

// NewRelayCustodyServer constructs an H+2 party custody & relay_peers HTTP handler.
func NewRelayCustodyServer(chainID string, partyIndex int, privKey *secp256k1.PrivateKey) (*RelayCustodyServer, error) {
	if chainID == "" || privKey == nil || partyIndex < 0 || partyIndex >= dispatch.FivePartyCount {
		return nil, fmt.Errorf("openingda: invalid RelayCustodyServer parameters")
	}
	return &RelayCustodyServer{
		ChainID:                  chainID,
		PartyIndex:               partyIndex,
		PrivKey:                  privKey,
		MaxStoredRecords:         DefaultMaxStoredRelayRecords,
		MaxStoredBytes:           DefaultMaxStoredRelayBytes,
		MaxPendingAuthorizations: DefaultMaxPendingAuthorizations,
		MaxConcurrentPushes:      DefaultMaxConcurrentOpeningPush,
		records:                  make(map[[32]byte]*StoredRelayRecord),
		pendingAuth:              make(map[[32]byte]pendingSegmentAuth),
	}, nil
}

func (s *RelayCustodyServer) maxPendingAuthLimit() int {
	if s.MaxPendingAuthorizations > 0 {
		return s.MaxPendingAuthorizations
	}
	return DefaultMaxPendingAuthorizations
}

func (s *RelayCustodyServer) acquirePushSlot(ctx context.Context) (func(), error) {
	s.pushSemOnce.Do(func() {
		n := s.MaxConcurrentPushes
		if n <= 0 {
			n = DefaultMaxConcurrentOpeningPush
		}
		s.pushSem = make(chan struct{}, n)
	})
	select {
	case s.pushSem <- struct{}{}:
		return func() { <-s.pushSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *RelayCustodyServer) maxRecordsLimit() int {
	if s.MaxStoredRecords > 0 {
		return s.MaxStoredRecords
	}
	return DefaultMaxStoredRelayRecords
}

func (s *RelayCustodyServer) maxBytesLimit() uint64 {
	if s.MaxStoredBytes > 0 {
		return s.MaxStoredBytes
	}
	return DefaultMaxStoredRelayBytes
}

func (s *RelayCustodyServer) evictOldestExcludingLocked(exclude *[32]byte) bool {
	for i := 0; i < len(s.fifo); i++ {
		cand := s.fifo[i]
		if exclude != nil && cand == *exclude {
			continue
		}
		s.fifo = append(s.fifo[:i], s.fifo[i+1:]...)
		rec, ok := s.records[cand]
		if !ok {
			i--
			continue
		}
		ctLen := uint64(len(rec.Envelope.Ciphertext))
		segmentring.Zeroize(rec.Envelope.Ciphertext)
		rec.Envelope.Ciphertext = nil
		if s.storedBytes >= ctLen {
			s.storedBytes -= ctLen
		} else {
			s.storedBytes = 0
		}
		delete(s.records, cand)
		return true
	}
	return false
}

func (s *RelayCustodyServer) enforceStoreCapacityLocked(incomingBytes uint64, exclude *[32]byte) {
	maxRecs := s.maxRecordsLimit()
	maxBytes := s.maxBytesLimit()
	for len(s.records) > maxRecs || (len(s.records) > 0 && s.storedBytes > maxBytes) || (incomingBytes > 0 && len(s.records) > 0 && s.storedBytes+incomingBytes > maxBytes) {
		if !s.evictOldestExcludingLocked(exclude) {
			break
		}
	}
}

// StoredRecordCount returns the current number of stored-ciphertext custody records held in memory.
func (s *RelayCustodyServer) StoredRecordCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// StoredBytes returns the total stored ciphertext bytes currently accounted in memory.
func (s *RelayCustodyServer) StoredBytes() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.storedBytes
}

// PendingAuthCount returns the number of pre-authorized segments awaiting ciphertext custody push.
func (s *RelayCustodyServer) PendingAuthCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pendingAuth)
}

// AuthorizeSegmentPeers pre-registers the H+2 VRF-selected 5-party pubkeys (plus optional Worker pubkey)
// permitted to push or pull chunks for segDigest in a dedicated pending-authorization map isolated from
// the stored-ciphertext custody quota (R2-CX-08).
func (s *RelayCustodyServer) AuthorizeSegmentPeers(taskID, segDigest [32]byte, fivePartyPubs [dispatch.FivePartyCount][]byte, workerPub []byte) {
	peers := make([][]byte, 0, dispatch.FivePartyCount+1)
	for i := 0; i < dispatch.FivePartyCount; i++ {
		if len(fivePartyPubs[i]) == 33 {
			peers = append(peers, append([]byte(nil), fivePartyPubs[i]...))
		}
	}
	if len(workerPub) == 33 {
		peers = append(peers, append([]byte(nil), workerPub...))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingAuth == nil {
		s.pendingAuth = make(map[[32]byte]pendingSegmentAuth)
	}
	if rec, exists := s.records[segDigest]; exists {
		rec.TaskID = taskID
		rec.AllowedPeers = peers
		delete(s.pendingAuth, segDigest)
		return
	}
	_, alreadyPending := s.pendingAuth[segDigest]
	s.pendingAuth[segDigest] = pendingSegmentAuth{
		TaskID:       taskID,
		AllowedPeers: peers,
	}
	if !alreadyPending {
		s.pendingFIFO = append(s.pendingFIFO, segDigest)
	}
	maxPending := s.maxPendingAuthLimit()
	for len(s.pendingAuth) > maxPending && len(s.pendingFIFO) > 0 {
		oldest := s.pendingFIFO[0]
		s.pendingFIFO = s.pendingFIFO[1:]
		delete(s.pendingAuth, oldest)
	}
}

// IngestAndVerifyEnvelope validates KC_tag & deterministic HPKE decryption for s.PartyIndex,
// caches the verified envelope for relay_peers chunk serving, and produces either a staked
// PanelCustodyVote (for V1..V3) or ProverCustodyAck (for P1..P2).
// If decryption fails due to a dishonest Worker HPKE wrap, generates a 96B Chaum-Pedersen DLEQ fault proof.
func (s *RelayCustodyServer) IngestAndVerifyEnvelope(
	taskID [32]byte,
	env dispatch.KeyCommittingOpeningEnvelope,
	allowedPeers [][]byte,
) (*dispatch.PanelCustodyVote, *dispatch.ProverCustodyAck, error) {
	if sha256.Sum256(env.Ciphertext) != env.CiphertextSHA256 {
		return nil, nil, ErrEnvelopeTampered
	}

	pt, cek, openErr := dispatch.OpenKeyCommittingOpening(env, s.PartyIndex, s.PrivKey)
	defer segmentring.Zeroize(cek[:])
	if openErr != nil {
		segmentring.Zeroize(pt)
		dleqProof, pErr := dispatch.ProveDLEQDecryptionFault(env, s.PartyIndex, s.PrivKey)
		if pErr == nil {
			return nil, nil, &DecryptionFaultError{
				PartyIndex: s.PartyIndex,
				DLEQProof:  dleqProof,
				Cause:      openErr,
			}
		}
		return nil, nil, fmt.Errorf("openingda: open key-committing envelope failed: %w", openErr)
	}
	defer segmentring.Zeroize(pt)

	if s.CheckOpeningOnly != nil {
		if err := s.CheckOpeningOnly(env.SegmentDigest, pt); err != nil {
			return nil, nil, fmt.Errorf("openingda: malformed opening payload: %w", err)
		}
	}

	// Verify taskID against any pre-authorized or already-stored TaskID before mutating custody state (R2-CX-08).
	var zeroTask [32]byte
	s.mu.RLock()
	if rec, exists := s.records[env.SegmentDigest]; exists && rec.TaskID != zeroTask && rec.TaskID != taskID {
		s.mu.RUnlock()
		return nil, nil, fmt.Errorf("openingda: task_id mismatch for segment %x (got %x, authorized %x)", env.SegmentDigest, taskID, rec.TaskID)
	}
	if pend, ok := s.pendingAuth[env.SegmentDigest]; ok && pend.TaskID != zeroTask && pend.TaskID != taskID {
		s.mu.RUnlock()
		return nil, nil, fmt.Errorf("openingda: task_id mismatch for segment %x (got %x, authorized %x)", env.SegmentDigest, taskID, pend.TaskID)
	}
	s.mu.RUnlock()

	// Store verified ciphertext + header for authenticated relay_peers chunk pulls.
	envCopy := env
	envCopy.Ciphertext = make([]byte, len(env.Ciphertext))
	copy(envCopy.Ciphertext, env.Ciphertext)

	s.mu.Lock()
	if rec, exists := s.records[env.SegmentDigest]; exists && rec.TaskID != zeroTask && rec.TaskID != taskID {
		s.mu.Unlock()
		segmentring.Zeroize(envCopy.Ciphertext)
		return nil, nil, fmt.Errorf("openingda: task_id mismatch for segment %x", env.SegmentDigest)
	}
	if pend, ok := s.pendingAuth[env.SegmentDigest]; ok {
		if pend.TaskID != zeroTask && pend.TaskID != taskID {
			s.mu.Unlock()
			segmentring.Zeroize(envCopy.Ciphertext)
			return nil, nil, fmt.Errorf("openingda: task_id mismatch for segment %x", env.SegmentDigest)
		}
		if len(allowedPeers) == 0 {
			allowedPeers = pend.AllowedPeers
		}
		delete(s.pendingAuth, env.SegmentDigest)
	}

	newBytes := uint64(len(envCopy.Ciphertext))
	segKey := env.SegmentDigest
	rec, exists := s.records[segKey]
	if exists {
		prevLen := uint64(len(rec.Envelope.Ciphertext))
		if s.storedBytes >= prevLen {
			s.storedBytes -= prevLen
		} else {
			s.storedBytes = 0
		}
		segmentring.Zeroize(rec.Envelope.Ciphertext)
		// Nil out Ciphertext immediately so any subsequent capacity eviction cannot double-subtract prevLen (R2-CX-08)!
		rec.Envelope.Ciphertext = nil
	}
	s.enforceStoreCapacityLocked(newBytes, &segKey)
	rec, exists = s.records[segKey]
	if !exists {
		s.records[segKey] = &StoredRelayRecord{
			ChainID:      s.ChainID,
			TaskID:       taskID,
			Envelope:     envCopy,
			AllowedPeers: allowedPeers,
		}
		s.fifo = append(s.fifo, segKey)
	} else {
		rec.TaskID = taskID
		rec.Envelope = envCopy
		if len(allowedPeers) > 0 && len(rec.AllowedPeers) == 0 {
			rec.AllowedPeers = allowedPeers
		}
	}
	s.storedBytes += newBytes
	s.enforceStoreCapacityLocked(0, nil)
	s.mu.Unlock()

	if s.PartyIndex >= dispatch.PartyIndexVerifier1 {
		vIdx := uint8(s.PartyIndex - dispatch.PartyIndexVerifier1)
		receipt := dispatch.OpeningDAReceipt{
			ChainID:          s.ChainID,
			TaskID:           taskID,
			SegmentDigest:    env.SegmentDigest,
			CiphertextSHA256: env.CiphertextSHA256,
			KCTag:            env.KCTag,
		}
		sig := dispatch.SignDigest(s.PrivKey, receipt.Digest())
		return &dispatch.PanelCustodyVote{
			VerifierIndex: vIdx,
			Signature:     sig,
		}, nil, nil
	}

	ack := dispatch.ProverCustodyAck{
		ChainID:          s.ChainID,
		TaskID:           taskID,
		SegmentDigest:    env.SegmentDigest,
		CiphertextSHA256: env.CiphertextSHA256,
		KCTag:            env.KCTag,
		IsBackupProver:   s.PartyIndex == dispatch.PartyIndexBackupProv,
	}
	ack.ProverSig = dispatch.SignDigest(s.PrivKey, ack.Digest())
	return nil, &ack, nil
}

type custodyPushResp struct {
	VerifierIndex  uint8  `json:"verifier_index,omitempty"`
	SignatureHex   string `json:"signature_hex,omitempty"`
	IsBackupProver bool   `json:"is_backup_prover,omitempty"`
	DLEQFaultHex   string `json:"dleq_fault_hex,omitempty"`
	Error          string `json:"error,omitempty"`
}

// Handler returns an http.Handler serving:
//   - POST /v1/openingda/push
//   - GET  /v1/openingda/meta/{segment_digest_hex}
//   - GET  /v1/openingda/chunk/{segment_digest_hex}?offset=<u64>&limit=<u64>
func (s *RelayCustodyServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/openingda/push", s.handlePush)
	mux.HandleFunc("/v1/openingda/meta/", s.handleMeta)
	mux.HandleFunc("/v1/openingda/chunk/", s.handleChunk)
	return mux
}

func (s *RelayCustodyServer) handlePush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if chainHdr := strings.TrimSpace(r.Header.Get(HeaderRelayChainID)); chainHdr != "" && chainHdr != s.ChainID {
		http.Error(w, "chain_id mismatch", http.StatusForbidden)
		return
	}
	taskHex := strings.TrimSpace(r.Header.Get(HeaderRelayTaskID))
	pubHex := strings.TrimSpace(r.Header.Get(HeaderRelayPubKey))
	sigHex := strings.TrimSpace(r.Header.Get(HeaderRelaySignature))
	taskRaw, err1 := hex.DecodeString(taskHex)
	senderPub, err2 := hex.DecodeString(pubHex)
	senderSig, err3 := hex.DecodeString(sigHex)
	if err1 != nil || len(taskRaw) != 32 || err2 != nil || len(senderPub) != 33 || err3 != nil || len(senderSig) != 64 {
		http.Error(w, "invalid auth headers", http.StatusUnauthorized)
		return
	}
	var taskID [32]byte
	copy(taskID[:], taskRaw)

	// Enforce strict MaxBytesReader BEFORE reading anything from the network stream (C-S3).
	maxWireTotal := int64(s.maxBytesLimit()) + EnvelopeHeaderWireBytes
	if maxWireTotal > int64(MaxOpeningEnvelopeBytes)+EnvelopeHeaderWireBytes {
		maxWireTotal = int64(MaxOpeningEnvelopeBytes) + EnvelopeHeaderWireBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWireTotal)

	// Read ONLY the fixed 437-byte header first so we authenticate the sender and verify the
	// cryptographic signature BEFORE allocating or reading any ciphertext bytes into RAM (C-S3)!
	var hdrBuf [EnvelopeHeaderWireBytes]byte
	if _, err := io.ReadFull(r.Body, hdrBuf[:]); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "envelope exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid envelope header", http.StatusBadRequest)
		return
	}
	env, ctLen, err := UnmarshalEnvelopeHeader(hdrBuf[:])
	if err != nil {
		http.Error(w, "malformed envelope framing", http.StatusBadRequest)
		return
	}
	maxAllowedCT := s.maxBytesLimit()
	if maxAllowedCT > MaxOpeningEnvelopeBytes {
		maxAllowedCT = MaxOpeningEnvelopeBytes
	}
	if ctLen > maxAllowedCT {
		http.Error(w, "envelope ciphertext exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
		return
	}

	var zeroTask [32]byte
	s.mu.RLock()
	var allowed [][]byte
	var authorizedTaskID [32]byte
	if rec := s.records[env.SegmentDigest]; rec != nil {
		allowed = rec.AllowedPeers
		authorizedTaskID = rec.TaskID
	} else if pend, ok := s.pendingAuth[env.SegmentDigest]; ok {
		allowed = pend.AllowedPeers
		authorizedTaskID = pend.TaskID
	}
	s.mu.RUnlock()

	if len(allowed) == 0 || !isAllowedPeer(senderPub, allowed) {
		http.Error(w, "unauthorized sender", http.StatusForbidden)
		return
	}
	if authorizedTaskID != zeroTask && taskID != authorizedTaskID {
		http.Error(w, "task_id mismatch", http.StatusForbidden)
		return
	}
	pushDig := openingPushSigningDigest(s.ChainID, taskID, env.SegmentDigest, env.CiphertextSHA256, env.KCTag, senderPub)
	if err := dispatch.VerifyDigestSignature(senderPub, pushDig[:], senderSig); err != nil {
		http.Error(w, "bad sender signature", http.StatusForbidden)
		return
	}

	releasePushSlot, slotErr := s.acquirePushSlot(r.Context())
	if slotErr != nil {
		http.Error(w, "push canceled while waiting for concurrency slot", http.StatusServiceUnavailable)
		return
	}
	defer releasePushSlot()

	// Sender is authenticated and signature verified! Now read exact ctLen under strict MaxBytesReader.
	ctReader := http.MaxBytesReader(w, r.Body, int64(ctLen))
	ctBody, err := io.ReadAll(ctReader)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "envelope body exceeds declared ciphertext length", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "read envelope body failed", http.StatusBadRequest)
		return
	}
	if uint64(len(ctBody)) != ctLen {
		http.Error(w, "truncated envelope body", http.StatusBadRequest)
		return
	}
	env.Ciphertext = ctBody

	vote, ack, err := s.IngestAndVerifyEnvelope(taskID, env, allowed)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var df *DecryptionFaultError
		if errors.As(err, &df) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(custodyPushResp{
				DLEQFaultHex: hex.EncodeToString(df.DLEQProof[:]),
				Error:        df.Error(),
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(custodyPushResp{Error: err.Error()})
		return
	}
	if vote != nil {
		_ = json.NewEncoder(w).Encode(custodyPushResp{
			VerifierIndex: vote.VerifierIndex,
			SignatureHex:  hex.EncodeToString(vote.Signature),
		})
		return
	}
	_ = json.NewEncoder(w).Encode(custodyPushResp{
		IsBackupProver: ack.IsBackupProver,
		SignatureHex:   hex.EncodeToString(ack.ProverSig),
	})
}

func (s *RelayCustodyServer) authenticateRelayPull(r *http.Request, segDigest [32]byte, offset, limit uint64) (*StoredRelayRecord, int, string) {
	s.mu.RLock()
	rec, ok := s.records[segDigest]
	s.mu.RUnlock()
	if !ok || len(rec.Envelope.Ciphertext) == 0 {
		return nil, http.StatusNotFound, "envelope not in custody"
	}
	pubHex := r.Header.Get(HeaderRelayPubKey)
	sigHex := r.Header.Get(HeaderRelaySignature)
	peerPub, err1 := hex.DecodeString(pubHex)
	peerSig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || len(peerPub) != 33 || err2 != nil || len(peerSig) != 64 {
		return nil, http.StatusForbidden, "missing peer credentials"
	}
	if !isAllowedPeer(peerPub, rec.AllowedPeers) {
		return nil, http.StatusForbidden, "peer not in authorized H+2 party set"
	}
	dig := relayPullSigningDigest(s.ChainID, rec.TaskID, segDigest, offset, limit, peerPub)
	if err := dispatch.VerifyDigestSignature(peerPub, dig[:], peerSig); err != nil {
		return nil, http.StatusForbidden, "invalid peer signature"
	}
	return rec, http.StatusOK, ""
}

func (s *RelayCustodyServer) handleMeta(w http.ResponseWriter, r *http.Request) {
	segHex := strings.TrimPrefix(r.URL.Path, "/v1/openingda/meta/")
	segRaw, err := hex.DecodeString(segHex)
	if err != nil || len(segRaw) != 32 {
		http.Error(w, "bad segment digest", http.StatusBadRequest)
		return
	}
	var segDigest [32]byte
	copy(segDigest[:], segRaw)

	rec, code, msg := s.authenticateRelayPull(r, segDigest, 0, 0)
	if code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(MarshalEnvelopeHeader(rec.Envelope))
}

func (s *RelayCustodyServer) handleChunk(w http.ResponseWriter, r *http.Request) {
	segHex := strings.TrimPrefix(r.URL.Path, "/v1/openingda/chunk/")
	segRaw, err := hex.DecodeString(segHex)
	if err != nil || len(segRaw) != 32 {
		http.Error(w, "bad segment digest", http.StatusBadRequest)
		return
	}
	var segDigest [32]byte
	copy(segDigest[:], segRaw)

	offset, err1 := strconv.ParseUint(r.URL.Query().Get("offset"), 10, 64)
	limit, err2 := strconv.ParseUint(r.URL.Query().Get("limit"), 10, 64)
	if err1 != nil || err2 != nil || limit == 0 {
		http.Error(w, "invalid offset/limit", http.StatusBadRequest)
		return
	}

	rec, code, msg := s.authenticateRelayPull(r, segDigest, offset, limit)
	if code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	ct := rec.Envelope.Ciphertext
	if offset >= uint64(len(ct)) {
		http.Error(w, "offset past EOF", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	end := offset + limit
	if end > uint64(len(ct)) {
		end = uint64(len(ct))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(ct[offset:end])
}

// HTTPOpeningTransport implements PanelPushTarget, ProverPushTarget, and authenticated
// relay_peers ranged chunk pulling over HTTP.
type HTTPOpeningTransport struct {
	Client          *http.Client
	SenderPrivKey   *secp256k1.PrivateKey
	PanelEndpoints  [3]string
	ProverEndpoints [2]string
	ChunkBytes      uint64
}

func (t *HTTPOpeningTransport) httpClient() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return http.DefaultClient
}

func (t *HTTPOpeningTransport) pushEnvelope(ctx context.Context, endpoint, chainID string, taskID [32]byte, env dispatch.KeyCommittingOpeningEnvelope) (custodyPushResp, error) {
	var out custodyPushResp
	if endpoint == "" {
		return out, fmt.Errorf("openingda: empty endpoint")
	}
	hdr := MarshalEnvelopeHeader(env)
	payload := make([]byte, len(hdr)+len(env.Ciphertext))
	copy(payload, hdr)
	copy(payload[len(hdr):], env.Ciphertext)

	senderPub := t.SenderPrivKey.PubKey().SerializeCompressed()
	dig := openingPushSigningDigest(chainID, taskID, env.SegmentDigest, env.CiphertextSHA256, env.KCTag, senderPub)
	sig := dispatch.SignDigest(t.SenderPrivKey, dig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/v1/openingda/push", bytes.NewReader(payload))
	if err != nil {
		return out, err
	}
	req.Header.Set(HeaderRelayChainID, chainID)
	req.Header.Set(HeaderRelayTaskID, hex.EncodeToString(taskID[:]))
	req.Header.Set(HeaderRelayPubKey, hex.EncodeToString(senderPub))
	req.Header.Set(HeaderRelaySignature, hex.EncodeToString(sig))

	resp, err := t.httpClient().Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		if out.DLEQFaultHex != "" {
			rawProof, _ := hex.DecodeString(out.DLEQFaultHex)
			var proof [dispatch.DLEQFaultProofWireSize]byte
			copy(proof[:], rawProof)
			return out, &DecryptionFaultError{DLEQProof: proof, Cause: errors.New(out.Error)}
		}
		return out, fmt.Errorf("openingda: push %s status %d: %s", endpoint, resp.StatusCode, out.Error)
	}
	return out, nil
}

// PushToPanelVerifier pushes env to Panel Verifier verifierIdx in {0,1,2}.
func (t *HTTPOpeningTransport) PushToPanelVerifier(ctx context.Context, verifierIdx uint8, chainID string, taskID [32]byte, env dispatch.KeyCommittingOpeningEnvelope) (dispatch.PanelCustodyVote, error) {
	if verifierIdx >= 3 {
		return dispatch.PanelCustodyVote{}, fmt.Errorf("invalid verifier index %d", verifierIdx)
	}
	resp, err := t.pushEnvelope(ctx, t.PanelEndpoints[verifierIdx], chainID, taskID, env)
	if err != nil {
		return dispatch.PanelCustodyVote{}, err
	}
	sig, err := hex.DecodeString(resp.SignatureHex)
	if err != nil {
		return dispatch.PanelCustodyVote{}, err
	}
	return dispatch.PanelCustodyVote{
		VerifierIndex: resp.VerifierIndex,
		Signature:     sig,
	}, nil
}

// PushToProver pushes env to Primary (isBackup=false) or Backup (isBackup=true) Prover.
func (t *HTTPOpeningTransport) PushToProver(ctx context.Context, isBackup bool, chainID string, taskID [32]byte, env dispatch.KeyCommittingOpeningEnvelope) (dispatch.ProverCustodyAck, error) {
	idx := 0
	if isBackup {
		idx = 1
	}
	resp, err := t.pushEnvelope(ctx, t.ProverEndpoints[idx], chainID, taskID, env)
	if err != nil {
		return dispatch.ProverCustodyAck{}, err
	}
	sig, err := hex.DecodeString(resp.SignatureHex)
	if err != nil {
		return dispatch.ProverCustodyAck{}, err
	}
	return dispatch.ProverCustodyAck{
		ChainID:          chainID,
		TaskID:           taskID,
		SegmentDigest:    env.SegmentDigest,
		CiphertextSHA256: env.CiphertextSHA256,
		KCTag:            env.KCTag,
		IsBackupProver:   resp.IsBackupProver,
		ProverSig:        sig,
	}, nil
}

// PullEnvelopeFromRelayPeers pulls a KeyCommittingOpeningEnvelope in authenticated ranged chunks
// across relayPeerEndpoints (e.g. staked {V1, V2, V3} peers after Worker goes offline),
// verifies CiphertextSHA256, and decrypts/authenticates via OpenKeyCommittingOpening.
func PullEnvelopeFromRelayPeers(
	ctx context.Context,
	client *http.Client,
	relayPeerEndpoints []string,
	chainID string,
	taskID [32]byte,
	segDigest [32]byte,
	partyIdx int,
	partyPriv *secp256k1.PrivateKey,
	chunkBytes uint64,
) (dispatch.KeyCommittingOpeningEnvelope, []byte, dispatch.ProverCustodyAck, error) {
	var emptyEnv dispatch.KeyCommittingOpeningEnvelope
	var emptyAck dispatch.ProverCustodyAck
	if len(relayPeerEndpoints) == 0 || partyPriv == nil {
		return emptyEnv, nil, emptyAck, fmt.Errorf("openingda: relayPeerEndpoints and partyPriv are required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	if chunkBytes == 0 {
		chunkBytes = DefaultRelayChunkBytes
	}
	peerPub := partyPriv.PubKey().SerializeCompressed()
	segHex := hex.EncodeToString(segDigest[:])

	// 1. Fetch 437-byte envelope metadata from the first responsive relay peer.
	var env dispatch.KeyCommittingOpeningEnvelope
	var ctLen uint64
	metaFetched := false
	var lastErr error

	metaDig := relayPullSigningDigest(chainID, taskID, segDigest, 0, 0, peerPub)
	metaSig := dispatch.SignDigest(partyPriv, metaDig)

	for _, ep := range relayPeerEndpoints {
		if ep == "" {
			continue
		}
		url := strings.TrimRight(ep, "/") + "/v1/openingda/meta/" + segHex
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set(HeaderRelayPubKey, hex.EncodeToString(peerPub))
		req.Header.Set(HeaderRelaySignature, hex.EncodeToString(metaSig))
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || rErr != nil {
			lastErr = fmt.Errorf("relay meta %s status %d", ep, resp.StatusCode)
			continue
		}
		parsed, length, uErr := UnmarshalEnvelopeHeader(raw)
		if uErr != nil || parsed.SegmentDigest != segDigest || length > MaxOpeningEnvelopeBytes {
			lastErr = fmt.Errorf("relay meta %s invalid header: %v", ep, uErr)
			continue
		}
		env = parsed
		ctLen = length
		metaFetched = true
		break
	}
	if !metaFetched {
		return emptyEnv, nil, emptyAck, fmt.Errorf("openingda: failed to pull envelope header from relay_peers: %w", lastErr)
	}

	// 2. Pull ranged ciphertext chunks with per-chunk failover across relayPeerEndpoints.
	ctBuf := make([]byte, ctLen)
	var offset uint64
	for offset < ctLen {
		want := chunkBytes
		if ctLen-offset < want {
			want = ctLen - offset
		}
		chunkDig := relayPullSigningDigest(chainID, taskID, segDigest, offset, want, peerPub)
		chunkSig := dispatch.SignDigest(partyPriv, chunkDig)

		chunkOK := false
		for _, ep := range relayPeerEndpoints {
			if ep == "" {
				continue
			}
			url := fmt.Sprintf("%s/v1/openingda/chunk/%s?offset=%d&limit=%d", strings.TrimRight(ep, "/"), segHex, offset, want)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				lastErr = err
				continue
			}
			req.Header.Set(HeaderRelayPubKey, hex.EncodeToString(peerPub))
			req.Header.Set(HeaderRelaySignature, hex.EncodeToString(chunkSig))
			resp, err := client.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			part, rErr := io.ReadAll(io.LimitReader(resp.Body, int64(want)+1))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || rErr != nil || uint64(len(part)) != want {
				lastErr = fmt.Errorf("relay chunk %s [%d+%d] status %d", ep, offset, want, resp.StatusCode)
				continue
			}
			copy(ctBuf[offset:offset+want], part)
			chunkOK = true
			break
		}
		if !chunkOK {
			return emptyEnv, nil, emptyAck, fmt.Errorf("openingda: failed chunk pull at offset %d: %w", offset, lastErr)
		}
		offset += want
	}

	if sha256.Sum256(ctBuf) != env.CiphertextSHA256 {
		return emptyEnv, nil, emptyAck, ErrEnvelopeTampered
	}
	env.Ciphertext = ctBuf

	pt, cek, openErr := dispatch.OpenKeyCommittingOpening(env, partyIdx, partyPriv)
	defer segmentring.Zeroize(cek[:])
	if openErr != nil {
		dleqProof, pErr := dispatch.ProveDLEQDecryptionFault(env, partyIdx, partyPriv)
		if pErr == nil {
			return env, nil, emptyAck, &DecryptionFaultError{
				PartyIndex: partyIdx,
				DLEQProof:  dleqProof,
				Cause:      openErr,
			}
		}
		return env, nil, emptyAck, openErr
	}

	var ack dispatch.ProverCustodyAck
	if partyIdx == dispatch.PartyIndexPrimaryProv || partyIdx == dispatch.PartyIndexBackupProv {
		ack = dispatch.ProverCustodyAck{
			ChainID:          chainID,
			TaskID:           taskID,
			SegmentDigest:    segDigest,
			CiphertextSHA256: env.CiphertextSHA256,
			KCTag:            env.KCTag,
			IsBackupProver:   partyIdx == dispatch.PartyIndexBackupProv,
		}
		ack.ProverSig = dispatch.SignDigest(partyPriv, ack.Digest())
	}
	return env, pt, ack, nil
}
