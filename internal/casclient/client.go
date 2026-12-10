package casclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/chacha20poly1305"
)

// MediaCAS content-addressed object kinds (`cas/<kind>/<sha256>`).
type ObjectKind string

const (
	KindLoRA     ObjectKind = "lora"
	KindVoice    ObjectKind = "voice"
	KindImage    ObjectKind = "image"
	KindVideo    ObjectKind = "video"
	KindAudioIn  ObjectKind = "audio-in"
	KindAudioOut ObjectKind = "audio-out"
	KindRef      ObjectKind = "ref"

	DomainMediaCASWorkerAuthV1 = "TRUEOPEN_MEDIACAS_WORKER_AUTH_V1"
	DomainMediaCASPanelAuthV1  = "TRUEOPEN_MEDIACAS_PANEL_AUTH_V1"
	DomainMediaCASAEADAD       = "TRUEOPEN_MEDIACAS_PRIVATE_AD_V1"

	HeaderCASAuthRole        = "X-TrueOpen-Cas-Role"
	HeaderCASChainID         = "X-TrueOpen-Cas-Chain-Id"
	HeaderCASTaskID          = "X-TrueOpen-Cas-Task-Id"
	HeaderCASTicketDigest    = "X-TrueOpen-Cas-Ticket-Digest"
	HeaderCASPanelRound      = "X-TrueOpen-Cas-Panel-Round"
	HeaderCASVerifierIdx     = "X-TrueOpen-Cas-Verifier-Index"
	HeaderCASTimestampUnixMs = "X-TrueOpen-Cas-Timestamp-Ms"
	HeaderCASPubKey          = "X-TrueOpen-Cas-Pubkey"
	HeaderCASSignature       = "X-TrueOpen-Cas-Signature"

	RoleWinnerWorker  = "winner_worker"
	RolePanelVerifier = "panel_verifier"

	// DefaultMaxLoRABytes bounds private user LoRA downloads (ADR-0047 §1.2: 384 MiB LoRA, capped at 512 MiB).
	DefaultMaxLoRABytes uint64 = 512 << 20
	// DefaultMaxVoicePromptBytes bounds encrypted voice_prompt downloads (16 MiB cap).
	DefaultMaxVoicePromptBytes uint64 = 16 << 20
)

var (
	ErrSecretAlreadyErased = errors.New("casclient: voice_prompt / private secret buffer already zeroized")
	ErrCASHashMismatch     = errors.New("casclient: downloaded payload SHA-256 does not match content address")
	ErrCASUnauthorized     = errors.New("casclient: unauthorized access to private LoRA or voice_prompt")
	ErrCASFetchFailed      = errors.New("casclient: all P2P neighbors and Regional MediaCAS endpoints failed")
)

// AuthCredential carries either a WinnerWorker ticket authorization (PreDispatchTicket / DispatchTicket)
// or an active 3-Verifier Panel member authorization to read private cas/lora/<sha256> and cas/voice/<sha256>.
type AuthCredential struct {
	Role              string // RoleWinnerWorker or RolePanelVerifier
	ChainID           string
	TaskID            [32]byte
	PreDispatchTicket *dispatch.PreDispatchTicket
	DispatchTicketDig [32]byte
	PanelRound        uint32
	VerifierIndex     uint8 // 0, 1, or 2 within {V1, V2, V3}
	SignerPrivKey     *secp256k1.PrivateKey
}

func (c AuthCredential) effectiveTicketDigest() ([32]byte, error) {
	if c.PreDispatchTicket != nil {
		return c.PreDispatchTicket.Digest()
	}
	var zero [32]byte
	if c.DispatchTicketDig == zero {
		return zero, fmt.Errorf("casclient: worker credential requires PreDispatchTicket or DispatchTicketDigest")
	}
	return c.DispatchTicketDig, nil
}

func workerAuthDigest(chainID string, taskID [32]byte, kind ObjectKind, objectHash, ticketDigest [32]byte, tsMs uint64, pub []byte) [32]byte {
	return dispatch.HashFields(
		DomainMediaCASWorkerAuthV1,
		[]byte(chainID),
		taskID[:],
		[]byte(kind),
		objectHash[:],
		ticketDigest[:],
		dispatch.Uint64(tsMs),
		pub,
	)
}

func panelAuthDigest(chainID string, taskID [32]byte, panelRound uint32, verifierIdx uint8, kind ObjectKind, objectHash [32]byte, tsMs uint64, pub []byte) [32]byte {
	return dispatch.HashFields(
		DomainMediaCASPanelAuthV1,
		[]byte(chainID),
		taskID[:],
		dispatch.Uint32(panelRound),
		[]byte{verifierIdx},
		[]byte(kind),
		objectHash[:],
		dispatch.Uint64(tsMs),
		pub,
	)
}

func attachAuthHeaders(req *http.Request, cred AuthCredential, kind ObjectKind, objectHash [32]byte, now time.Time) error {
	if cred.SignerPrivKey == nil || cred.ChainID == "" {
		return fmt.Errorf("casclient: credential requires ChainID and SignerPrivKey")
	}
	pub := cred.SignerPrivKey.PubKey().SerializeCompressed()
	tsMs := uint64(now.UnixMilli())

	req.Header.Set(HeaderCASAuthRole, cred.Role)
	req.Header.Set(HeaderCASChainID, cred.ChainID)
	req.Header.Set(HeaderCASTaskID, hex.EncodeToString(cred.TaskID[:]))
	req.Header.Set(HeaderCASTimestampUnixMs, strconv.FormatUint(tsMs, 10))
	req.Header.Set(HeaderCASPubKey, hex.EncodeToString(pub))

	switch cred.Role {
	case RoleWinnerWorker:
		tDig, err := cred.effectiveTicketDigest()
		if err != nil {
			return err
		}
		dig := workerAuthDigest(cred.ChainID, cred.TaskID, kind, objectHash, tDig, tsMs, pub)
		sig := dispatch.SignDigest(cred.SignerPrivKey, dig)
		req.Header.Set(HeaderCASTicketDigest, hex.EncodeToString(tDig[:]))
		req.Header.Set(HeaderCASSignature, hex.EncodeToString(sig))
		return nil

	case RolePanelVerifier:
		if cred.VerifierIndex >= 3 {
			return fmt.Errorf("casclient: panel VerifierIndex %d outside {0,1,2}", cred.VerifierIndex)
		}
		dig := panelAuthDigest(cred.ChainID, cred.TaskID, cred.PanelRound, cred.VerifierIndex, kind, objectHash, tsMs, pub)
		sig := dispatch.SignDigest(cred.SignerPrivKey, dig)
		req.Header.Set(HeaderCASPanelRound, strconv.FormatUint(uint64(cred.PanelRound), 10))
		req.Header.Set(HeaderCASVerifierIdx, strconv.FormatUint(uint64(cred.VerifierIndex), 10))
		req.Header.Set(HeaderCASSignature, hex.EncodeToString(sig))
		return nil

	default:
		return fmt.Errorf("casclient: unsupported auth role %q", cred.Role)
	}
}

// SealPrivateCASBlob encrypts a private LoRA or biometric voice_prompt in memory under contentKey
// using ChaCha20-Poly1305 AEAD (nonce || ciphertext) and returns (encryptedBlob, blobSHA256).
// Only blobSHA256 (e.g. `voice_prompt_sha256`) appears in public TaskOrder.input!
func SealPrivateCASBlob(contentKey [32]byte, kind ObjectKind, plaintext []byte) ([]byte, [32]byte, error) {
	aead, err := chacha20poly1305.New(contentKey[:])
	if err != nil {
		return nil, [32]byte{}, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, [32]byte{}, err
	}
	ad := append([]byte(DomainMediaCASAEADAD), []byte(kind)...)
	ct := aead.Seal(nil, nonce[:], plaintext, ad)
	blob := make([]byte, chacha20poly1305.NonceSize+len(ct))
	copy(blob[:chacha20poly1305.NonceSize], nonce[:])
	copy(blob[chacha20poly1305.NonceSize:], ct)
	return blob, sha256.Sum256(blob), nil
}

func openPrivateCASBlob(contentKey [32]byte, kind ObjectKind, encryptedBlob []byte) ([]byte, error) {
	if len(encryptedBlob) < chacha20poly1305.NonceSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("casclient: encrypted CAS object too short")
	}
	aead, err := chacha20poly1305.New(contentKey[:])
	if err != nil {
		return nil, err
	}
	nonce := encryptedBlob[:chacha20poly1305.NonceSize]
	ct := encryptedBlob[chacha20poly1305.NonceSize:]
	ad := append([]byte(DomainMediaCASAEADAD), []byte(kind)...)
	return aead.Open(nil, nonce, ct, ad)
}

// EphemeralSecretBuffer holds decrypted in-memory biometric voice_prompt or private LoRA weights
// that NEVER touch disk and MUST be deterministically zeroized on task completion via Close().
type EphemeralSecretBuffer struct {
	mu       sync.RWMutex
	buf      []byte
	rawRef   []byte // test-inspectable underlying slice reference to prove 0x00 memory wipe
	closed   bool
	onErase  func()
}

// Bytes returns a read-only slice view of the in-memory secret while active, or ErrSecretAlreadyErased after Close().
func (s *EphemeralSecretBuffer) Bytes() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrSecretAlreadyErased
	}
	return s.buf, nil
}

// Close deterministically zeroizes the entire secret buffer in memory immediately upon task completion.
func (s *EphemeralSecretBuffer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	segmentring.Zeroize(s.buf)
	s.buf = nil
	cb := s.onErase
	s.onErase = nil
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

// ClientConfig configures the tiered Datacenter P2P + Regional MediaCAS client.
type ClientConfig struct {
	// P2PNeighborEndpoints are local datacenter P2P cache peers queried first for low-latency / zero-egress hits.
	P2PNeighborEndpoints []string
	// RegionalCASEndpoint is the authoritative S3/R2 MediaCAS gateway fallback.
	RegionalCASEndpoint string
	P2PHTTPClient       *http.Client
	RegionalHTTPClient  *http.Client
	MaxLoRABytes        uint64
	MaxVoicePromptBytes uint64
}

// Client fetches content-addressed MediaCAS objects (`cas/lora/<sha256>`, `cas/voice/<sha256>`)
// from datacenter P2P neighbor caches with Regional CAS fallback, enforces SHA-256 verification,
// decrypts strictly in RAM, and tracks active biometric voice_prompt zeroization.
type Client struct {
	cfg                ClientConfig
	p2pClient          *http.Client
	regionalClient     *http.Client
	activeVoicePrompts atomic.Int64
	activePrivateLoRAs atomic.Int64
	p2pHits            atomic.Uint64
	regionalFallbacks  atomic.Uint64
}

// NewClient constructs a tiered MediaCAS client.
func NewClient(cfg ClientConfig) *Client {
	if cfg.MaxLoRABytes == 0 {
		cfg.MaxLoRABytes = DefaultMaxLoRABytes
	}
	if cfg.MaxVoicePromptBytes == 0 {
		cfg.MaxVoicePromptBytes = DefaultMaxVoicePromptBytes
	}
	p2pC := cfg.P2PHTTPClient
	if p2pC == nil {
		p2pC = &http.Client{Timeout: 1500 * time.Millisecond}
	}
	regC := cfg.RegionalHTTPClient
	if regC == nil {
		regC = &http.Client{Timeout: 2 * time.Minute}
	}
	return &Client{
		cfg:            cfg,
		p2pClient:      p2pC,
		regionalClient: regC,
	}
}

// ActiveVoicePromptCount returns the number of currently un-erased voice_prompt buffers in RAM.
func (c *Client) ActiveVoicePromptCount() int64 { return c.activeVoicePrompts.Load() }

// ActivePrivateLoRACount returns the number of currently un-erased private LoRA buffers in RAM.
func (c *Client) ActivePrivateLoRACount() int64 { return c.activePrivateLoRAs.Load() }

// Metrics returns (p2pHits, regionalFallbacks).
func (c *Client) Metrics() (uint64, uint64) {
	return c.p2pHits.Load(), c.regionalFallbacks.Load()
}

// FetchVerifiedCiphertext downloads `cas/<kind>/<sha256>` trying datacenter P2P peers first
// and falling back to Regional MediaCAS, strictly verifying SHA-256 == expectedHash.
func (c *Client) FetchVerifiedCiphertext(
	ctx context.Context,
	kind ObjectKind,
	expectedHash [32]byte,
	cred AuthCredential,
	maxBytes uint64,
) ([]byte, bool, error) {
	if maxBytes == 0 {
		maxBytes = DefaultMaxLoRABytes
	}
	hashHex := hex.EncodeToString(expectedHash[:])
	relPath := fmt.Sprintf("/cas/%s/%s", kind, hashHex)

	var errs []string
	// 1. Try Datacenter P2P Neighbor Caches first.
	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		blob, err := c.fetchFromEndpoint(ctx, c.p2pClient, strings.TrimRight(ep, "/")+relPath, kind, expectedHash, cred, maxBytes)
		if err == nil {
			c.p2pHits.Add(1)
			return blob, true, nil
		}
		errs = append(errs, "p2p("+ep+"): "+err.Error())
	}

	// 2. Fallback to Regional MediaCAS Gateway.
	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		ep := strings.TrimRight(strings.TrimSpace(c.cfg.RegionalCASEndpoint), "/")
		blob, err := c.fetchFromEndpoint(ctx, c.regionalClient, ep+relPath, kind, expectedHash, cred, maxBytes)
		if err == nil {
			c.regionalFallbacks.Add(1)
			return blob, false, nil
		}
		errs = append(errs, "regional("+ep+"): "+err.Error())
	}

	return nil, false, fmt.Errorf("%w: %s", ErrCASFetchFailed, strings.Join(errs, "; "))
}

func (c *Client) fetchFromEndpoint(
	ctx context.Context,
	httpClient *http.Client,
	fullURL string,
	kind ObjectKind,
	expectedHash [32]byte,
	cred AuthCredential,
	maxBytes uint64,
) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	if err := attachAuthHeaders(req, cred, kind, expectedHash, time.Now()); err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: HTTP %d", ErrCASUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		segmentring.Zeroize(body)
		return nil, err
	}
	if uint64(len(body)) > maxBytes {
		segmentring.Zeroize(body)
		return nil, fmt.Errorf("casclient: object exceeds maxBytes (%d)", maxBytes)
	}
	if sha256.Sum256(body) != expectedHash {
		segmentring.Zeroize(body)
		return nil, ErrCASHashMismatch
	}
	return body, nil
}

// FetchVoicePrompt pulls encrypted `cas/voice/<voice_prompt_sha256>`, verifies SHA-256,
// decrypts strictly in RAM (0 disk writes), and returns an EphemeralSecretBuffer whose Close()
// deterministically wipes the biometric voice_prompt when the TTS/Verify task finishes.
func (c *Client) FetchVoicePrompt(
	ctx context.Context,
	voicePromptSHA256 [32]byte,
	contentKey [32]byte,
	cred AuthCredential,
) (*EphemeralSecretBuffer, error) {
	defer segmentring.Zeroize(contentKey[:])
	encBlob, _, err := c.FetchVerifiedCiphertext(ctx, KindVoice, voicePromptSHA256, cred, c.cfg.MaxVoicePromptBytes)
	if err != nil {
		return nil, err
	}
	defer segmentring.Zeroize(encBlob)

	pt, err := openPrivateCASBlob(contentKey, KindVoice, encBlob)
	if err != nil {
		return nil, fmt.Errorf("casclient: decrypt voice_prompt: %w", err)
	}
	c.activeVoicePrompts.Add(1)
	return &EphemeralSecretBuffer{
		buf:    pt,
		rawRef: pt,
		onErase: func() {
			c.activeVoicePrompts.Add(-1)
		},
	}, nil
}

// FetchPrivateLoRA pulls encrypted `cas/lora/<lora_sha256>`, verifies SHA-256, and decrypts
// strictly in RAM into a zeroizable EphemeralSecretBuffer.
func (c *Client) FetchPrivateLoRA(
	ctx context.Context,
	loraSHA256 [32]byte,
	contentKey [32]byte,
	cred AuthCredential,
) (*EphemeralSecretBuffer, error) {
	defer segmentring.Zeroize(contentKey[:])
	encBlob, _, err := c.FetchVerifiedCiphertext(ctx, KindLoRA, loraSHA256, cred, c.cfg.MaxLoRABytes)
	if err != nil {
		return nil, err
	}
	defer segmentring.Zeroize(encBlob)

	pt, err := openPrivateCASBlob(contentKey, KindLoRA, encBlob)
	if err != nil {
		return nil, fmt.Errorf("casclient: decrypt private LoRA: %w", err)
	}
	c.activePrivateLoRAs.Add(1)
	return &EphemeralSecretBuffer{
		buf:    pt,
		rawRef: pt,
		onErase: func() {
			c.activePrivateLoRAs.Add(-1)
		},
	}, nil
}

// TaskAccessACL defines least-privilege access control for one task's private LoRA / voice_prompt
// on a Datacenter P2P Cache or Regional MediaCAS server.
type TaskAccessACL struct {
	ChainID               string
	TaskID                [32]byte
	WinnerWorkerPubKey    []byte
	AllowedTicketDigests  map[[32]byte]bool
	PanelPubKeys          [3][]byte
	AuthorizedPanelRounds map[uint32]bool
}

// VerifyMediaCASReadRequest cryptographically verifies that an HTTP GET for `cas/<kind>/<sha256>`
// is signed by either the task's ticket-holding WinnerWorker or an active 3-Verifier Panel member.
func VerifyMediaCASReadRequest(r *http.Request, kind ObjectKind, objectHash [32]byte, acl TaskAccessACL, maxClockSkew time.Duration, now time.Time) error {
	if maxClockSkew <= 0 {
		maxClockSkew = 5 * time.Minute
	}
	role := r.Header.Get(HeaderCASAuthRole)
	chainID := r.Header.Get(HeaderCASChainID)
	taskHex := r.Header.Get(HeaderCASTaskID)
	tsStr := r.Header.Get(HeaderCASTimestampUnixMs)
	pubHex := r.Header.Get(HeaderCASPubKey)
	sigHex := r.Header.Get(HeaderCASSignature)

	if chainID != acl.ChainID {
		return fmt.Errorf("%w: chain_id mismatch", ErrCASUnauthorized)
	}
	taskRaw, err := hex.DecodeString(taskHex)
	if err != nil || len(taskRaw) != 32 || !bytes.Equal(taskRaw, acl.TaskID[:]) {
		return fmt.Errorf("%w: task_id mismatch", ErrCASUnauthorized)
	}
	tsMs, err := strconv.ParseUint(tsStr, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: bad timestamp", ErrCASUnauthorized)
	}
	reqTime := time.UnixMilli(int64(tsMs))
	if now.Sub(reqTime) > maxClockSkew || reqTime.Sub(now) > maxClockSkew {
		return fmt.Errorf("%w: timestamp outside skew window", ErrCASUnauthorized)
	}
	pub, err1 := hex.DecodeString(pubHex)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || len(pub) != 33 || err2 != nil || len(sig) != 64 {
		return fmt.Errorf("%w: malformed pubkey or signature", ErrCASUnauthorized)
	}

	switch role {
	case RoleWinnerWorker:
		if !bytes.Equal(pub, acl.WinnerWorkerPubKey) {
			return fmt.Errorf("%w: pubkey is not WinnerWorker", ErrCASUnauthorized)
		}
		tHex := r.Header.Get(HeaderCASTicketDigest)
		tRaw, err := hex.DecodeString(tHex)
		if err != nil || len(tRaw) != 32 {
			return fmt.Errorf("%w: invalid ticket digest", ErrCASUnauthorized)
		}
		var tDig [32]byte
		copy(tDig[:], tRaw)
		if len(acl.AllowedTicketDigests) > 0 && !acl.AllowedTicketDigests[tDig] {
			return fmt.Errorf("%w: unrecognized PreDispatchTicket / DispatchTicket digest", ErrCASUnauthorized)
		}
		dig := workerAuthDigest(chainID, acl.TaskID, kind, objectHash, tDig, tsMs, pub)
		if err := dispatch.VerifyDigestSignature(pub, dig[:], sig); err != nil {
			return fmt.Errorf("%w: worker signature invalid: %v", ErrCASUnauthorized, err)
		}
		return nil

	case RolePanelVerifier:
		round64, err1 := strconv.ParseUint(r.Header.Get(HeaderCASPanelRound), 10, 32)
		vIdx64, err2 := strconv.ParseUint(r.Header.Get(HeaderCASVerifierIdx), 10, 8)
		if err1 != nil || err2 != nil || vIdx64 >= 3 {
			return fmt.Errorf("%w: invalid panel round or verifier index", ErrCASUnauthorized)
		}
		if len(acl.AuthorizedPanelRounds) > 0 && !acl.AuthorizedPanelRounds[uint32(round64)] {
			return fmt.Errorf("%w: panel round %d not authorized", ErrCASUnauthorized, round64)
		}
		if !bytes.Equal(pub, acl.PanelPubKeys[vIdx64]) {
			return fmt.Errorf("%w: pubkey does not match panel slot %d", ErrCASUnauthorized, vIdx64)
		}
		dig := panelAuthDigest(chainID, acl.TaskID, uint32(round64), uint8(vIdx64), kind, objectHash, tsMs, pub)
		if err := dispatch.VerifyDigestSignature(pub, dig[:], sig); err != nil {
			return fmt.Errorf("%w: panel signature invalid: %v", ErrCASUnauthorized, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: unknown role %q", ErrCASUnauthorized, role)
	}
}
