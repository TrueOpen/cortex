package casclient

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// MediaCAS content-addressed object kinds (`/v1/cas/<kind>/<plain_sha256>` with `/cas/<kind>/<plain_sha256>` fallback).
type ObjectKind string

const (
	KindLoRA     ObjectKind = "lora"
	KindVoice    ObjectKind = "voice"
	KindImage    ObjectKind = "image"
	KindVideo    ObjectKind = "video"
	KindAudioIn  ObjectKind = "audio-in"
	KindAudioOut ObjectKind = "audio-out"
	KindRef      ObjectKind = "ref"

	// Unified 4-repo MediaCAS authentication & TVP1/TVP2 envelope constants.
	DomainCASParticipantAuthV1 = dispatch.DomainCASParticipantAuthV1
	TVP1EnvelopeMagic          = dispatch.TVP1EnvelopeMagic
	TVP1AlgChaCha20Poly1305    = dispatch.TVP1AlgChaCha20Poly1305
	TVP1AlgAES256GCM           = dispatch.TVP1AlgAES256GCM

	// TVP2 per-recipient asymmetric secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM envelope constants.
	TVP2EnvelopeMagic            = "TVP2"
	TVP2AlgSecp256k1AES256GCM    = byte(0x01)
	TVP2MinEnvelopeBytes         = 4 + 1 + 33 + 12 + 16 // 66B minimum wire length
	tvp2SaltDomainV1             = "TRUEOPEN_CAS_TVP2_SALT_V1"
	tvp2KeyInfoPrefixV1          = "TRUEOPEN_CAS_TVP2_KEY_V1:"
	tvp2AADPrefixV2              = "TRUEOPEN_CAS_V2:"
	maxEnvelopeWireOverheadBytes = uint64(128)

	HeaderCASPubKey    = dispatch.HeaderCASPubKey
	HeaderCASTaskID    = dispatch.HeaderCASTaskID
	HeaderCASRole      = dispatch.HeaderCASRole
	HeaderCASTimestamp = dispatch.HeaderCASTimestamp
	HeaderCASSignature = dispatch.HeaderCASSignature

	RoleWinnerWorker  = dispatch.CASRoleWinnerWorker
	RolePanelVerifier = dispatch.CASRolePanelVerifier

	// tvp1EnvelopeOverheadBytes is 4B ("TVP1") + 1B (alg) + 12B (nonce) + 16B (AEAD tag) = 33B.
	tvp1EnvelopeOverheadBytes uint64 = 4 + 1 + 12 + 16

	// DefaultMaxLoRABytes bounds private user LoRA downloads (ADR-0047 §1.2: 384 MiB LoRA, capped at 512 MiB).
	DefaultMaxLoRABytes uint64 = 512 << 20
	// DefaultMaxVoicePromptBytes bounds encrypted voice_prompt downloads (16 MiB cap).
	DefaultMaxVoicePromptBytes uint64 = 16 << 20
	// DefaultMaxAudioInputBytes bounds encrypted ASR audio_sha256 downloads (128 MiB cap).
	DefaultMaxAudioInputBytes uint64 = 128 << 20
)

var (
	ErrSecretAlreadyErased = errors.New("casclient: voice_prompt / private secret buffer already zeroized")
	ErrCASHashMismatch     = errors.New("casclient: decrypted payload SHA-256 does not match content address")
	ErrCASUnauthorized     = errors.New("casclient: unauthorized access to private LoRA or voice_prompt")
	ErrCASNotFound         = errors.New("casclient: requested MediaCAS object not found")
	ErrCASServerFault      = errors.New("casclient: MediaCAS server or transport fault")
	ErrCASDecryptFailed    = errors.New("casclient: MediaCAS envelope decryption failed")
	ErrCASFetchFailed      = errors.New("casclient: all P2P neighbors and Regional MediaCAS endpoints failed")
)

// AuthCredential carries the participant identity (`"winner_worker"` or `"panel_verifier"`)
// signing `TRUEOPEN_CAS_AUTH_V1` requests and decrypting `TVP2` asymmetric envelopes for
// private `/v1/cas/{kind}/{plain_sha256}` objects.
type AuthCredential struct {
	Role              string // RoleWinnerWorker or RolePanelVerifier
	ChainID           string
	TaskID            [32]byte
	PreDispatchTicket *dispatch.PreDispatchTicket
	DispatchTicketDig [32]byte
	PanelRound        uint32
	VerifierIndex     uint8 // 0, 1, or 2 within {V1, V2, V3}
	SignerPrivKey     *secp256k1.PrivateKey
	DecryptionPrivKey *secp256k1.PrivateKey
	// SignDigest optionally delegates TRUEOPEN_CAS_AUTH_V1 signing to an external signer sidecar.
	SignDigest func(ctx context.Context, digest [32]byte) (compressedPubKey []byte, sig64 []byte, err error)

	forbidLegacyTVP1 bool
}

func attachAuthHeaders(ctx context.Context, req *http.Request, cred AuthCredential, kind ObjectKind, expectedPlainSHA256 [32]byte, now time.Time) error {
	role := strings.TrimSpace(cred.Role)
	if role != RoleWinnerWorker && role != RolePanelVerifier {
		return fmt.Errorf("casclient: unsupported auth role %q", cred.Role)
	}
	unixSec := uint64(now.Unix())
	var pub, sig []byte
	switch {
	case cred.SignerPrivKey != nil:
		pub = cred.SignerPrivKey.PubKey().SerializeCompressed()
		sig = dispatch.SignCASParticipantAuth(
			cred.SignerPrivKey,
			string(kind),
			expectedPlainSHA256,
			cred.TaskID,
			role,
			unixSec,
		)
	case cred.SignDigest != nil:
		digest := dispatch.CASParticipantAuthDigest(string(kind), expectedPlainSHA256, cred.TaskID, role, unixSec)
		var err error
		pub, sig, err = cred.SignDigest(ctx, digest)
		if err != nil {
			return fmt.Errorf("casclient: SignDigest failed: %w", err)
		}
		if len(pub) != 33 || len(sig) != 64 {
			return fmt.Errorf("casclient: SignDigest returned pub=%dB sig=%dB, want 33B/64B", len(pub), len(sig))
		}
	default:
		return fmt.Errorf("casclient: credential requires SignerPrivKey or SignDigest")
	}

	req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(pub))
	req.Header.Set(dispatch.HeaderCASTaskID, hex.EncodeToString(cred.TaskID[:]))
	req.Header.Set(dispatch.HeaderCASRole, role)
	req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(unixSec, 10))
	req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
	return nil
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func deriveTVP2AEADKeyAndAAD(ephemPub33, recipientPub33, x32 []byte, kind ObjectKind, expectedPlainSHA256 [32]byte) (aeadKey []byte, aad []byte) {
	kindLower := strings.ToLower(string(kind))
	hashLower := strings.ToLower(hex.EncodeToString(expectedPlainSHA256[:]))

	saltPre := make([]byte, 0, len(tvp2SaltDomainV1)+len(ephemPub33)+len(recipientPub33))
	saltPre = append(saltPre, tvp2SaltDomainV1...)
	saltPre = append(saltPre, ephemPub33...)
	saltPre = append(saltPre, recipientPub33...)
	salt := sha256.Sum256(saltPre)
	defer segmentring.Zeroize(salt[:])

	info := make([]byte, 0, len(tvp2KeyInfoPrefixV1)+len(kindLower)+1+len(hashLower))
	info = append(info, tvp2KeyInfoPrefixV1...)
	info = append(info, kindLower...)
	info = append(info, ':')
	info = append(info, hashLower...)

	hExtract := hmac.New(sha256.New, salt[:])
	hExtract.Write(x32)
	prk := hExtract.Sum(nil)
	defer segmentring.Zeroize(prk)

	hExpand := hmac.New(sha256.New, prk)
	hExpand.Write(info)
	hExpand.Write([]byte{0x01})
	aeadKey = hExpand.Sum(nil)

	aad = make([]byte, 0, len(tvp2AADPrefixV2)+len(kindLower)+1+len(hashLower)+len(ephemPub33)+len(recipientPub33))
	aad = append(aad, tvp2AADPrefixV2...)
	aad = append(aad, kindLower...)
	aad = append(aad, ':')
	aad = append(aad, hashLower...)
	aad = append(aad, ephemPub33...)
	aad = append(aad, recipientPub33...)
	return aeadKey, aad
}

// SealTVP2Envelope encrypts plaintext for a single authorized recipient's compressed secp256k1
// public key using the unified 4-repo `TVP2` asymmetric envelope layout:
//
//	"TVP2" (4B) || 0x01 (1B) || ephem_pub33 (33B) || nonce12 (12B) || aes_256_gcm_ciphertext || gcm_tag16 (16B)
func SealTVP2Envelope(recipientPubKey *secp256k1.PublicKey, kind ObjectKind, plaintext []byte) ([]byte, [32]byte, error) {
	var zero [32]byte
	if recipientPubKey == nil {
		return nil, zero, fmt.Errorf("%w: nil recipient public key", ErrCASDecryptFailed)
	}
	ephemPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, zero, fmt.Errorf("casclient: generate TVP2 ephemeral key: %w", err)
	}
	defer ephemPriv.Zero()

	ephemPub33 := ephemPriv.PubKey().SerializeCompressed()
	recipientPub33 := recipientPubKey.SerializeCompressed()
	plainSHA := sha256.Sum256(plaintext)

	x32 := secp256k1.GenerateSharedSecret(ephemPriv, recipientPubKey)
	defer segmentring.Zeroize(x32)
	if len(x32) != 32 || isAllZero(x32) {
		return nil, zero, fmt.Errorf("%w: invalid TVP2 ECDH shared secret", ErrCASDecryptFailed)
	}

	aeadKey, aad := deriveTVP2AEADKeyAndAAD(ephemPub33, recipientPub33, x32, kind, plainSHA)
	defer segmentring.Zeroize(aeadKey)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, zero, fmt.Errorf("casclient: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, zero, fmt.Errorf("casclient: aes-gcm: %w", err)
	}
	var nonce12 [12]byte
	if _, err := rand.Read(nonce12[:]); err != nil {
		return nil, zero, fmt.Errorf("casclient: nonce csprng: %w", err)
	}

	out := make([]byte, 0, 4+1+33+12+len(plaintext)+gcm.Overhead())
	out = append(out, TVP2EnvelopeMagic...)
	out = append(out, TVP2AlgSecp256k1AES256GCM)
	out = append(out, ephemPub33...)
	out = append(out, nonce12[:]...)
	out = gcm.Seal(out, nonce12[:], plaintext, aad)
	return out, plainSHA, nil
}

// OpenTVP2Envelope decrypts a per-recipient `TVP2` asymmetric envelope using recipientPrivKey,
// verifies `SHA-256(plaintext) == expectedPlainSHA256`, and zeroizes transient key material.
func OpenTVP2Envelope(recipientPrivKey *secp256k1.PrivateKey, kind ObjectKind, expectedPlainSHA256 [32]byte, blob []byte) ([]byte, error) {
	if recipientPrivKey == nil {
		return nil, fmt.Errorf("%w: nil TVP2 recipient private key", ErrCASDecryptFailed)
	}
	if len(blob) < TVP2MinEnvelopeBytes || string(blob[:4]) != TVP2EnvelopeMagic {
		return nil, fmt.Errorf("%w: invalid TVP2 envelope header", ErrCASDecryptFailed)
	}
	if blob[4] != TVP2AlgSecp256k1AES256GCM {
		return nil, fmt.Errorf("%w: unsupported TVP2 algorithm %d", ErrCASDecryptFailed, blob[4])
	}
	ephemPub33 := blob[5:38]
	if ephemPub33[0] != 0x02 && ephemPub33[0] != 0x03 {
		return nil, fmt.Errorf("%w: non-compressed TVP2 ephemeral pubkey", ErrCASDecryptFailed)
	}
	ephemPub, err := secp256k1.ParsePubKey(ephemPub33)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid TVP2 ephemeral pubkey: %v", ErrCASDecryptFailed, err)
	}
	recipientPub33 := recipientPrivKey.PubKey().SerializeCompressed()
	x32 := secp256k1.GenerateSharedSecret(recipientPrivKey, ephemPub)
	defer segmentring.Zeroize(x32)
	if len(x32) != 32 || isAllZero(x32) {
		return nil, fmt.Errorf("%w: invalid TVP2 ECDH shared secret", ErrCASDecryptFailed)
	}

	aeadKey, aad := deriveTVP2AEADKeyAndAAD(ephemPub33, recipientPub33, x32, kind, expectedPlainSHA256)
	defer segmentring.Zeroize(aeadKey)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCASDecryptFailed, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCASDecryptFailed, err)
	}
	nonce12 := blob[38:50]
	pt, err := gcm.Open(nil, nonce12, blob[50:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCASDecryptFailed, err)
	}
	if sha256.Sum256(pt) != expectedPlainSHA256 {
		segmentring.Zeroize(pt)
		return nil, fmt.Errorf("%w: TVP2 decrypted payload SHA-256 mismatch", ErrCASHashMismatch)
	}
	return pt, nil
}

// SealPrivateCASBlob encrypts a private LoRA or biometric voice_prompt into a legacy `TVP1`
// envelope (ChaCha20-Poly1305 `alg=1`) for per-call override unit tests.
func SealPrivateCASBlob(casKey [32]byte, kind ObjectKind, plaintext []byte) ([]byte, [32]byte, error) {
	return dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, casKey, string(kind), plaintext)
}

// SealPrivateCASBlobWithAlg encrypts plaintext into a canonical `TVP1` envelope using either
// `dispatch.TVP1AlgChaCha20Poly1305` (`alg=1`) or `dispatch.TVP1AlgAES256GCM` (`alg=2`).
func SealPrivateCASBlobWithAlg(alg byte, casKey [32]byte, kind ObjectKind, plaintext []byte) ([]byte, [32]byte, error) {
	return dispatch.SealTVP1Envelope(alg, casKey, string(kind), plaintext)
}

// OpenPrivateCASBlob auto-dispatches on the 4-byte magic (`"TVP2"` -> `OpenTVP2Envelope`,
// `"TVP1"` -> `dispatch.OpenTVP1Envelope` with an explicit non-zero override key) and verifies
// `SHA-256(plaintext) == expectedPlainSHA256`.
func OpenPrivateCASBlob(casKey [32]byte, kind ObjectKind, expectedPlainSHA256 [32]byte, envelope []byte) ([]byte, error) {
	if len(envelope) < 4 {
		return nil, fmt.Errorf("%w: truncated MediaCAS envelope", ErrCASDecryptFailed)
	}
	switch string(envelope[:4]) {
	case TVP2EnvelopeMagic:
		if isAllZero(casKey[:]) {
			return nil, fmt.Errorf("%w: TVP2 recipient private key is empty", ErrCASDecryptFailed)
		}
		priv := secp256k1.PrivKeyFromBytes(casKey[:])
		defer priv.Zero()
		return OpenTVP2Envelope(priv, kind, expectedPlainSHA256, envelope)
	case dispatch.TVP1EnvelopeMagic:
		if isAllZero(casKey[:]) {
			return nil, fmt.Errorf("%w: legacy TVP1 requires an explicit non-zero override key", ErrCASDecryptFailed)
		}
		pt, err := dispatch.OpenTVP1Envelope(casKey, string(kind), expectedPlainSHA256, envelope)
		if err != nil {
			if strings.Contains(err.Error(), "sha256 mismatch") {
				return nil, fmt.Errorf("%w: %v", ErrCASHashMismatch, err)
			}
			return nil, fmt.Errorf("%w: %v", ErrCASDecryptFailed, err)
		}
		return pt, nil
	default:
		return nil, fmt.Errorf("%w: unsupported MediaCAS envelope magic %q", ErrCASDecryptFailed, string(envelope[:4]))
	}
}

func validateEnvelopeHeader(envelope []byte) error {
	if len(envelope) >= 4 && string(envelope[:4]) == TVP2EnvelopeMagic {
		if len(envelope) < TVP2MinEnvelopeBytes {
			return fmt.Errorf("%w: invalid TVP2 envelope length %d", ErrCASDecryptFailed, len(envelope))
		}
		if envelope[4] != TVP2AlgSecp256k1AES256GCM {
			return fmt.Errorf("%w: unsupported TVP2 algorithm %d", ErrCASDecryptFailed, envelope[4])
		}
		return nil
	}
	if uint64(len(envelope)) < tvp1EnvelopeOverheadBytes || string(envelope[:4]) != dispatch.TVP1EnvelopeMagic {
		return fmt.Errorf("%w: invalid MediaCAS envelope header", ErrCASDecryptFailed)
	}
	switch envelope[4] {
	case dispatch.TVP1AlgChaCha20Poly1305, dispatch.TVP1AlgAES256GCM:
		return nil
	default:
		return fmt.Errorf("%w: unsupported TVP1 algorithm %d", ErrCASDecryptFailed, envelope[4])
	}
}

// EphemeralSecretBuffer holds decrypted in-memory biometric voice_prompt, ASR audio_in,
// or private LoRA weights that MUST be deterministically zeroized on completion via Close().
type EphemeralSecretBuffer struct {
	mu      sync.RWMutex
	buf     []byte
	rawRef  []byte // test-inspectable underlying slice reference to prove 0x00 memory wipe
	closed  bool
	onErase func()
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
	RegionalCASEndpoint      string
	P2PHTTPClient            *http.Client
	RegionalHTTPClient       *http.Client
	MaxLoRABytes             uint64
	MaxVoicePromptBytes      uint64
	MaxAudioInputBytes       uint64
	ChainID                  string
	SpoolDir                 string
	DefaultSignerPrivKey     *secp256k1.PrivateKey
	DefaultDecryptionPrivKey *secp256k1.PrivateKey
	DefaultDigestSigner      func(ctx context.Context, digest [32]byte) (compressedPubKey []byte, sig64 []byte, err error)
}

// Client fetches content-addressed MediaCAS objects (`/v1/cas/<kind>/<plain_sha256>`, with 404 fallback
// to `/cas/<kind>/<plain_sha256>`) from datacenter P2P neighbor caches with Regional CAS fallback,
// authenticates via `TRUEOPEN_CAS_AUTH_V1`, decrypts per-recipient `TVP2` asymmetric envelopes
// strictly in RAM, verifies canonical plaintext SHA-256, and tracks active secret zeroization.
type Client struct {
	cfg                ClientConfig
	p2pClient          *http.Client
	regionalClient     *http.Client
	activeVoicePrompts atomic.Int64
	activePrivateLoRAs atomic.Int64
	activeAudioInputs  atomic.Int64
	p2pHits            atomic.Uint64
	regionalFallbacks  atomic.Uint64
}

func withoutRedirects(base *http.Client, defaultTimeout time.Duration) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	} else {
		cloned.Timeout = defaultTimeout
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// CleanStaleSpool sweeps spoolDir on daemon startup, overwriting every leftover regular file
// in-place with 0x00 bytes + fsync before unlinking and removing all leftover task/panel
// spool subdirectories left behind by any prior crash or SIGKILL.
func CleanStaleSpool(spoolDir string) error {
	root := strings.TrimSpace(spoolDir)
	if root == "" {
		return nil
	}
	cleanRoot := filepath.Clean(root)
	entries, err := os.ReadDir(cleanRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	walkErr := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			if errors.Is(wErr, os.ErrNotExist) {
				return nil
			}
			return wErr
		}
		if filepath.Clean(path) == cleanRoot || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Mode().IsRegular() {
			if zErr := ZeroizeAndRemoveFile(path); zErr != nil {
				errs = append(errs, zErr)
			}
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	for _, entry := range entries {
		child := filepath.Join(cleanRoot, entry.Name())
		if rErr := os.RemoveAll(child); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			errs = append(errs, rErr)
		}
	}
	return errors.Join(errs...)
}

// NewClient constructs a tiered MediaCAS client with HTTP redirects disabled on both P2P and
// Regional transports and sweeps any stale spool subdirectories under cfg.SpoolDir.
func NewClient(cfg ClientConfig) *Client {
	if cfg.MaxLoRABytes == 0 {
		cfg.MaxLoRABytes = DefaultMaxLoRABytes
	}
	if cfg.MaxVoicePromptBytes == 0 {
		cfg.MaxVoicePromptBytes = DefaultMaxVoicePromptBytes
	}
	if cfg.MaxAudioInputBytes == 0 {
		cfg.MaxAudioInputBytes = DefaultMaxAudioInputBytes
	}
	if strings.TrimSpace(cfg.SpoolDir) != "" {
		_ = CleanStaleSpool(cfg.SpoolDir)
	}
	return &Client{
		cfg:            cfg,
		p2pClient:      withoutRedirects(cfg.P2PHTTPClient, 1500*time.Millisecond),
		regionalClient: withoutRedirects(cfg.RegionalHTTPClient, 2*time.Minute),
	}
}

// CleanStaleSpool sweeps and securely wipes any leftover entries under the client's SpoolDir.
func (c *Client) CleanStaleSpool() error {
	if c == nil {
		return nil
	}
	return CleanStaleSpool(c.cfg.SpoolDir)
}

// HasEndpoints reports whether at least one P2P neighbor or Regional MediaCAS endpoint is configured.
func (c *Client) HasEndpoints() bool {
	if c == nil {
		return false
	}
	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		return true
	}
	for _, ep := range c.cfg.P2PNeighborEndpoints {
		if strings.TrimSpace(ep) != "" {
			return true
		}
	}
	return false
}

// SpoolDir returns the configured local MediaCAS spool base directory, or "" when unset.
func (c *Client) SpoolDir() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.cfg.SpoolDir)
}

// ResolveAuthAndKey builds an AuthCredential for role and taskID without requiring any static
// shared `cas_key_hex`. `TVP2` asymmetric ECDH decryption uses `DecryptionPrivKey` / `SignerPrivKey`;
// legacy `"TVP1"` decryption is permitted ONLY when an explicit per-call `overrideKey` is supplied.
func (c *Client) ResolveAuthAndKey(role string, taskID [32]byte, overrideKey *[32]byte, overrideCred *AuthCredential) ([32]byte, AuthCredential, error) {
	var zero [32]byte
	if c == nil {
		return zero, AuthCredential{}, errors.New("casclient: nil client")
	}
	var key [32]byte
	if overrideKey != nil {
		key = *overrideKey
	}
	var cred AuthCredential
	if overrideCred != nil {
		cred = *overrideCred
	}
	cred.forbidLegacyTVP1 = overrideKey == nil
	if strings.TrimSpace(cred.Role) == "" {
		cred.Role = role
	}
	if cred.TaskID == zero {
		cred.TaskID = taskID
	}
	if cred.ChainID == "" {
		cred.ChainID = c.cfg.ChainID
	}
	if cred.SignerPrivKey == nil && cred.SignDigest == nil {
		if c.cfg.DefaultSignerPrivKey != nil {
			cred.SignerPrivKey = c.cfg.DefaultSignerPrivKey
		} else if c.cfg.DefaultDigestSigner != nil {
			cred.SignDigest = c.cfg.DefaultDigestSigner
		}
	}
	if cred.DecryptionPrivKey == nil {
		switch {
		case cred.SignerPrivKey != nil:
			cred.DecryptionPrivKey = cred.SignerPrivKey
		case c.cfg.DefaultDecryptionPrivKey != nil:
			cred.DecryptionPrivKey = c.cfg.DefaultDecryptionPrivKey
		case c.cfg.DefaultSignerPrivKey != nil:
			cred.DecryptionPrivKey = c.cfg.DefaultSignerPrivKey
		}
	}
	if cred.SignerPrivKey == nil && cred.SignDigest == nil {
		segmentring.Zeroize(key[:])
		return zero, AuthCredential{}, errors.New("casclient: TRUEOPEN_CAS_AUTH_V1 signer is not configured")
	}
	if cred.DecryptionPrivKey == nil && overrideKey == nil {
		return zero, AuthCredential{}, errors.New("casclient: TVP2 recipient secp256k1 private key is not configured")
	}
	return key, cred, nil
}

// ActiveVoicePromptCount returns the number of currently un-erased voice_prompt buffers in RAM.
func (c *Client) ActiveVoicePromptCount() int64 { return c.activeVoicePrompts.Load() }

// ActivePrivateLoRACount returns the number of currently un-erased private LoRA buffers in RAM.
func (c *Client) ActivePrivateLoRACount() int64 { return c.activePrivateLoRAs.Load() }

// ActiveAudioInputCount returns the number of currently un-erased ASR audio_sha256 buffers in RAM.
func (c *Client) ActiveAudioInputCount() int64 { return c.activeAudioInputs.Load() }

// Metrics returns (p2pHits, regionalFallbacks).
func (c *Client) Metrics() (uint64, uint64) {
	return c.p2pHits.Load(), c.regionalFallbacks.Load()
}

func (c *Client) resolveRecipientPrivKey(cred AuthCredential) *secp256k1.PrivateKey {
	if cred.DecryptionPrivKey != nil {
		return cred.DecryptionPrivKey
	}
	if cred.SignerPrivKey != nil {
		return cred.SignerPrivKey
	}
	if c != nil {
		if c.cfg.DefaultDecryptionPrivKey != nil {
			return c.cfg.DefaultDecryptionPrivKey
		}
		if c.cfg.DefaultSignerPrivKey != nil {
			return c.cfg.DefaultSignerPrivKey
		}
	}
	return nil
}

// FetchVerifiedCiphertext downloads the raw `TVP2` (or legacy `TVP1`) envelope from
// `/v1/cas/<kind>/<plain_sha256>` (falling back to `/cas/<kind>/<plain_sha256>` on HTTP 404)
// across datacenter P2P peers first and Regional MediaCAS second, preserving typed errors.
func (c *Client) FetchVerifiedCiphertext(
	ctx context.Context,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
) ([]byte, bool, error) {
	if maxPlainBytes == 0 {
		maxPlainBytes = DefaultMaxLoRABytes
	}
	maxWireBytes := maxPlainBytes + maxEnvelopeWireOverheadBytes
	endpointErrs := []error{ErrCASFetchFailed}

	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		blob, err := c.fetchEndpointWithV1Fallback(ctx, c.p2pClient, ep, kind, expectedPlainSHA256, cred, maxWireBytes)
		if err == nil {
			if hdrErr := validateEnvelopeHeader(blob); hdrErr != nil {
				segmentring.Zeroize(blob)
				endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, hdrErr))
				continue
			}
			c.p2pHits.Add(1)
			return blob, true, nil
		}
		endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, err))
	}

	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		ep := strings.TrimSpace(c.cfg.RegionalCASEndpoint)
		blob, err := c.fetchEndpointWithV1Fallback(ctx, c.regionalClient, ep, kind, expectedPlainSHA256, cred, maxWireBytes)
		if err == nil {
			if hdrErr := validateEnvelopeHeader(blob); hdrErr != nil {
				segmentring.Zeroize(blob)
				endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, hdrErr))
			} else {
				c.regionalFallbacks.Add(1)
				return blob, false, nil
			}
		} else {
			endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, err))
		}
	}

	return nil, false, errors.Join(endpointErrs...)
}

// FetchAndOpenTVP1 downloads `/v1/cas/<kind>/<plain_sha256>` (with 404 fallback to `/cas/<kind>/<plain_sha256>`),
// auto-dispatches `"TVP2"` asymmetric envelopes via `OpenTVP2Envelope` (using `cred.DecryptionPrivKey` /
// `cred.SignerPrivKey` / `c.cfg.DefaultSignerPrivKey`) and legacy `"TVP1"` envelopes ONLY when an explicit
// per-call override key is provided, verifies `SHA-256(plaintext) == expectedPlainSHA256`, zeroizes the
// transient wire buffer immediately, and preserves all underlying typed errors via `errors.Join`.
func (c *Client) FetchAndOpenTVP1(
	ctx context.Context,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
) ([]byte, bool, error) {
	defer segmentring.Zeroize(casKey[:])
	if maxPlainBytes == 0 {
		maxPlainBytes = DefaultMaxLoRABytes
	}
	maxWireBytes := maxPlainBytes + maxEnvelopeWireOverheadBytes
	endpointErrs := []error{ErrCASFetchFailed}

	tryEndpoint := func(httpClient *http.Client, baseEP string) ([]byte, error) {
		env, err := c.fetchEndpointWithV1Fallback(ctx, httpClient, baseEP, kind, expectedPlainSHA256, cred, maxWireBytes)
		if err != nil {
			return nil, err
		}
		defer segmentring.Zeroize(env)

		var pt []byte
		switch {
		case len(env) >= 4 && string(env[:4]) == TVP2EnvelopeMagic:
			pt, err = OpenTVP2Envelope(c.resolveRecipientPrivKey(cred), kind, expectedPlainSHA256, env)
		case len(env) >= 4 && string(env[:4]) == dispatch.TVP1EnvelopeMagic:
			if cred.forbidLegacyTVP1 || isAllZero(casKey[:]) {
				return nil, fmt.Errorf("%w: legacy TVP1 shared-key envelope rejected without explicit per-call override key", ErrCASDecryptFailed)
			}
			pt, err = OpenPrivateCASBlob(casKey, kind, expectedPlainSHA256, env)
		default:
			return nil, fmt.Errorf("%w: unrecognized MediaCAS envelope header", ErrCASDecryptFailed)
		}
		if err != nil {
			return nil, err
		}
		if uint64(len(pt)) > maxPlainBytes {
			segmentring.Zeroize(pt)
			return nil, fmt.Errorf("%w: decrypted plaintext exceeds maxPlainBytes (%d)", ErrCASDecryptFailed, maxPlainBytes)
		}
		if sha256.Sum256(pt) != expectedPlainSHA256 {
			segmentring.Zeroize(pt)
			return nil, ErrCASHashMismatch
		}
		return pt, nil
	}

	// 1. Try Datacenter P2P Neighbor Caches first.
	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		pt, err := tryEndpoint(c.p2pClient, ep)
		if err == nil {
			c.p2pHits.Add(1)
			return pt, true, nil
		}
		endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, err))
	}

	// 2. Fallback to Regional MediaCAS Gateway.
	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		ep := strings.TrimSpace(c.cfg.RegionalCASEndpoint)
		pt, err := tryEndpoint(c.regionalClient, ep)
		if err == nil {
			c.regionalFallbacks.Add(1)
			return pt, false, nil
		}
		endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, err))
	}

	return nil, false, errors.Join(endpointErrs...)
}

func (c *Client) fetchEndpointWithV1Fallback(
	ctx context.Context,
	httpClient *http.Client,
	baseEndpoint string,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxWireBytes uint64,
) ([]byte, error) {
	base := strings.TrimRight(strings.TrimSpace(baseEndpoint), "/")
	kindLower := strings.ToLower(strings.TrimSpace(string(kind)))
	hashHex := hex.EncodeToString(expectedPlainSHA256[:])

	primaryURL := fmt.Sprintf("%s/v1/cas/%s/%s", base, kindLower, hashHex)
	body, status, err := c.fetchSingleURL(ctx, httpClient, primaryURL, kind, expectedPlainSHA256, cred, maxWireBytes)
	if err == nil {
		return body, nil
	}
	if status == http.StatusNotFound {
		legacyURL := fmt.Sprintf("%s/cas/%s/%s", base, kindLower, hashHex)
		body2, _, err2 := c.fetchSingleURL(ctx, httpClient, legacyURL, kind, expectedPlainSHA256, cred, maxWireBytes)
		return body2, err2
	}
	return nil, err
}

func (c *Client) fetchSingleURL(
	ctx context.Context,
	httpClient *http.Client,
	fullURL string,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxWireBytes uint64,
) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if err := attachAuthHeaders(ctx, req, cred, kind, expectedPlainSHA256, time.Now()); err != nil {
		return nil, 0, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrCASServerFault, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCASUnauthorized, resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP 404", ErrCASNotFound)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCASServerFault, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCASServerFault, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxWireBytes)+1))
	if err != nil {
		segmentring.Zeroize(body)
		return nil, resp.StatusCode, fmt.Errorf("%w: %w", ErrCASServerFault, err)
	}
	if uint64(len(body)) > maxWireBytes {
		segmentring.Zeroize(body)
		return nil, resp.StatusCode, fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
	}
	return body, http.StatusOK, nil
}

// FetchVoicePrompt pulls encrypted `/v1/cas/voice/<voice_prompt_sha256>` (with `/cas/voice/...` 404 fallback),
// opens the `TVP1` envelope strictly in RAM (0 disk writes), verifies plaintext SHA-256 == voicePromptPlainSHA256,
// and returns an EphemeralSecretBuffer whose Close() deterministically wipes the biometric voice_prompt.
func (c *Client) FetchVoicePrompt(
	ctx context.Context,
	voicePromptPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
) (*EphemeralSecretBuffer, error) {
	pt, _, err := c.FetchAndOpenTVP1(ctx, KindVoice, voicePromptPlainSHA256, casKey, cred, c.cfg.MaxVoicePromptBytes)
	if err != nil {
		return nil, err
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

// FetchPrivateLoRA pulls encrypted `/v1/cas/lora/<lora_plain_sha256>` (with `/cas/lora/...` 404 fallback),
// opens the `TVP1` envelope strictly in RAM, verifies plaintext SHA-256 == loraPlainSHA256, and returns
// a zeroizable EphemeralSecretBuffer.
func (c *Client) FetchPrivateLoRA(
	ctx context.Context,
	loraPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
) (*EphemeralSecretBuffer, error) {
	pt, _, err := c.FetchAndOpenTVP1(ctx, KindLoRA, loraPlainSHA256, casKey, cred, c.cfg.MaxLoRABytes)
	if err != nil {
		return nil, err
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

// FetchAudioInput pulls encrypted `/v1/cas/audio-in/<audio_plain_sha256>` (with `/cas/audio-in/...` 404 fallback),
// opens the `TVP1` envelope strictly in RAM, verifies plaintext SHA-256 == audioPlainSHA256, and returns
// a zeroizable EphemeralSecretBuffer.
func (c *Client) FetchAudioInput(
	ctx context.Context,
	audioPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
) (*EphemeralSecretBuffer, error) {
	pt, _, err := c.FetchAndOpenTVP1(ctx, KindAudioIn, audioPlainSHA256, casKey, cred, c.cfg.MaxAudioInputBytes)
	if err != nil {
		return nil, err
	}
	c.activeAudioInputs.Add(1)
	return &EphemeralSecretBuffer{
		buf:    pt,
		rawRef: pt,
		onErase: func() {
			c.activeAudioInputs.Add(-1)
		},
	}, nil
}

// ZeroizeFile overwrites the entire regular file at path with 0x00 bytes in-place and syncs it to storage.
func ZeroizeFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("casclient: refusing to zeroize non-regular file %q", path)
	}
	size := info.Size()
	if size <= 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	zeroChunk := make([]byte, min(int64(64<<10), size))
	var written int64
	for written < size {
		toWrite := min(int64(len(zeroChunk)), size-written)
		n, wErr := f.WriteAt(zeroChunk[:toWrite], written)
		written += int64(n)
		if wErr != nil {
			return wErr
		}
	}
	return f.Sync()
}

// ZeroizeAndRemoveFile overwrites path with 0x00 bytes, syncs, and unlinks it.
func ZeroizeAndRemoveFile(path string) error {
	zErr := ZeroizeFile(path)
	rErr := os.Remove(path)
	if rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		if zErr != nil {
			return errors.Join(zErr, rErr)
		}
		return rErr
	}
	return zErr
}

func writeAtomic0600(path string, plain []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cas-stage-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	if _, err := tmp.Write(plain); err != nil {
		_ = tmp.Close()
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	return nil
}

// StageDecryptedFile atomically writes secret's verified plaintext into an isolated 0600 file at path
// for a local child checker / service, returning an idempotent cleanup closure that zeroizes the file
// bytes on disk, removes the file, and closes secret (wiping the in-RAM buffer).
func StageDecryptedFile(path string, secret *EphemeralSecretBuffer) (func() error, error) {
	if secret == nil {
		return nil, errors.New("casclient: nil EphemeralSecretBuffer")
	}
	plain, err := secret.Bytes()
	if err != nil {
		return nil, err
	}
	if err := writeAtomic0600(path, plain); err != nil {
		return nil, err
	}
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			fErr := ZeroizeAndRemoveFile(path)
			sErr := secret.Close()
			cleanupErr = errors.Join(fErr, sErr)
		})
		return cleanupErr
	}
	return cleanup, nil
}

type sharedStagedFileEntry struct {
	mu       sync.Mutex
	refCount int
	wantSHA  [32]byte
	size     int64
	evicted  bool
}

// SharedStagedFileTable coordinates concurrent leases over a content-addressed secret file
// staged at a shared path (such as <diffusion.lora_dir>/<sha256>.safetensors). Writes use
// unique atomic temporary files + rename, and ZeroizeAndRemoveFile is executed under the
// entry mutex ONLY when the last in-flight holder releases its lease (refCount == 0).
type SharedStagedFileTable struct {
	mu      sync.Mutex
	entries map[string]*sharedStagedFileEntry
}

var defaultSharedStagedFiles SharedStagedFileTable

func canonicalLeasePath(path string) string {
	clean := filepath.Clean(path)
	if abs, err := filepath.Abs(clean); err == nil {
		return abs
	}
	return clean
}

// Acquire stages secret at path (if not already actively leased) via atomic temp-file rename
// and increments the path's reference count, returning an idempotent release closure that
// immediately closes secret in RAM and zeroizes + unlinks path once refCount drops to 0.
func (t *SharedStagedFileTable) Acquire(path string, secret *EphemeralSecretBuffer) (func() error, error) {
	if secret == nil {
		return nil, errors.New("casclient: nil EphemeralSecretBuffer")
	}
	plain, err := secret.Bytes()
	if err != nil {
		return nil, err
	}
	cleanPath := canonicalLeasePath(path)
	wantSHA := sha256.Sum256(plain)
	wantSize := int64(len(plain))

	var entry *sharedStagedFileEntry
	for {
		t.mu.Lock()
		if t.entries == nil {
			t.entries = make(map[string]*sharedStagedFileEntry)
		}
		e, ok := t.entries[cleanPath]
		if !ok {
			e = &sharedStagedFileEntry{}
			t.entries[cleanPath] = e
		}
		t.mu.Unlock()

		e.mu.Lock()
		if !e.evicted {
			entry = e
			break
		}
		e.mu.Unlock()
	}

	if entry.refCount > 0 && entry.wantSHA != wantSHA {
		entry.mu.Unlock()
		return nil, fmt.Errorf("casclient: conflicting plaintext SHA-256 on shared staged path %q", cleanPath)
	}
	info, statErr := os.Lstat(cleanPath)
	needsWrite := entry.refCount == 0 || statErr != nil || !info.Mode().IsRegular() || info.Size() != wantSize
	if needsWrite {
		if wErr := writeAtomic0600(cleanPath, plain); wErr != nil {
			if entry.refCount == 0 {
				t.mu.Lock()
				delete(t.entries, cleanPath)
				entry.evicted = true
				t.mu.Unlock()
			}
			entry.mu.Unlock()
			return nil, wErr
		}
	}
	entry.wantSHA = wantSHA
	entry.size = wantSize
	entry.refCount++
	entry.mu.Unlock()

	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			sErr := secret.Close()
			var fErr error
			entry.mu.Lock()
			entry.refCount--
			if entry.refCount <= 0 {
				entry.refCount = 0
				fErr = ZeroizeAndRemoveFile(cleanPath)
				t.mu.Lock()
				delete(t.entries, cleanPath)
				entry.evicted = true
				t.mu.Unlock()
			}
			entry.mu.Unlock()
			cleanupErr = errors.Join(fErr, sErr)
		})
		return cleanupErr
	}
	return cleanup, nil
}

// ActiveLeasePaths returns the number of shared paths currently holding active leases (refCount > 0).
func (t *SharedStagedFileTable) ActiveLeasePaths() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// StageSharedDecryptedFile acquires a reference-counted lease on path in the process-wide shared secret table.
func StageSharedDecryptedFile(path string, secret *EphemeralSecretBuffer) (func() error, error) {
	return defaultSharedStagedFiles.Acquire(path, secret)
}

// TaskAccessACL defines least-privilege access control for one task's private LoRA / voice_prompt
// on a Datacenter P2P Cache or Regional MediaCAS server under `TRUEOPEN_CAS_AUTH_V1`.
type TaskAccessACL struct {
	ChainID               string
	TaskID                [32]byte
	WinnerWorkerPubKey    []byte
	AllowedTicketDigests  map[[32]byte]bool
	PanelPubKeys          [3][]byte
	AuthorizedPanelRounds map[uint32]bool
}

// VerifyMediaCASReadRequest cryptographically verifies that an HTTP GET for `/v1/cas/<kind>/<plain_sha256>`
// (or `/cas/<kind>/<plain_sha256>`) carries valid `TRUEOPEN_CAS_AUTH_V1` headers signed by either
// the task's `winner_worker` or one of the task's active 3-Verifier Panel members (`panel_verifier`).
func VerifyMediaCASReadRequest(
	r *http.Request,
	kind ObjectKind,
	objectPlainSHA256 [32]byte,
	acl TaskAccessACL,
	maxClockSkew time.Duration,
	now time.Time,
) error {
	if maxClockSkew <= 0 {
		maxClockSkew = 5 * time.Minute
	}
	role := strings.TrimSpace(r.Header.Get(dispatch.HeaderCASRole))
	taskHex := strings.TrimSpace(r.Header.Get(dispatch.HeaderCASTaskID))
	tsStr := strings.TrimSpace(r.Header.Get(dispatch.HeaderCASTimestamp))
	pubHex := strings.TrimSpace(r.Header.Get(dispatch.HeaderCASPubKey))
	sigHex := strings.TrimSpace(r.Header.Get(dispatch.HeaderCASSignature))

	taskRaw, err := hex.DecodeString(taskHex)
	if err != nil || len(taskRaw) != 32 || !bytes.Equal(taskRaw, acl.TaskID[:]) {
		return fmt.Errorf("%w: task_id mismatch", ErrCASUnauthorized)
	}
	unixSec, err := strconv.ParseUint(tsStr, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: bad unix timestamp", ErrCASUnauthorized)
	}
	reqTime := time.Unix(int64(unixSec), 0)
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
	case RolePanelVerifier:
		matched := false
		for i := range acl.PanelPubKeys {
			if len(acl.PanelPubKeys[i]) == 33 && bytes.Equal(pub, acl.PanelPubKeys[i]) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: pubkey is not an authorized Panel Verifier", ErrCASUnauthorized)
		}
	default:
		return fmt.Errorf("%w: unknown role %q", ErrCASUnauthorized, role)
	}

	if err := dispatch.VerifyCASParticipantAuth(pub, string(kind), objectPlainSHA256, acl.TaskID, role, unixSec, sig); err != nil {
		return fmt.Errorf("%w: TRUEOPEN_CAS_AUTH_V1 signature invalid: %v", ErrCASUnauthorized, err)
	}
	return nil
}
