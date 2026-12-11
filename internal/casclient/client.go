package casclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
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
	DomainCASParticipantAuthV2 = dispatch.DomainCASParticipantAuthV2
	TVP1EnvelopeMagic          = dispatch.TVP1EnvelopeMagic
	TVP1AlgChaCha20Poly1305    = dispatch.TVP1AlgChaCha20Poly1305
	TVP1AlgAES256GCM           = dispatch.TVP1AlgAES256GCM

	// TVP2 per-recipient asymmetric secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM envelope constants.
	TVP2EnvelopeMagic                   = dispatch.TVP2EnvelopeMagic
	TVP2AlgSecp256k1AES256GCM           = dispatch.TVP2AlgECDHSecp256k1AES256GCM
	TVP2AlgSecp256k1ChunkedAES256GCM    = dispatch.TVP2AlgECDHSecp256k1ChunkedAES256GCM
	TVP2MinEnvelopeBytes                = dispatch.TVP2HeaderBytes + dispatch.TVP2GCMTagBytes // 66B minimum wire length for alg=0x01
	TVP2MinChunkedEnvelopeBytes         = dispatch.TVP2HeaderBytes + dispatch.TVP2ChunkFrameHeaderBytes + dispatch.TVP2GCMTagBytes
	maxSingleShotEnvelopeOverheadBytes  = uint64(128)
	minExpectedStreamingChunkPlainBytes = uint64(4096)

	HeaderCASAuthVersion = dispatch.HeaderCASAuthVersion
	HeaderCASChainID     = "X-TrueOpen-Cas-Chain-Id"
	HeaderCASPubKey      = dispatch.HeaderCASPubKey
	HeaderCASTaskID      = dispatch.HeaderCASTaskID
	HeaderCASRole        = dispatch.HeaderCASRole
	HeaderCASTimestamp   = dispatch.HeaderCASTimestamp
	HeaderCASSignature   = dispatch.HeaderCASSignature

	CASAuthVersionV1 = dispatch.CASAuthVersionV1
	CASAuthVersionV2 = dispatch.CASAuthVersionV2

	RoleWinnerWorker  = dispatch.CASRoleWinnerWorker
	RolePanelVerifier = dispatch.CASRolePanelVerifier

	// SpoolDirMarkerFile and SpoolDirLockFile scope CleanStaleSpool strictly to transient
	// spool directories created by cortex and not held by an active local process (R2-CX-04).
	SpoolDirMarkerFile = ".trueopen-cas-spool"
	SpoolDirLockFile   = ".trueopen-cas-spool.lock"

	// tvp1EnvelopeOverheadBytes is 4B ("TVP1") + 1B (alg) + 12B (nonce) + 16B (AEAD tag) = 33B.
	tvp1EnvelopeOverheadBytes uint64 = 4 + 1 + 12 + 16

	// DefaultMaxLoRABytes bounds private user LoRA downloads (ADR-0047 §1.2: 384 MiB LoRA, capped at 512 MiB).
	DefaultMaxLoRABytes uint64 = 512 << 20
	// DefaultMaxVoicePromptBytes bounds encrypted voice_prompt downloads (16 MiB cap).
	DefaultMaxVoicePromptBytes uint64 = 16 << 20
	// DefaultMaxAudioInputBytes bounds encrypted ASR audio_sha256 downloads (128 MiB cap).
	DefaultMaxAudioInputBytes uint64 = 128 << 20

	// Dynamic Regional MediaCAS transfer deadline parameters (CX-P3).
	DefaultRegionalResponseHeaderTimeout = 30 * time.Second
	DefaultRegionalIdleTimeout           = 30 * time.Second
	DefaultRegionalMinRateBytesPerSec    = uint64(256 << 10) // 256 KiB/s conservative floor
	MinRegionalTransferTimeout           = 2 * time.Minute
	MaxRegionalTransferTimeout           = 35 * time.Minute
)

var (
	ErrSecretAlreadyErased      = errors.New("casclient: voice_prompt / private secret buffer already zeroized")
	ErrCASHashMismatch          = errors.New("casclient: decrypted payload SHA-256 does not match content address")
	ErrCASContentHashMismatch   = ErrCASHashMismatch
	ErrCASUnauthorized          = errors.New("casclient: unauthorized access to private LoRA or voice_prompt")
	ErrCASAuthRejected          = errors.New("casclient: MediaCAS rejected participant authentication (HTTP 401)")
	ErrCASForbidden             = errors.New("casclient: MediaCAS denied task object access (HTTP 403)")
	ErrCASMissingChainID        = errors.New("casclient: ChainID must not be empty for MediaCAS authentication")
	ErrCASNotFound              = errors.New("casclient: requested MediaCAS object not found")
	ErrCASServerFault           = errors.New("casclient: MediaCAS server or transport fault")
	ErrCASDecryptFailed         = errors.New("casclient: MediaCAS envelope decryption failed")
	ErrCASLegacyTVP1Unsupported = errors.New("casclient: MediaCAS returned legacy TVP1 envelope; upgrade cortex and nexus to TVP2 together")
	ErrCASFetchFailed           = errors.New("casclient: all P2P neighbors and Regional MediaCAS endpoints failed")
)

// AuthCredential carries the participant identity (`"winner_worker"` or `"panel_verifier"`)
// signing `TRUEOPEN_CAS_AUTH_V2` requests and decrypting `TVP2` asymmetric envelopes for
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
	SignerPubKey      []byte // optional 33-byte compressed pubkey when using external SignDigest
	DecryptionPrivKey *secp256k1.PrivateKey
	// SignDigest optionally delegates TRUEOPEN_CAS_AUTH_V2 signing to an external signer sidecar.
	SignDigest func(ctx context.Context, digest [32]byte) (compressedPubKey []byte, sig64 []byte, err error)

	forbidLegacyTVP1 bool
}

func attachAuthHeaders(ctx context.Context, req *http.Request, cred AuthCredential, kind ObjectKind, expectedPlainSHA256 [32]byte, now time.Time) error {
	return attachAuthHeadersWithVersion(ctx, req, cred, kind, expectedPlainSHA256, now, CASAuthVersionV2)
}

func attachAuthHeadersWithVersion(ctx context.Context, req *http.Request, cred AuthCredential, kind ObjectKind, expectedPlainSHA256 [32]byte, now time.Time, authVersion string) error {
	role := strings.TrimSpace(cred.Role)
	if role != RoleWinnerWorker && role != RolePanelVerifier {
		return fmt.Errorf("casclient: unsupported auth role %q", cred.Role)
	}
	chainID := strings.TrimSpace(cred.ChainID)
	if authVersion == CASAuthVersionV2 && chainID == "" {
		return ErrCASMissingChainID
	}
	targetHost := ""
	if req.URL != nil {
		targetHost = strings.TrimSpace(req.URL.Host)
	}
	if targetHost == "" {
		targetHost = strings.TrimSpace(req.Host)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	path := ""
	if req.URL != nil {
		path = strings.TrimSpace(req.URL.Path)
	}
	if path == "" {
		path = "/"
	}

	unixSec := uint64(now.Unix())
	var pub, sig []byte
	switch authVersion {
	case CASAuthVersionV1:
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
				return fmt.Errorf("casclient: SignDigest V1 fallback failed: %w", err)
			}
			if len(pub) != 33 || len(sig) != 64 {
				return fmt.Errorf("casclient: SignDigest returned pub=%dB sig=%dB, want 33B/64B", len(pub), len(sig))
			}
		default:
			return fmt.Errorf("casclient: credential requires SignerPrivKey or SignDigest")
		}
		req.Header.Del(HeaderCASAuthVersion)
		req.Header.Del(HeaderCASChainID)

	default:
		switch {
		case cred.SignerPrivKey != nil:
			pub = cred.SignerPrivKey.PubKey().SerializeCompressed()
			sig64, err := dispatch.SignCASParticipantAuthV2(
				cred.SignerPrivKey,
				chainID,
				targetHost,
				method,
				path,
				string(kind),
				expectedPlainSHA256,
				cred.TaskID,
				role,
				pub,
				unixSec,
			)
			if err != nil {
				return fmt.Errorf("casclient: SignCASParticipantAuthV2 failed: %w", err)
			}
			sig = sig64[:]
		case cred.SignDigest != nil:
			switch {
			case len(cred.SignerPubKey) == 33:
				pub = append([]byte(nil), cred.SignerPubKey...)
			case cred.DecryptionPrivKey != nil:
				pub = cred.DecryptionPrivKey.PubKey().SerializeCompressed()
			default:
				probedPub, _, err := cred.SignDigest(ctx, [32]byte{})
				if err != nil {
					return fmt.Errorf("casclient: SignDigest pubkey discovery failed: %w", err)
				}
				if len(probedPub) != 33 {
					return fmt.Errorf("casclient: SignDigest returned pub=%dB, want 33B", len(probedPub))
				}
				pub = probedPub
			}
			digest := dispatch.CASParticipantAuthV2Digest(
				chainID,
				targetHost,
				method,
				path,
				string(kind),
				expectedPlainSHA256,
				cred.TaskID,
				role,
				pub,
				unixSec,
			)
			gotPub, gotSig, err := cred.SignDigest(ctx, digest)
			if err != nil {
				return fmt.Errorf("casclient: SignDigest failed: %w", err)
			}
			if len(gotPub) != 33 || !bytes.Equal(gotPub, pub) || len(gotSig) != 64 {
				return fmt.Errorf("casclient: SignDigest returned pub=%dB sig=%dB, want matching 33B/64B", len(gotPub), len(gotSig))
			}
			sig = gotSig
		default:
			return fmt.Errorf("casclient: credential requires SignerPrivKey or SignDigest")
		}
		req.Header.Set(HeaderCASAuthVersion, CASAuthVersionV2)
		req.Header.Set(HeaderCASChainID, chainID)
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

func classifyTVP2Error(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrCASHashMismatch) || errors.Is(err, dispatch.ErrTVP2PlainSHA256Mismatch) {
		return fmt.Errorf("%w: %w", ErrCASContentHashMismatch, err)
	}
	// Preserve maxPlainBytes overflow sentinels returned by maxBytesFileWriter inside ErrTVP2OutputWrite.
	if errors.Is(err, ErrCASDecryptFailed) {
		return err
	}
	// Local filesystem / output writer errors MUST NOT be misclassified as ErrCASDecryptFailed (R3-CX-01).
	if errors.Is(err, dispatch.ErrTVP2OutputWrite) {
		return err
	}
	var netErr net.Error
	if errors.Is(err, ErrCASServerFault) ||
		errors.Is(err, dispatch.ErrTVP2TransportRead) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &netErr) {
		return fmt.Errorf("%w: %w", ErrCASServerFault, err)
	}
	if errors.Is(err, dispatch.ErrTVP2AuthenticationFailed) {
		return fmt.Errorf("%w: %w", ErrCASDecryptFailed, err)
	}
	return fmt.Errorf("%w: %w", ErrCASDecryptFailed, err)
}

// SealTVP2Envelope encrypts plaintext for a single authorized recipient's compressed secp256k1
// public key using the canonical wire `TVP2` single-shot (`alg=0x01`) envelope layout:
//
//	"TVP2" (4B) || 0x01 (1B) || ephem_pub33 (33B) || nonce12 (12B) || aes_256_gcm_ciphertext || gcm_tag16 (16B)
func SealTVP2Envelope(recipientPubKey *secp256k1.PublicKey, kind ObjectKind, plaintext []byte) ([]byte, [32]byte, error) {
	var zero [32]byte
	if recipientPubKey == nil {
		return nil, zero, fmt.Errorf("%w: nil recipient public key", ErrCASDecryptFailed)
	}
	blob, plainSHA, err := dispatch.SealTVP2Envelope(recipientPubKey.SerializeCompressed(), string(kind), plaintext)
	if err != nil {
		return nil, zero, classifyTVP2Error(err)
	}
	return blob, plainSHA, nil
}

// SealTVP2Stream encrypts r into w using the canonical wire `TVP2` chunked streaming (`alg=0x02`)
// envelope format (bounded 4 MiB chunks by default).
func SealTVP2Stream(w io.Writer, r io.Reader, recipientPubKey *secp256k1.PublicKey, kind ObjectKind, plainSHA256 [32]byte, chunkBytes int) error {
	if recipientPubKey == nil {
		return fmt.Errorf("%w: nil recipient public key", ErrCASDecryptFailed)
	}
	if err := dispatch.SealTVP2Stream(w, r, recipientPubKey.SerializeCompressed(), string(kind), plainSHA256, chunkBytes); err != nil {
		return classifyTVP2Error(err)
	}
	return nil
}

// OpenTVP2Envelope decrypts a per-recipient `TVP2` asymmetric envelope (`alg=0x01` single-shot or
// `alg=0x02` chunked stream) from a complete in-memory byte slice using recipientPrivKey via
// `dispatch.OpenTVP2Stream` and verifies `SHA-256(plaintext) == expectedPlainSHA256`.
func OpenTVP2Envelope(recipientPrivKey *secp256k1.PrivateKey, kind ObjectKind, expectedPlainSHA256 [32]byte, blob []byte) ([]byte, error) {
	if recipientPrivKey == nil {
		return nil, fmt.Errorf("%w: nil TVP2 recipient private key", ErrCASDecryptFailed)
	}
	if len(blob) < TVP2MinEnvelopeBytes {
		return nil, fmt.Errorf("%w: invalid TVP2 envelope length %d", ErrCASDecryptFailed, len(blob))
	}
	pt, err := dispatch.OpenTVP2Envelope(recipientPrivKey, string(kind), expectedPlainSHA256, blob)
	if err != nil {
		return nil, classifyTVP2Error(err)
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
// `"TVP1"` -> `dispatch.OpenTVP1Envelope` ONLY with an explicit non-zero override key) and verifies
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
			return nil, fmt.Errorf("%w: %w: legacy TVP1 requires an explicit non-zero override key", ErrCASLegacyTVP1Unsupported, ErrCASDecryptFailed)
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
		if len(envelope) < 5 {
			return fmt.Errorf("%w: truncated TVP2 envelope header", ErrCASDecryptFailed)
		}
		switch envelope[4] {
		case TVP2AlgSecp256k1AES256GCM:
			if len(envelope) < TVP2MinEnvelopeBytes {
				return fmt.Errorf("%w: invalid TVP2 alg=1 envelope length %d", ErrCASDecryptFailed, len(envelope))
			}
			return nil
		case TVP2AlgSecp256k1ChunkedAES256GCM:
			if len(envelope) < TVP2MinChunkedEnvelopeBytes {
				return fmt.Errorf("%w: invalid TVP2 alg=2 envelope length %d", ErrCASDecryptFailed, len(envelope))
			}
			return nil
		default:
			return fmt.Errorf("%w: unsupported TVP2 algorithm %d", ErrCASDecryptFailed, envelope[4])
		}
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

func maxWireBytesForPlain(maxPlainBytes uint64) uint64 {
	chunks := maxPlainBytes/minExpectedStreamingChunkPlainBytes + 4
	frameOverhead := chunks * uint64(dispatch.TVP2ChunkFrameHeaderBytes+dispatch.TVP2GCMTagBytes)
	return maxPlainBytes + uint64(dispatch.TVP2HeaderBytes) + frameOverhead + maxSingleShotEnvelopeOverheadBytes
}

// RegionalTransferTimeout computes the maximum wall-clock transfer ceiling for a Regional MediaCAS
// download of up to maxPlainBytes at a conservative 256 KiB/s throughput floor, clamped to
// [2m, 35m] (CX-P3). Stalled connections that stop making byte progress are aborted within
// DefaultRegionalIdleTimeout (30s) by idleWatchdogReadCloser.
func RegionalTransferTimeout(maxPlainBytes uint64) time.Duration {
	if maxPlainBytes == 0 {
		maxPlainBytes = DefaultMaxLoRABytes
	}
	secs := maxPlainBytes / DefaultRegionalMinRateBytesPerSec
	d := time.Duration(secs)*time.Second + 30*time.Second
	if d < MinRegionalTransferTimeout {
		return MinRegionalTransferTimeout
	}
	if d > MaxRegionalTransferTimeout {
		return MaxRegionalTransferTimeout
	}
	return d
}

// EphemeralSecretBuffer holds decrypted in-memory biometric voice_prompt, ASR audio_in,
// or private LoRA bytes that MUST be deterministically zeroized on completion via Close().
// Callers passing assets to child checker processes stage them into per-execution 0700 spool
// directories (or Worker LoraDir until audit finality) and wipe them on release.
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
	// RegionalCASEndpoint is the authoritative S3/R2/Nexus MediaCAS gateway fallback.
	RegionalCASEndpoint      string
	P2PHTTPClient            *http.Client
	RegionalHTTPClient       *http.Client
	RegionalIdleTimeout      time.Duration
	MaxLoRABytes             uint64
	MaxVoicePromptBytes      uint64
	MaxAudioInputBytes       uint64
	ChainID                  string
	SpoolDir                 string
	DefaultSignerPrivKey     *secp256k1.PrivateKey
	DefaultDecryptionPrivKey *secp256k1.PrivateKey
	DefaultDigestSigner      func(ctx context.Context, digest [32]byte) (compressedPubKey []byte, sig64 []byte, err error)
	Logger                   *slog.Logger
}

// Client fetches content-addressed MediaCAS objects (`/v1/cas/<kind>/<plain_sha256>`, with 404 fallback
// to `/cas/<kind>/<plain_sha256>`) from datacenter P2P neighbor caches with Regional CAS fallback,
// authenticates via `TRUEOPEN_CAS_AUTH_V2`, decrypts per-recipient `TVP2` (`alg=0x01` single-shot or
// `alg=0x02` 4 MiB chunked streaming) asymmetric envelopes into zeroizable buffers or `0700` spool /
// LoRA staging files, verifies canonical plaintext SHA-256, and tracks active secret zeroization.
type Client struct {
	cfg                 ClientConfig
	p2pClient           *http.Client
	regionalClient      *http.Client
	regionalIdleTimeout time.Duration
	customRegionalCap   bool
	activeVoicePrompts  atomic.Int64
	activePrivateLoRAs  atomic.Int64
	activeAudioInputs   atomic.Int64
	p2pHits             atomic.Uint64
	regionalFallbacks   atomic.Uint64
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

func newStreamingRegionalHTTPClient(base *http.Client) (*http.Client, bool) {
	if base != nil {
		return withoutRedirects(base, 0), base.Timeout > 0
	}
	var rt http.RoundTripper
	if defTr, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := defTr.Clone()
		tr.ResponseHeaderTimeout = DefaultRegionalResponseHeaderTimeout
		rt = tr
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, false
}

func isManagedSpoolDirName(name string) bool {
	return strings.HasPrefix(name, "task-") ||
		strings.HasPrefix(name, "panel-") ||
		strings.HasPrefix(name, "cas-")
}

// WriteSpoolMarker writes the `.trueopen-cas-spool` ownership marker file inside dir so
// CleanStaleSpool recognizes dir as a cortex-managed transient MediaCAS spool directory.
func WriteSpoolMarker(dir string) error {
	markerPath := filepath.Join(dir, SpoolDirMarkerFile)
	content := fmt.Sprintf("pid=%d\ncreated_unix=%d\n", os.Getpid(), time.Now().Unix())
	return os.WriteFile(markerPath, []byte(content), 0o600)
}

// CreateManagedSpoolTempDir creates a 0700 temporary subdirectory matching prefix (`task-*`,
// `panel-*`, or `cas-*`) under baseDir, acquires a non-blocking exclusive process flock on
// `.trueopen-cas-spool.lock`, and writes `.trueopen-cas-spool` so CleanStaleSpool never deletes
// active directories of another running cortexd process or non-spool files (R2-CX-04).
func CreateManagedSpoolTempDir(baseDir, prefix string) (string, func(), error) {
	if !isManagedSpoolDirName(prefix) {
		return "", nil, fmt.Errorf("casclient: managed spool prefix %q must start with task-, panel-, or cas-", prefix)
	}
	if strings.TrimSpace(baseDir) != "" {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return "", nil, err
		}
	}
	dir, err := os.MkdirTemp(baseDir, prefix)
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	lockPath := filepath.Join(dir, SpoolDirLockFile)
	unlock, acquired, err := tryAcquireSpoolFlock(lockPath)
	if err != nil || !acquired {
		_ = os.RemoveAll(dir)
		if err != nil {
			return "", nil, err
		}
		return "", nil, errors.New("casclient: newly created spool temp directory lock already contended")
	}
	if err := WriteSpoolMarker(dir); err != nil {
		unlock()
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	var once sync.Once
	releaseLock := func() {
		once.Do(unlock)
	}
	return dir, releaseLock, nil
}

// CleanStaleSpool safely sweeps leftover cortex-managed spool subdirectories under spoolDir on
// daemon startup (R2-CX-04):
//   - ONLY inspects immediate child directories matching `task-*`, `panel-*`, or `cas-*` that
//     contain a regular `.trueopen-cas-spool` ownership marker file;
//   - skips any directory whose `.trueopen-cas-spool.lock` flock is held by a live process;
//   - NEVER touches pre-placed regular files or non-marker directories (`state_dir`, `lora_dir`,
//     or static read-only `CASDir` fixtures).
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
	for _, entry := range entries {
		if !entry.IsDir() || !isManagedSpoolDirName(entry.Name()) {
			continue
		}
		childDir := filepath.Join(cleanRoot, entry.Name())
		markerPath := filepath.Join(childDir, SpoolDirMarkerFile)
		markerInfo, mErr := os.Lstat(markerPath)
		if mErr != nil || !markerInfo.Mode().IsRegular() {
			continue
		}
		lockPath := filepath.Join(childDir, SpoolDirLockFile)
		unlock, acquired, lErr := tryAcquireSpoolFlock(lockPath)
		if lErr != nil {
			errs = append(errs, fmt.Errorf("lock check %s: %w", childDir, lErr))
			continue
		}
		if !acquired {
			// Another live cortexd process actively holds this transient spool directory.
			continue
		}
		walkErr := filepath.WalkDir(childDir, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				if errors.Is(wErr, os.ErrNotExist) {
					return nil
				}
				return wErr
			}
			if d.IsDir() || filepath.Clean(path) == filepath.Clean(lockPath) {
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
		unlock()
		if rErr := os.RemoveAll(childDir); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			errs = append(errs, rErr)
		}
	}
	return errors.Join(errs...)
}

// NewClient constructs a tiered MediaCAS client with HTTP redirects disabled on both P2P and
// Regional transports, dynamic transfer/idle timeouts on Regional downloads, and a marker-scoped
// startup stale-spool sweep strictly when at least one MediaCAS endpoint is configured.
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
	idleTimeout := cfg.RegionalIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = DefaultRegionalIdleTimeout
	}
	regClient, customCap := newStreamingRegionalHTTPClient(cfg.RegionalHTTPClient)
	c := &Client{
		cfg:                 cfg,
		p2pClient:           withoutRedirects(cfg.P2PHTTPClient, 1500*time.Millisecond),
		regionalClient:      regClient,
		regionalIdleTimeout: idleTimeout,
		customRegionalCap:   customCap,
	}
	if c.HasEndpoints() && strings.TrimSpace(cfg.SpoolDir) != "" {
		if err := CleanStaleSpool(cfg.SpoolDir); err != nil {
			log := cfg.Logger
			if log == nil {
				log = slog.Default()
			}
			log.Warn("MediaCAS startup spool sweep encountered errors", "spool_dir", cfg.SpoolDir, "error", err)
		}
	}
	return c
}

// CleanStaleSpool sweeps and securely wipes any leftover managed entries under the client's SpoolDir
// when MediaCAS endpoints are configured.
func (c *Client) CleanStaleSpool() error {
	if c == nil || !c.HasEndpoints() {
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

// RegionalEndpoint returns the trimmed configured RegionalCASEndpoint, or "" when unset.
func (c *Client) RegionalEndpoint() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.cfg.RegionalCASEndpoint)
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
		return zero, AuthCredential{}, errors.New("casclient: TRUEOPEN_CAS_AUTH_V2 signer is not configured")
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

type idleWatchdogReadCloser struct {
	body      io.ReadCloser
	idle      time.Duration
	cancel    context.CancelFunc
	timer     *time.Timer
	stalled   atomic.Bool
	closeOnce sync.Once
}

func newIdleWatchdogReadCloser(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc) *idleWatchdogReadCloser {
	w := &idleWatchdogReadCloser{
		body:   body,
		idle:   idle,
		cancel: cancel,
	}
	if idle > 0 {
		w.timer = time.AfterFunc(idle, func() {
			w.stalled.Store(true)
			if cancel != nil {
				cancel()
			}
		})
	}
	return w
}

func (w *idleWatchdogReadCloser) Read(p []byte) (int, error) {
	n, err := w.body.Read(p)
	if n > 0 && w.timer != nil {
		w.timer.Reset(w.idle)
	}
	if err != nil && w.stalled.Load() {
		return n, fmt.Errorf("%w: MediaCAS transfer stalled for %s: %w", ErrCASServerFault, w.idle, err)
	}
	return n, err
}

func (w *idleWatchdogReadCloser) Close() error {
	var err error
	w.closeOnce.Do(func() {
		if w.timer != nil {
			w.timer.Stop()
		}
		err = w.body.Close()
		if w.cancel != nil {
			w.cancel()
		}
	})
	return err
}

type maxBytesFileWriter struct {
	w       io.Writer
	limit   uint64
	written uint64
}

func (m *maxBytesFileWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > m.limit-m.written {
		return 0, fmt.Errorf("%w: decrypted plaintext exceeds maxPlainBytes (%d)", ErrCASDecryptFailed, m.limit)
	}
	n, err := m.w.Write(p)
	m.written += uint64(n)
	return n, err
}

func (c *Client) openEndpointStreamWithV1Fallback(
	ctx context.Context,
	httpClient *http.Client,
	isRegional bool,
	baseEndpoint string,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
) (io.ReadCloser, error) {
	base := strings.TrimRight(strings.TrimSpace(baseEndpoint), "/")
	kindLower := strings.ToLower(strings.TrimSpace(string(kind)))
	hashHex := hex.EncodeToString(expectedPlainSHA256[:])

	primaryURL := fmt.Sprintf("%s/v1/cas/%s/%s", base, kindLower, hashHex)
	rc, status, err := c.openSingleURLStream(ctx, httpClient, isRegional, primaryURL, kind, expectedPlainSHA256, cred, maxPlainBytes)
	if err == nil {
		return rc, nil
	}
	if status == http.StatusNotFound {
		legacyURL := fmt.Sprintf("%s/cas/%s/%s", base, kindLower, hashHex)
		rc2, _, err2 := c.openSingleURLStream(ctx, httpClient, isRegional, legacyURL, kind, expectedPlainSHA256, cred, maxPlainBytes)
		return rc2, err2
	}
	return nil, err
}

func (c *Client) openSingleURLStream(
	ctx context.Context,
	httpClient *http.Client,
	isRegional bool,
	fullURL string,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
) (io.ReadCloser, int, error) {
	reqCtx := ctx
	var cancel context.CancelFunc
	if isRegional && !c.customRegionalCap {
		reqCtx, cancel = context.WithTimeout(ctx, RegionalTransferTimeout(maxPlainBytes))
	} else {
		reqCtx, cancel = context.WithCancel(ctx)
	}

	doAttempt := func(authVersion string) (*http.Response, error) {
		req, rErr := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
		if rErr != nil {
			return nil, rErr
		}
		if aErr := attachAuthHeadersWithVersion(reqCtx, req, cred, kind, expectedPlainSHA256, time.Now(), authVersion); aErr != nil {
			return nil, aErr
		}
		resp, dErr := httpClient.Do(req)
		if dErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrCASServerFault, dErr)
		}
		return resp, nil
	}

	resp, err := doAttempt(CASAuthVersionV2)
	if err != nil {
		cancel()
		return nil, 0, err
	}
	// R3-CX-04: An un-upgraded nexus server that only understands CASAuthV1 rejects CASAuthV2
	// signatures with HTTP 401 before serving any envelope. Retry once with CASAuthV1 headers so
	// an old server serves its TVP1 response and genuinely triggers ErrCASLegacyTVP1Unsupported.
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		retryResp, retryErr := doAttempt(CASAuthVersionV1)
		if retryErr != nil {
			cancel()
			return nil, 0, retryErr
		}
		resp = retryResp
	}

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, fmt.Errorf("%w: %w: HTTP 401", ErrCASUnauthorized, ErrCASAuthRejected)
	case resp.StatusCode == http.StatusForbidden:
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, fmt.Errorf("%w: %w: HTTP 403", ErrCASUnauthorized, ErrCASForbidden)
	case resp.StatusCode == http.StatusNotFound:
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP 404", ErrCASNotFound)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCASServerFault, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCASServerFault, resp.StatusCode)
	}

	idle := time.Duration(0)
	if isRegional {
		idle = c.regionalIdleTimeout
	}
	return newIdleWatchdogReadCloser(resp.Body, idle, cancel), http.StatusOK, nil
}

func (c *Client) fetchEndpointBytesWithV1Fallback(
	ctx context.Context,
	httpClient *http.Client,
	isRegional bool,
	baseEndpoint string,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
) ([]byte, error) {
	rc, err := c.openEndpointStreamWithV1Fallback(ctx, httpClient, isRegional, baseEndpoint, kind, expectedPlainSHA256, cred, maxPlainBytes)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	maxWireBytes := maxWireBytesForPlain(maxPlainBytes)
	body, err := io.ReadAll(io.LimitReader(rc, int64(maxWireBytes)+1))
	if err != nil {
		segmentring.Zeroize(body)
		if errors.Is(err, ErrCASServerFault) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrCASServerFault, err)
	}
	if uint64(len(body)) > maxWireBytes {
		segmentring.Zeroize(body)
		return nil, fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
	}
	return body, nil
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
	endpointErrs := []error{ErrCASFetchFailed}

	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		blob, err := c.fetchEndpointBytesWithV1Fallback(ctx, c.p2pClient, false, ep, kind, expectedPlainSHA256, cred, maxPlainBytes)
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
		blob, err := c.fetchEndpointBytesWithV1Fallback(ctx, c.regionalClient, true, ep, kind, expectedPlainSHA256, cred, maxPlainBytes)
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

func (c *Client) streamDecryptToAtomicFile(
	rc io.ReadCloser,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
	destPath string,
	perm os.FileMode,
) error {
	defer rc.Close()

	maxWireBytes := maxWireBytesForPlain(maxPlainBytes)
	limitedWire := &io.LimitedReader{R: rc, N: int64(maxWireBytes) + 1}
	br := bufio.NewReaderSize(limitedWire, 32<<10)

	magic, err := br.Peek(4)
	if err != nil {
		if errors.Is(err, ErrCASServerFault) {
			return err
		}
		return fmt.Errorf("%w: truncated MediaCAS response stream: %w", ErrCASServerFault, err)
	}

	switch string(magic) {
	case TVP2EnvelopeMagic:
		priv := c.resolveRecipientPrivKey(cred)
		if priv == nil {
			return fmt.Errorf("%w: nil TVP2 recipient private key", ErrCASDecryptFailed)
		}
		dir := filepath.Dir(destPath)
		dirPerm := os.FileMode(0o700)
		if perm&0o077 != 0 {
			dirPerm = 0o755
		}
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(dir, ".cas-stream-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		cleanupTmp := func() {
			_ = tmp.Close()
			_ = ZeroizeAndRemoveFile(tmpPath)
		}
		if err := tmp.Chmod(0o600); err != nil {
			cleanupTmp()
			return err
		}
		boundedOut := &maxBytesFileWriter{w: tmp, limit: maxPlainBytes}
		if _, err := dispatch.OpenTVP2Stream(boundedOut, br, priv, string(kind), expectedPlainSHA256); err != nil {
			cleanupTmp()
			if limitedWire.N <= 0 && !errors.Is(err, ErrCASDecryptFailed) {
				return fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
			}
			return classifyTVP2Error(err)
		}
		if err := tmp.Sync(); err != nil {
			cleanupTmp()
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = ZeroizeAndRemoveFile(tmpPath)
			return err
		}
		if perm != 0o600 {
			if err := os.Chmod(tmpPath, perm); err != nil {
				_ = ZeroizeAndRemoveFile(tmpPath)
				return err
			}
		}
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = ZeroizeAndRemoveFile(tmpPath)
			return err
		}
		return nil

	case dispatch.TVP1EnvelopeMagic:
		if cred.forbidLegacyTVP1 || isAllZero(casKey[:]) {
			return fmt.Errorf("%w: %w", ErrCASLegacyTVP1Unsupported, ErrCASDecryptFailed)
		}
		env, rErr := io.ReadAll(br)
		if rErr != nil {
			segmentring.Zeroize(env)
			if errors.Is(rErr, ErrCASServerFault) {
				return rErr
			}
			return fmt.Errorf("%w: %w", ErrCASServerFault, rErr)
		}
		defer segmentring.Zeroize(env)
		if limitedWire.N <= 0 {
			return fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
		}
		pt, oErr := OpenPrivateCASBlob(casKey, kind, expectedPlainSHA256, env)
		if oErr != nil {
			return oErr
		}
		defer segmentring.Zeroize(pt)
		if uint64(len(pt)) > maxPlainBytes {
			return fmt.Errorf("%w: decrypted plaintext exceeds maxPlainBytes (%d)", ErrCASDecryptFailed, maxPlainBytes)
		}
		return writeAtomicWithPerm(destPath, pt, perm)

	default:
		return fmt.Errorf("%w: unrecognized MediaCAS envelope header", ErrCASDecryptFailed)
	}
}

// FetchAndStageDecryptedFile streams `/v1/cas/<kind>/<plain_sha256>` (falling back to `/cas/<kind>/<plain_sha256>`
// on HTTP 404) directly through `dispatch.OpenTVP2Stream` into `destPath` (`temp -> fsync -> chmod -> rename`)
// in bounded `O(4 MiB)` memory without buffering full 512 MiB LoRA envelopes in RAM (CX-P2, R2-NW-03).
func (c *Client) FetchAndStageDecryptedFile(
	ctx context.Context,
	kind ObjectKind,
	expectedPlainSHA256 [32]byte,
	casKey [32]byte,
	cred AuthCredential,
	maxPlainBytes uint64,
	destPath string,
	perm os.FileMode,
) (bool, error) {
	defer segmentring.Zeroize(casKey[:])
	if maxPlainBytes == 0 {
		maxPlainBytes = c.cfg.MaxLoRABytes
		if maxPlainBytes == 0 {
			maxPlainBytes = DefaultMaxLoRABytes
		}
	}
	if perm == 0 {
		perm = 0o600
	}
	endpointErrs := []error{ErrCASFetchFailed}

	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		rc, err := c.openEndpointStreamWithV1Fallback(ctx, c.p2pClient, false, ep, kind, expectedPlainSHA256, cred, maxPlainBytes)
		if err != nil {
			endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, err))
			continue
		}
		if sErr := c.streamDecryptToAtomicFile(rc, kind, expectedPlainSHA256, casKey, cred, maxPlainBytes, destPath, perm); sErr != nil {
			endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, sErr))
			continue
		}
		c.p2pHits.Add(1)
		return true, nil
	}

	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		ep := strings.TrimSpace(c.cfg.RegionalCASEndpoint)
		rc, err := c.openEndpointStreamWithV1Fallback(ctx, c.regionalClient, true, ep, kind, expectedPlainSHA256, cred, maxPlainBytes)
		if err != nil {
			endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, err))
		} else if sErr := c.streamDecryptToAtomicFile(rc, kind, expectedPlainSHA256, casKey, cred, maxPlainBytes, destPath, perm); sErr != nil {
			endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, sErr))
		} else {
			c.regionalFallbacks.Add(1)
			return false, nil
		}
	}

	return false, errors.Join(endpointErrs...)
}

// FetchAndOpenTVP1 downloads `/v1/cas/<kind>/<plain_sha256>` (with 404 fallback to `/cas/<kind>/<plain_sha256>`),
// auto-dispatches `"TVP2"` (`alg=0x01` or `alg=0x02`) asymmetric envelopes via `dispatch.OpenTVP2Stream`
// and legacy `"TVP1"` envelopes ONLY when an explicit per-call override key is provided (returning
// `ErrCASLegacyTVP1Unsupported` otherwise), verifies `SHA-256(plaintext) == expectedPlainSHA256`,
// zeroizes transient wire buffers, and preserves all underlying typed errors via `errors.Join`.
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
	endpointErrs := []error{ErrCASFetchFailed}

	tryEndpoint := func(httpClient *http.Client, isRegional bool, baseEP string) ([]byte, error) {
		rc, err := c.openEndpointStreamWithV1Fallback(ctx, httpClient, isRegional, baseEP, kind, expectedPlainSHA256, cred, maxPlainBytes)
		if err != nil {
			return nil, err
		}
		defer rc.Close()

		maxWireBytes := maxWireBytesForPlain(maxPlainBytes)
		limitedWire := &io.LimitedReader{R: rc, N: int64(maxWireBytes) + 1}
		br := bufio.NewReaderSize(limitedWire, 32<<10)
		magic, pErr := br.Peek(4)
		if pErr != nil {
			if errors.Is(pErr, ErrCASServerFault) {
				return nil, pErr
			}
			return nil, fmt.Errorf("%w: truncated MediaCAS response stream: %w", ErrCASServerFault, pErr)
		}

		switch string(magic) {
		case TVP2EnvelopeMagic:
			priv := c.resolveRecipientPrivKey(cred)
			if priv == nil {
				return nil, fmt.Errorf("%w: nil TVP2 recipient private key", ErrCASDecryptFailed)
			}
			var out bytes.Buffer
			boundedOut := &maxBytesFileWriter{w: &out, limit: maxPlainBytes}
			if _, err := dispatch.OpenTVP2Stream(boundedOut, br, priv, string(kind), expectedPlainSHA256); err != nil {
				segmentring.Zeroize(out.Bytes())
				if limitedWire.N <= 0 && !errors.Is(err, ErrCASDecryptFailed) {
					return nil, fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
				}
				return nil, classifyTVP2Error(err)
			}
			pt := out.Bytes()
			if sha256.Sum256(pt) != expectedPlainSHA256 {
				segmentring.Zeroize(pt)
				return nil, ErrCASHashMismatch
			}
			return pt, nil

		case dispatch.TVP1EnvelopeMagic:
			if cred.forbidLegacyTVP1 || isAllZero(casKey[:]) {
				return nil, fmt.Errorf("%w: %w: legacy TVP1 shared-key envelope rejected without explicit per-call override key", ErrCASLegacyTVP1Unsupported, ErrCASDecryptFailed)
			}
			env, rErr := io.ReadAll(br)
			if rErr != nil {
				segmentring.Zeroize(env)
				if errors.Is(rErr, ErrCASServerFault) {
					return nil, rErr
				}
				return nil, fmt.Errorf("%w: %w", ErrCASServerFault, rErr)
			}
			defer segmentring.Zeroize(env)
			if limitedWire.N <= 0 {
				return nil, fmt.Errorf("%w: object exceeds maxWireBytes (%d)", ErrCASServerFault, maxWireBytes)
			}
			pt, oErr := OpenPrivateCASBlob(casKey, kind, expectedPlainSHA256, env)
			if oErr != nil {
				return nil, oErr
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

		default:
			return nil, fmt.Errorf("%w: unrecognized MediaCAS envelope header", ErrCASDecryptFailed)
		}
	}

	// 1. Try Datacenter P2P Neighbor Caches first.
	for _, ep := range c.cfg.P2PNeighborEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		pt, err := tryEndpoint(c.p2pClient, false, ep)
		if err == nil {
			c.p2pHits.Add(1)
			return pt, true, nil
		}
		endpointErrs = append(endpointErrs, fmt.Errorf("p2p(%s): %w", ep, err))
	}

	// 2. Fallback to Regional MediaCAS Gateway.
	if strings.TrimSpace(c.cfg.RegionalCASEndpoint) != "" {
		ep := strings.TrimSpace(c.cfg.RegionalCASEndpoint)
		pt, err := tryEndpoint(c.regionalClient, true, ep)
		if err == nil {
			c.regionalFallbacks.Add(1)
			return pt, false, nil
		}
		endpointErrs = append(endpointErrs, fmt.Errorf("regional(%s): %w", ep, err))
	}

	return nil, false, errors.Join(endpointErrs...)
}

// FetchVoicePrompt pulls encrypted `/v1/cas/voice/<voice_prompt_sha256>` (with `/cas/voice/...` 404 fallback),
// opens the `TVP2` envelope in memory, verifies plaintext SHA-256 == voicePromptPlainSHA256, and returns
// an EphemeralSecretBuffer whose Close() deterministically wipes the biometric voice_prompt.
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
// opens the `TVP2` envelope in memory, verifies plaintext SHA-256 == loraPlainSHA256, and returns
// a zeroizable EphemeralSecretBuffer. For large 384–512 MiB LoRAs, prefer FetchAndStageDecryptedFile
// to stream directly to disk in O(4 MiB) memory.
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
// opens the `TVP2` envelope in memory, verifies plaintext SHA-256 == audioPlainSHA256, and returns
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

func writeAtomicWithPerm(path string, plain []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o600
	}
	dir := filepath.Dir(path)
	dirPerm := os.FileMode(0o700)
	if perm&0o077 != 0 {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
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
	if perm != 0o600 {
		if err := os.Chmod(tmpPath, perm); err != nil {
			_ = ZeroizeAndRemoveFile(tmpPath)
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = ZeroizeAndRemoveFile(tmpPath)
		return err
	}
	return nil
}

func writeAtomic0600(path string, plain []byte) error {
	return writeAtomicWithPerm(path, plain, 0o600)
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
// on a Datacenter P2P Cache or Regional MediaCAS server under `TRUEOPEN_CAS_AUTH_V2` (or legacy V1).
type TaskAccessACL struct {
	ChainID               string
	TaskID                [32]byte
	WinnerWorkerPubKey    []byte
	AllowedTicketDigests  map[[32]byte]bool
	PanelPubKeys          [3][]byte
	AuthorizedPanelRounds map[uint32]bool
}

// VerifyMediaCASReadRequest cryptographically verifies that an HTTP GET for `/v1/cas/<kind>/<plain_sha256>`
// (or `/cas/<kind>/<plain_sha256>`) carries valid `TRUEOPEN_CAS_AUTH_V2` (or V1) headers signed by either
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
	authVer := strings.TrimSpace(r.Header.Get(HeaderCASAuthVersion))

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

	switch authVer {
	case CASAuthVersionV2:
		chainHdr := strings.TrimSpace(r.Header.Get(HeaderCASChainID))
		expectedChain := strings.TrimSpace(acl.ChainID)
		if expectedChain != "" && chainHdr != "" && chainHdr != expectedChain {
			return fmt.Errorf("%w: chain_id mismatch (%q != %q)", ErrCASUnauthorized, chainHdr, expectedChain)
		}
		effChain := chainHdr
		if effChain == "" {
			effChain = expectedChain
		}
		if effChain == "" {
			return fmt.Errorf("%w: missing chain_id for TRUEOPEN_CAS_AUTH_V2", ErrCASUnauthorized)
		}
		targetHost := strings.TrimSpace(r.Host)
		if targetHost == "" && r.URL != nil {
			targetHost = strings.TrimSpace(r.URL.Host)
		}
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		if method == "" {
			method = http.MethodGet
		}
		path := ""
		if r.URL != nil {
			path = strings.TrimSpace(r.URL.Path)
		}
		if err := dispatch.VerifyCASParticipantAuthV2At(
			pub,
			effChain,
			targetHost,
			method,
			path,
			string(kind),
			objectPlainSHA256,
			acl.TaskID,
			role,
			pub,
			unixSec,
			uint64(now.Unix()),
			uint64(maxClockSkew/time.Second),
			sig,
		); err != nil {
			return fmt.Errorf("%w: TRUEOPEN_CAS_AUTH_V2 signature invalid: %v", ErrCASUnauthorized, err)
		}
	case "", CASAuthVersionV1:
		if err := dispatch.VerifyCASParticipantAuth(pub, string(kind), objectPlainSHA256, acl.TaskID, role, unixSec, sig); err != nil {
			return fmt.Errorf("%w: TRUEOPEN_CAS_AUTH_V1 signature invalid: %v", ErrCASUnauthorized, err)
		}
	default:
		return fmt.Errorf("%w: unsupported cas auth version %q", ErrCASUnauthorized, authVer)
	}
	return nil
}
