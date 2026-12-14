package modelmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// The profile's tokenizer.json is a model artifact like DECODE_VECTORS:
// artifacts.files lists it with role TOKENIZER and a sha256 digest, and that
// digest -- not any transport -- is what makes a copy trustworthy. A Worker
// uses it to build the committed output from the generated token ids' own
// vocabulary bytes (internal/modelservice), so the bytes it commits are the
// decode of the ids rather than the engine's per-token logprob rendering.

// TokenizerJSONPath is the artifacts.files path of the tokenizer whose
// vocabulary the committed output is built from.
const TokenizerJSONPath = "tokenizer.json"

// MaxTokenizerBytes bounds a tokenizer.json read from any source. Real ones
// are 7-20 MiB; the manifest's own 4 MiB bound does not apply to artifacts.
const MaxTokenizerBytes = 64 << 20

// ErrTokenizerNotObtained reports that the manifest pins a tokenizer.json but
// no configured source holds bytes that hash to its digest. A caller that can
// do without the vocabulary falls back on it.
var ErrTokenizerNotObtained = errors.New("tokenizer.json not obtained")

// TokenizerRef names a manifest's tokenizer.json: its sha256 and the source
// repository revision a local Hugging Face snapshot of it would sit under. The
// zero ref means the manifest pins no tokenizer.json.
type TokenizerRef struct {
	SHA256   [32]byte
	RepoID   string
	RepoType string
	Revision string
	declared bool
}

// IsDeclared reports whether the manifest pins a tokenizer.json.
func (r TokenizerRef) IsDeclared() bool { return r.declared }

// Verify accepts body only when it hashes to the manifest's digest.
func (r TokenizerRef) Verify(body []byte) error {
	if digest := sha256.Sum256(body); digest != r.SHA256 {
		return fmt.Errorf("%w: tokenizer.json hashes to sha256:%s, the manifest commits sha256:%s",
			ErrHashMismatch, hex.EncodeToString(digest[:]), hex.EncodeToString(r.SHA256[:]))
	}
	return nil
}

// VerifyTokenizerRef returns the tokenizer.json reference of the manifest
// whose bytes are body, after checking that body hashes to manifestHash. Like
// VerifyDecodeVectorsRef it reads loosely only what it needs from the
// hash-authenticated document: the artifacts file list and the source block.
// A manifest that lists no TOKENIZER file at tokenizer.json yields the zero
// ref, a declared absence rather than an error.
func VerifyTokenizerRef(body []byte, manifestHash chainclient.ProtoBytes32) (TokenizerRef, error) {
	if !manifestHash.IsSet() {
		return TokenizerRef{}, errors.New("chain profile has no manifest_hash")
	}
	if len(body) > MaxManifestBytes {
		return TokenizerRef{}, fmt.Errorf("manifest is %d bytes, above max_manifest_bytes %d", len(body), MaxManifestBytes)
	}
	digest := Hash(body)
	if !bytes.Equal(digest[:], manifestHash) {
		return TokenizerRef{}, fmt.Errorf("%w: got %s, chain has %s", ErrHashMismatch, digest, manifestHash.Hex())
	}
	var top struct {
		Artifacts struct {
			Files []ArtifactFile `json:"files"`
		} `json:"artifacts"`
		Source struct {
			RepoID   string `json:"repo_id"`
			RepoType string `json:"repo_type"`
			Revision string `json:"revision"`
		} `json:"source"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		return TokenizerRef{}, fmt.Errorf("%w: parse manifest artifacts: %v", ErrInvalid, err)
	}
	var found *ArtifactFile
	for index, file := range top.Artifacts.Files {
		if file.Role != "TOKENIZER" || file.Path != TokenizerJSONPath {
			continue
		}
		if found != nil {
			return TokenizerRef{}, fmt.Errorf("%w: artifacts.files lists %q as TOKENIZER more than once", ErrInvalid, TokenizerJSONPath)
		}
		found = &top.Artifacts.Files[index]
	}
	if found == nil {
		return TokenizerRef{}, nil
	}
	digestHex, ok := strings.CutPrefix(found.Digest, "sha256:")
	if !ok || !isLowerHex(digestHex, 64) {
		return TokenizerRef{}, fmt.Errorf("%w: TOKENIZER %s digest %q must be sha256: followed by 64 lowercase hex characters", ErrInvalid, TokenizerJSONPath, found.Digest)
	}
	ref := TokenizerRef{RepoID: top.Source.RepoID, RepoType: top.Source.RepoType, Revision: top.Source.Revision, declared: true}
	if _, err := hex.Decode(ref.SHA256[:], []byte(digestHex)); err != nil {
		return TokenizerRef{}, err
	}
	return ref, nil
}

// hfRepoIDPattern is a Hugging Face "owner/name" repository id. Anything else
// -- a path separator, "..", an empty part -- never names a snapshot
// directory.
var hfRepoIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// hfRevisionPattern is a full git commit id, the only revision a snapshot
// directory is named by.
var hfRevisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// hfSnapshotPath is where a Hugging Face hub cache keeps file path of
// repoID at revision: <hub>/models--<owner>--<name>/snapshots/<revision>/<path>,
// the layout huggingface_hub writes and vLLM loads from. It returns "" for a
// ref that cannot name a snapshot.
func hfSnapshotPath(hub string, ref TokenizerRef) string {
	if hub == "" || !hfRepoIDPattern.MatchString(ref.RepoID) || strings.Contains(ref.RepoID, "..") || !hfRevisionPattern.MatchString(ref.Revision) {
		return ""
	}
	if ref.RepoType != "" && ref.RepoType != "model" {
		return ""
	}
	return filepath.Join(hub, "models--"+strings.ReplaceAll(ref.RepoID, "/", "--"), "snapshots", ref.Revision, TokenizerJSONPath)
}

// TokenizerJSON returns the bytes of the tokenizer.json a registered
// profile's manifest pins, accepted only when they hash to the manifest's
// digest for it. The manifest itself is obtained like OutputDecoding. The
// file is then read from
//
//   - the cache, as <sha256 hex>.tokenizer.json, where an operator may also
//     place it by hand; then
//   - each configured Hugging Face hub cache, at the snapshot of the
//     manifest's source repo_id and revision -- the copy vLLM loaded when it
//     downloaded the model. A copy found there is written to the cache.
//
// It returns (nil, nil) when the manifest pins no tokenizer.json, and an
// error wrapping ErrTokenizerNotObtained when no source holds it. Mirrors are
// not consulted: their downloads are bounded to max_manifest_bytes, which a
// tokenizer.json exceeds.
func (f *Fetcher) TokenizerJSON(ctx context.Context, profile chainclient.CurrentProfileSnapshot) ([]byte, error) {
	var ref TokenizerRef
	if _, err := f.fetch(ctx, profile, func(body []byte) (*Manifest, error) {
		var err error
		ref, err = VerifyTokenizerRef(body, profile.ManifestHash)
		return nil, err
	}); err != nil {
		return nil, err
	}
	if !ref.IsDeclared() {
		return nil, nil
	}
	digestHex := hex.EncodeToString(ref.SHA256[:])
	var failures []string
	cachePath := ""
	if f.cfg.CacheDir != "" {
		cachePath = filepath.Join(f.cfg.CacheDir, digestHex+".tokenizer.json")
		body, err := readBoundedFile(cachePath, MaxTokenizerBytes)
		switch {
		case errors.Is(err, os.ErrNotExist):
			failures = append(failures, "cache: no "+digestHex+".tokenizer.json")
		case err != nil:
			failures = append(failures, fmt.Sprintf("cache: %v", err))
		default:
			if err := ref.Verify(body); err == nil {
				return body, nil
			}
			// A cached copy that no longer verifies is dropped.
			_ = os.Remove(cachePath)
			failures = append(failures, "cache: copy does not hash to the manifest digest")
		}
	}
	for _, hub := range f.cfg.HFHubCacheDirs {
		path := hfSnapshotPath(hub, ref)
		if path == "" {
			failures = append(failures, fmt.Sprintf("hf hub cache %s: source %q@%q names no snapshot", hub, ref.RepoID, ref.Revision))
			continue
		}
		body, err := readBoundedFile(path, MaxTokenizerBytes)
		if err != nil {
			failures = append(failures, fmt.Sprintf("hf hub cache %s: %v", path, err))
			continue
		}
		if err := ref.Verify(body); err != nil {
			failures = append(failures, fmt.Sprintf("hf hub cache %s: %v", path, err))
			continue
		}
		if cachePath != "" {
			// A cache write failure does not fail the read.
			_ = writeCacheFile(f.cfg.CacheDir, cachePath, body)
		}
		return body, nil
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("%w: sha256:%s: no cache or hf hub cache is configured", ErrTokenizerNotObtained, digestHex)
	}
	return nil, fmt.Errorf("%w: sha256:%s: %s", ErrTokenizerNotObtained, digestHex, strings.Join(failures, "; "))
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("file is above %d bytes", limit)
	}
	return body, nil
}
