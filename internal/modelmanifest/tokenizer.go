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

// TokenizerConfigPath is the artifacts.files path (role TOKENIZER_CONFIG) of
// the tokenizer_config.json whose added_tokens_decoder transformers -- and so
// the engine's own decode -- also registers. Some repositories list added
// tokens only there (RedHatAI/Qwen3.5-9B-FP8-dynamic's seven audio tokens
// 248070-248076).
const TokenizerConfigPath = "tokenizer_config.json"

// MaxTokenizerConfigBytes bounds a tokenizer_config.json read from any source.
// Real ones are 5-20 KiB plus an inline chat template.
const MaxTokenizerConfigBytes = 4 << 20

// MaxTokenizerBytes bounds a tokenizer.json read from any source. Real ones
// are 7-20 MiB; the manifest's own 4 MiB bound does not apply to artifacts.
const MaxTokenizerBytes = 64 << 20

// ErrTokenizerNotObtained reports that the manifest pins a tokenizer.json but
// no configured source holds bytes that hash to its digest. A caller that can
// do without the vocabulary falls back on it.
var ErrTokenizerNotObtained = errors.New("tokenizer.json not obtained")

// TokenizerFiles are the tokenizer files a vocabulary is built from: the
// manifest-pinned tokenizer.json and, when one is available, the
// tokenizer_config.json of the same snapshot.
type TokenizerFiles struct {
	// JSON is the tokenizer.json, verified against the manifest digest; nil
	// when the manifest pins none.
	JSON []byte
	// Config is the tokenizer_config.json, or nil when none was obtained.
	// When the manifest pins one (role TOKENIZER_CONFIG) only bytes hashing
	// to its digest are accepted; when it pins none, the copy in the hub
	// snapshot of the manifest's source revision -- the directory the
	// verified tokenizer.json is named by -- is used.
	Config []byte
	// ConfigNote says why Config is nil although the manifest pins one, or
	// that an unpinned copy was read from the snapshot; empty otherwise.
	ConfigNote string
}

// TokenizerRef names a manifest's tokenizer.json: its sha256 and the source
// repository revision a local Hugging Face snapshot of it would sit under. The
// zero ref means the manifest pins no tokenizer.json.
type TokenizerRef struct {
	SHA256   [32]byte
	RepoID   string
	RepoType string
	Revision string
	declared bool
	// ConfigSHA256 is the digest of the manifest's TOKENIZER_CONFIG
	// tokenizer_config.json, when configDeclared.
	ConfigSHA256   [32]byte
	configDeclared bool
}

// ConfigDeclared reports whether the manifest pins a tokenizer_config.json.
func (r TokenizerRef) ConfigDeclared() bool { return r.configDeclared }

// IsDeclared reports whether the manifest pins a tokenizer.json.
func (r TokenizerRef) IsDeclared() bool { return r.declared }

// Verify accepts body only when it hashes to the manifest's digest.
func (r TokenizerRef) Verify(body []byte) error {
	return verifyPinned(TokenizerJSONPath, r.SHA256, body)
}

func verifyPinned(name string, want [32]byte, body []byte) error {
	if digest := sha256.Sum256(body); digest != want {
		return fmt.Errorf("%w: %s hashes to sha256:%s, the manifest commits sha256:%s",
			ErrHashMismatch, name, hex.EncodeToString(digest[:]), hex.EncodeToString(want[:]))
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
	found, err := pinnedArtifact(top.Artifacts.Files, "TOKENIZER", TokenizerJSONPath)
	if err != nil || found == nil {
		return TokenizerRef{}, err
	}
	ref := TokenizerRef{RepoID: top.Source.RepoID, RepoType: top.Source.RepoType, Revision: top.Source.Revision, declared: true, SHA256: *found}
	config, err := pinnedArtifact(top.Artifacts.Files, "TOKENIZER_CONFIG", TokenizerConfigPath)
	if err != nil {
		return TokenizerRef{}, err
	}
	if config != nil {
		ref.ConfigSHA256, ref.configDeclared = *config, true
	}
	return ref, nil
}

// pinnedArtifact returns the sha256 digest artifacts.files commits for path
// under role, or nil when it lists none.
func pinnedArtifact(files []ArtifactFile, role, path string) (*[32]byte, error) {
	var found *ArtifactFile
	for index, file := range files {
		if file.Role != role || file.Path != path {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: artifacts.files lists %q as %s more than once", ErrInvalid, path, role)
		}
		found = &files[index]
	}
	if found == nil {
		return nil, nil
	}
	digestHex, ok := strings.CutPrefix(found.Digest, "sha256:")
	if !ok || !isLowerHex(digestHex, 64) {
		return nil, fmt.Errorf("%w: %s %s digest %q must be sha256: followed by 64 lowercase hex characters", ErrInvalid, role, path, found.Digest)
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte(digestHex)); err != nil {
		return nil, err
	}
	return &digest, nil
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
	return hfSnapshotFilePath(hub, ref, TokenizerJSONPath)
}

// hfSnapshotFilePath is hfSnapshotPath for another file of the same snapshot.
func hfSnapshotFilePath(hub string, ref TokenizerRef, name string) string {
	if hub == "" || !hfRepoIDPattern.MatchString(ref.RepoID) || strings.Contains(ref.RepoID, "..") || !hfRevisionPattern.MatchString(ref.Revision) {
		return ""
	}
	if ref.RepoType != "" && ref.RepoType != "model" {
		return ""
	}
	return filepath.Join(hub, "models--"+strings.ReplaceAll(ref.RepoID, "/", "--"), "snapshots", ref.Revision, name)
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
// error wrapping ErrTokenizerNotObtained when no source holds it -- also
// wrapping ErrHashMismatch when a source held a copy that does not hash to
// the digest. Mirrors are not consulted: their downloads are bounded to
// max_manifest_bytes, which a tokenizer.json exceeds.
func (f *Fetcher) TokenizerJSON(ctx context.Context, profile chainclient.CurrentProfileSnapshot) ([]byte, error) {
	ref, err := f.tokenizerRef(ctx, profile)
	if err != nil || !ref.IsDeclared() {
		return nil, err
	}
	return f.readPinned(ref, TokenizerJSONPath, ref.SHA256, MaxTokenizerBytes)
}

// TokenizerFiles returns the tokenizer.json TokenizerJSON returns together
// with the tokenizer_config.json of the same snapshot (see TokenizerFiles).
// The tokenizer.json decides: an error obtaining it is returned as
// TokenizerJSON returns it, while a tokenizer_config.json that cannot be
// obtained only leaves Config nil and says why in ConfigNote.
//
// A manifest that pins tokenizer_config.json (role TOKENIZER_CONFIG) has it
// read like tokenizer.json, from <sha256 hex>.tokenizer_config.json in the
// cache and then from the hub snapshot, and only bytes hashing to the
// digest are accepted. A manifest that pins none gets the copy in the hub
// snapshot of its source revision, if there is one: that directory is named
// by the full commit id the manifest commits to, it is the one the verified
// tokenizer.json was read from or would have been, and it is the file the
// engine itself loaded. Such a copy is not cached, having no digest to be
// named by.
func (f *Fetcher) TokenizerFiles(ctx context.Context, profile chainclient.CurrentProfileSnapshot) (TokenizerFiles, error) {
	ref, err := f.tokenizerRef(ctx, profile)
	if err != nil || !ref.IsDeclared() {
		return TokenizerFiles{}, err
	}
	body, err := f.readPinned(ref, TokenizerJSONPath, ref.SHA256, MaxTokenizerBytes)
	if err != nil {
		return TokenizerFiles{}, err
	}
	files := TokenizerFiles{JSON: body}
	if ref.ConfigDeclared() {
		config, err := f.readPinned(ref, TokenizerConfigPath, ref.ConfigSHA256, MaxTokenizerConfigBytes)
		if err != nil {
			files.ConfigNote = err.Error()
		} else {
			files.Config = config
		}
		return files, nil
	}
	for _, hub := range f.cfg.HFHubCacheDirs {
		path := hfSnapshotFilePath(hub, ref, TokenizerConfigPath)
		if path == "" {
			continue
		}
		config, err := readBoundedFile(path, MaxTokenizerConfigBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			files.ConfigNote = fmt.Sprintf("unpinned %s at %s: %v", TokenizerConfigPath, path, err)
			continue
		}
		files.Config = config
		files.ConfigNote = fmt.Sprintf("%s is not pinned by the manifest; read from the hub snapshot of %s@%s", TokenizerConfigPath, ref.RepoID, ref.Revision)
		return files, nil
	}
	return files, nil
}

func (f *Fetcher) tokenizerRef(ctx context.Context, profile chainclient.CurrentProfileSnapshot) (TokenizerRef, error) {
	var ref TokenizerRef
	if _, err := f.fetch(ctx, profile, func(body []byte) (*Manifest, error) {
		var err error
		ref, err = VerifyTokenizerRef(body, profile.ManifestHash)
		return nil, err
	}); err != nil {
		return TokenizerRef{}, err
	}
	return ref, nil
}

// readPinned reads the snapshot file name pinned at digest: from the cache as
// <digest hex>.<name>, then from each hub cache's snapshot of ref, writing a
// copy found there to the cache.
func (f *Fetcher) readPinned(ref TokenizerRef, name string, digest [32]byte, limit int64) ([]byte, error) {
	digestHex := hex.EncodeToString(digest[:])
	var failures []string
	mismatch := false
	cachePath := ""
	if f.cfg.CacheDir != "" {
		cachePath = filepath.Join(f.cfg.CacheDir, digestHex+"."+name)
		body, err := readBoundedFile(cachePath, limit)
		switch {
		case errors.Is(err, os.ErrNotExist):
			failures = append(failures, "cache: no "+digestHex+"."+name)
		case err != nil:
			failures = append(failures, fmt.Sprintf("cache: %v", err))
		default:
			if err := verifyPinned(name, digest, body); err == nil {
				return body, nil
			}
			// A cached copy that no longer verifies is dropped.
			_ = os.Remove(cachePath)
			mismatch = true
			failures = append(failures, "cache: copy does not hash to the manifest digest")
		}
	}
	for _, hub := range f.cfg.HFHubCacheDirs {
		path := hfSnapshotFilePath(hub, ref, name)
		if path == "" {
			failures = append(failures, fmt.Sprintf("hf hub cache %s: source %q@%q names no snapshot", hub, ref.RepoID, ref.Revision))
			continue
		}
		body, err := readBoundedFile(path, limit)
		if err != nil {
			failures = append(failures, fmt.Sprintf("hf hub cache %s: %v", path, err))
			continue
		}
		if err := verifyPinned(name, digest, body); err != nil {
			mismatch = true
			failures = append(failures, fmt.Sprintf("hf hub cache %s: %v", path, err))
			continue
		}
		if cachePath != "" {
			// A cache write failure does not fail the read.
			_ = writeCacheFile(f.cfg.CacheDir, cachePath, body)
		}
		return body, nil
	}
	notObtained := ErrTokenizerNotObtained
	if name != TokenizerJSONPath {
		notObtained = fmt.Errorf("%s not obtained", name)
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("%w: sha256:%s: no cache or hf hub cache is configured", notObtained, digestHex)
	}
	if mismatch {
		// Both: no source held it, and at least one held a different file.
		return nil, fmt.Errorf("%w: %w: sha256:%s: %s", notObtained, ErrHashMismatch, digestHex, strings.Join(failures, "; "))
	}
	return nil, fmt.Errorf("%w: sha256:%s: %s", notObtained, digestHex, strings.Join(failures, "; "))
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
