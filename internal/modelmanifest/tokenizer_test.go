package modelmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// The testnet Qwen3.8-27B-FP8 manifest pins tokenizer.json at
// sha256:0997f410...b9f3, the digest of the file in Qwen/Qwen3.8-27B-FP8 at
// revision 017b9c7a..., and that is the snapshot a hub cache keeps it under.
func TestVerifyTokenizerRefReadsTheTestnetManifest(t *testing.T) {
	body := testnetManifest(t)
	ref, err := VerifyTokenizerRef(body, hashBytes(body))
	if err != nil {
		t.Fatal(err)
	}
	if !ref.IsDeclared() || hex.EncodeToString(ref.SHA256[:]) != "0997f410c57a1f4e53b09e4be8f4a172d90edd9564368fb0847030937229b9f3" {
		t.Fatalf("ref = %+v, want the pinned tokenizer.json digest", ref)
	}
	// tokenizer_config.json is pinned too (role TOKENIZER_CONFIG).
	if !ref.ConfigDeclared() || hex.EncodeToString(ref.ConfigSHA256[:]) != "b11349aafa7cdc6a320767cf7ceb29ed82f7eda5d65e8e0819e76f0ce947bf27" {
		t.Fatalf("ref = %+v, want the pinned tokenizer_config.json digest", ref)
	}
	want := filepath.Join("/hub", "models--Qwen--Qwen3.8-27B-FP8", "snapshots", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a", "tokenizer.json")
	if got := hfSnapshotPath("/hub", ref); got != want {
		t.Fatalf("snapshot path = %q, want %q", got, want)
	}
	if _, err := VerifyTokenizerRef(append(body, '\n'), hashBytes(body)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("tampered manifest: %v", err)
	}
}

func manifestWithTokenizer(files, repoID, revision string) ([]byte, chainclient.ProtoBytes32) {
	body := fmt.Appendf(nil, `{"artifacts":{"files":[%s]},"source":{"repo_id":%q,"repo_type":"model","revision":%q}}`, files, repoID, revision)
	return body, hashBytes(body)
}

func tokenizerFileEntry(path, role string, digest [32]byte) string {
	return fmt.Sprintf(`{"digest":"sha256:%s","path":%q,"role":%q,"size_bytes":1}`, hex.EncodeToString(digest[:]), path, role)
}

func TestVerifyTokenizerRefShapes(t *testing.T) {
	digest := sha256.Sum256([]byte(`{"model":{}}`))
	revision := "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a"
	t.Run("no tokenizer.json is a declared absence", func(t *testing.T) {
		body, hash := manifestWithTokenizer(tokenizerFileEntry("vocab.json", "TOKENIZER", digest), "Org/Model", revision)
		ref, err := VerifyTokenizerRef(body, hash)
		if err != nil || ref.IsDeclared() {
			t.Fatalf("ref = %+v, %v; want a declared absence", ref, err)
		}
	})
	t.Run("tokenizer.json under another role is not it", func(t *testing.T) {
		body, hash := manifestWithTokenizer(tokenizerFileEntry("tokenizer.json", "OTHER_REQUIRED", digest), "Org/Model", revision)
		if ref, err := VerifyTokenizerRef(body, hash); err != nil || ref.IsDeclared() {
			t.Fatalf("ref = %+v, %v; want a declared absence", ref, err)
		}
	})
	t.Run("listed twice is invalid", func(t *testing.T) {
		entry := tokenizerFileEntry("tokenizer.json", "TOKENIZER", digest)
		body, hash := manifestWithTokenizer(entry+","+entry, "Org/Model", revision)
		if _, err := VerifyTokenizerRef(body, hash); !errors.Is(err, ErrInvalid) {
			t.Fatalf("duplicate entry: %v, want ErrInvalid", err)
		}
	})
	t.Run("a source that names no snapshot", func(t *testing.T) {
		for _, source := range [][2]string{
			{"../etc", revision}, {"Org/../x", revision}, {"Org/Model/extra", revision}, {"Model", revision},
			{"Org/Model", "main"}, {"Org/Model", "017B9C7AF6B5689D5DD426A76E0BC077EB5CA20A"},
		} {
			body, hash := manifestWithTokenizer(tokenizerFileEntry("tokenizer.json", "TOKENIZER", digest), source[0], source[1])
			ref, err := VerifyTokenizerRef(body, hash)
			if err != nil {
				t.Fatal(err)
			}
			if path := hfSnapshotPath("/hub", ref); path != "" {
				t.Errorf("source %q@%q named snapshot %q", source[0], source[1], path)
			}
		}
	})
}

// tokenizerChain writes a manifest pinning tokenizerBytes as tokenizer.json
// of Org/Model@revision into the manifest cache and returns the chain profile
// that commits to it.
func tokenizerChain(t *testing.T, cache string, tokenizerBytes []byte) (chainclient.CurrentProfileSnapshot, string) {
	t.Helper()
	digest := sha256.Sum256(tokenizerBytes)
	body, hash := manifestWithTokenizer(tokenizerFileEntry("tokenizer.json", "TOKENIZER", digest), "Org/Model", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a")
	if err := os.WriteFile(filepath.Join(cache, hash.Hex()+".json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	return chainclient.CurrentProfileSnapshot{ManifestHash: hash}, hex.EncodeToString(digest[:])
}

func writeSnapshot(t *testing.T, hub string, body []byte) string {
	t.Helper()
	dir := filepath.Join(hub, "models--Org--Model", "snapshots", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tokenizer.json")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFetcherTokenizerJSON(t *testing.T) {
	tokenizer := []byte(`{"model":{"type":"BPE","vocab":{"a":0}},"decoder":{"type":"ByteLevel"}}`)
	t.Run("from the hub snapshot, then cached", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain, digestHex := tokenizerChain(t, cache, tokenizer)
		writeSnapshot(t, hub, tokenizer)
		fetcher, server := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{" " + hub + " "}})
		got, err := fetcher.TokenizerJSON(context.Background(), chain)
		if err != nil || !bytes.Equal(got, tokenizer) {
			t.Fatalf("TokenizerJSON() = %q, %v", got, err)
		}
		if stored, err := os.ReadFile(filepath.Join(cache, digestHex+".tokenizer.json")); err != nil || !bytes.Equal(stored, tokenizer) {
			t.Fatalf("verified tokenizer was not cached: %v", err)
		}
		if len(server.paths()) != 0 {
			t.Fatalf("tokenizer read reached the network: %v", server.paths())
		}
	})
	t.Run("a hand-placed cache copy needs no hub", func(t *testing.T) {
		cache := t.TempDir()
		chain, digestHex := tokenizerChain(t, cache, tokenizer)
		if err := os.WriteFile(filepath.Join(cache, digestHex+".tokenizer.json"), tokenizer, 0o644); err != nil {
			t.Fatal(err)
		}
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache})
		if got, err := fetcher.TokenizerJSON(context.Background(), chain); err != nil || !bytes.Equal(got, tokenizer) {
			t.Fatalf("TokenizerJSON() = %q, %v", got, err)
		}
	})
	t.Run("copies that do not hash to the digest are refused", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain, digestHex := tokenizerChain(t, cache, tokenizer)
		cached := filepath.Join(cache, digestHex+".tokenizer.json")
		if err := os.WriteFile(cached, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeSnapshot(t, hub, append([]byte(" "), tokenizer...))
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		if got, err := fetcher.TokenizerJSON(context.Background(), chain); !errors.Is(err, ErrTokenizerNotObtained) || !errors.Is(err, ErrHashMismatch) || got != nil {
			t.Fatalf("TokenizerJSON() = %q, %v; want ErrTokenizerNotObtained and ErrHashMismatch", got, err)
		}
		if _, err := os.Stat(cached); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a cached copy that does not verify was kept: %v", err)
		}
	})
	t.Run("no source configured", func(t *testing.T) {
		cache := t.TempDir()
		chain, _ := tokenizerChain(t, cache, tokenizer)
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{t.TempDir()}})
		_, err := fetcher.TokenizerJSON(context.Background(), chain)
		if !errors.Is(err, ErrTokenizerNotObtained) || errors.Is(err, ErrHashMismatch) {
			t.Fatalf("TokenizerJSON() error = %v; want ErrTokenizerNotObtained only", err)
		}
	})
	t.Run("a manifest that pins none", func(t *testing.T) {
		cache := t.TempDir()
		body, hash := manifestWithTokenizer("", "Org/Model", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a")
		if err := os.WriteFile(filepath.Join(cache, hash.Hex()+".json"), body, 0o644); err != nil {
			t.Fatal(err)
		}
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache})
		got, err := fetcher.TokenizerJSON(context.Background(), chainclient.CurrentProfileSnapshot{ManifestHash: hash})
		if err != nil || got != nil {
			t.Fatalf("TokenizerJSON() = %q, %v; want (nil, nil)", got, err)
		}
	})
}

// tokenizerConfigChain is tokenizerChain whose manifest also pins configBytes
// as tokenizer_config.json when pinConfig.
func tokenizerConfigChain(t *testing.T, cache string, tokenizerBytes, configBytes []byte, pinConfig bool) chainclient.CurrentProfileSnapshot {
	t.Helper()
	files := tokenizerFileEntry("tokenizer.json", "TOKENIZER", sha256.Sum256(tokenizerBytes))
	if pinConfig {
		files += "," + tokenizerFileEntry("tokenizer_config.json", "TOKENIZER_CONFIG", sha256.Sum256(configBytes))
	}
	body, hash := manifestWithTokenizer(files, "Org/Model", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a")
	if err := os.WriteFile(filepath.Join(cache, hash.Hex()+".json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	return chainclient.CurrentProfileSnapshot{ManifestHash: hash}
}

func writeSnapshotFile(t *testing.T, hub, name string, body []byte) {
	t.Helper()
	dir := filepath.Join(hub, "models--Org--Model", "snapshots", "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TokenizerFiles returns tokenizer.json as TokenizerJSON does, with the
// tokenizer_config.json of the same snapshot: hash-checked when the manifest
// pins it, read beside the snapshot's tokenizer.json when it does not, and
// never a reason to fail the tokenizer.json.
func TestFetcherTokenizerFiles(t *testing.T) {
	tokenizer := []byte(`{"model":{"type":"BPE","vocab":{"a":0}},"decoder":{"type":"ByteLevel"}}`)
	config := []byte(`{"added_tokens_decoder":{"1":{"content":"<x>","special":true}}}`)
	ctx := context.Background()
	t.Run("pinned config from the hub snapshot, then cached", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain := tokenizerConfigChain(t, cache, tokenizer, config, true)
		writeSnapshotFile(t, hub, "tokenizer.json", tokenizer)
		writeSnapshotFile(t, hub, "tokenizer_config.json", config)
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		files, err := fetcher.TokenizerFiles(ctx, chain)
		if err != nil || !bytes.Equal(files.JSON, tokenizer) || !bytes.Equal(files.Config, config) || files.ConfigNote != "" {
			t.Fatalf("TokenizerFiles() = %+v, %v", files, err)
		}
		digest := sha256.Sum256(config)
		if stored, err := os.ReadFile(filepath.Join(cache, hex.EncodeToString(digest[:])+".tokenizer_config.json")); err != nil || !bytes.Equal(stored, config) {
			t.Fatalf("verified tokenizer_config.json was not cached: %v", err)
		}
	})
	t.Run("pinned config that does not hash is left out, with the reason", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain := tokenizerConfigChain(t, cache, tokenizer, config, true)
		writeSnapshotFile(t, hub, "tokenizer.json", tokenizer)
		writeSnapshotFile(t, hub, "tokenizer_config.json", append([]byte(" "), config...))
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		files, err := fetcher.TokenizerFiles(ctx, chain)
		if err != nil || !bytes.Equal(files.JSON, tokenizer) || files.Config != nil || !strings.Contains(files.ConfigNote, "tokenizer_config.json hashes to") {
			t.Fatalf("TokenizerFiles() = %+v, %v", files, err)
		}
	})
	t.Run("unpinned config is read beside the snapshot's tokenizer.json", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain := tokenizerConfigChain(t, cache, tokenizer, config, false)
		writeSnapshotFile(t, hub, "tokenizer.json", tokenizer)
		writeSnapshotFile(t, hub, "tokenizer_config.json", config)
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		files, err := fetcher.TokenizerFiles(ctx, chain)
		if err != nil || !bytes.Equal(files.Config, config) || !strings.Contains(files.ConfigNote, "not pinned") {
			t.Fatalf("TokenizerFiles() = %+v, %v", files, err)
		}
	})
	t.Run("no config anywhere", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain := tokenizerConfigChain(t, cache, tokenizer, config, false)
		writeSnapshotFile(t, hub, "tokenizer.json", tokenizer)
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		files, err := fetcher.TokenizerFiles(ctx, chain)
		if err != nil || !bytes.Equal(files.JSON, tokenizer) || files.Config != nil || files.ConfigNote != "" {
			t.Fatalf("TokenizerFiles() = %+v, %v", files, err)
		}
	})
	t.Run("tokenizer.json missing fails whatever the config", func(t *testing.T) {
		cache, hub := t.TempDir(), t.TempDir()
		chain := tokenizerConfigChain(t, cache, tokenizer, config, true)
		writeSnapshotFile(t, hub, "tokenizer_config.json", config)
		fetcher, _ := newTestFetcher(t, nil, FetcherConfig{CacheDir: cache, HFHubCacheDirs: []string{hub}})
		if files, err := fetcher.TokenizerFiles(ctx, chain); !errors.Is(err, ErrTokenizerNotObtained) || files.JSON != nil {
			t.Fatalf("TokenizerFiles() = %+v, %v; want ErrTokenizerNotObtained", files, err)
		}
	})
}
