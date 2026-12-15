package modelmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// ChatTemplateFiles are the manifest artifact paths a chat template is read
// from, in order: a separate template file, or the chat_template of the
// tokenizer configuration.
var ChatTemplateFiles = []string{"chat_template.jinja", "chat_template.json", "tokenizer_config.json"}

// MaxChatTemplateFileBytes bounds a chat template file read.
const MaxChatTemplateFileBytes = 8 << 20

// ErrNoChatTemplate is a manifest that pins no chat template file.
var ErrNoChatTemplate = errors.New("the model manifest pins no chat template file")

// ChatTemplate returns the chat template text the profile's manifest pins
// (every template of the file, joined), read from the cache (as
// <sha256 hex>.<file name>) or the Hugging Face hub cache snapshot vLLM
// loaded, and accepted only when it hashes to the manifest's digest. A V1
// Verifier checks it for clock dependence before it declares verification
// support (package C round 5; wire dispatch.ChatTemplateTimeDependent).
func (f *Fetcher) ChatTemplate(ctx context.Context, profile chainclient.CurrentProfileSnapshot) (string, error) {
	var files []ArtifactFile
	var source struct{ RepoID, RepoType, Revision string }
	if _, err := f.fetch(ctx, profile, func(body []byte) (*Manifest, error) {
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
		digest := Hash(body)
		if !bytes.Equal(digest[:], profile.ManifestHash) {
			return nil, fmt.Errorf("%w: got %s, chain has %s", ErrHashMismatch, digest, profile.ManifestHash.Hex())
		}
		if err := json.Unmarshal(body, &top); err != nil {
			return nil, fmt.Errorf("%w: parse manifest artifacts: %v", ErrInvalid, err)
		}
		files = top.Artifacts.Files
		source.RepoID, source.RepoType, source.Revision = top.Source.RepoID, top.Source.RepoType, top.Source.Revision
		return nil, nil
	}); err != nil {
		return "", err
	}
	for _, name := range ChatTemplateFiles {
		for _, file := range files {
			if file.Path != name {
				continue
			}
			digestHex, ok := strings.CutPrefix(file.Digest, "sha256:")
			if !ok || !isLowerHex(digestHex, 64) {
				return "", fmt.Errorf("%w: %s digest %q is not sha256:<64 hex>", ErrInvalid, name, file.Digest)
			}
			body, err := f.pinnedFile(digestHex, name, TokenizerRef{RepoID: source.RepoID, RepoType: source.RepoType, Revision: source.Revision})
			if err != nil {
				return "", err
			}
			return ExtractChatTemplate(name, body)
		}
	}
	return "", ErrNoChatTemplate
}

// pinnedFile reads a manifest-pinned file from the cache or the hub cache.
func (f *Fetcher) pinnedFile(digestHex, name string, ref TokenizerRef) ([]byte, error) {
	verify := func(body []byte) bool {
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:]) == digestHex
	}
	var failures []string
	if f.cfg.CacheDir != "" {
		path := filepath.Join(f.cfg.CacheDir, digestHex+"."+name)
		if body, err := readBoundedFile(path, MaxChatTemplateFileBytes); err == nil && verify(body) {
			return body, nil
		} else if err != nil {
			failures = append(failures, "cache: "+err.Error())
		} else {
			failures = append(failures, "cache: copy does not hash to the manifest digest")
		}
	}
	for _, hub := range f.cfg.HFHubCacheDirs {
		snapshot := hfSnapshotPath(hub, ref)
		if snapshot == "" {
			continue
		}
		path := filepath.Join(filepath.Dir(snapshot), name)
		body, err := readBoundedFile(path, MaxChatTemplateFileBytes)
		if err != nil {
			failures = append(failures, "hf hub cache: "+err.Error())
			continue
		}
		if !verify(body) {
			failures = append(failures, "hf hub cache "+path+": does not hash to the manifest digest")
			continue
		}
		return body, nil
	}
	return nil, fmt.Errorf("chat template file %s (sha256:%s) not obtained: %s", name, digestHex, strings.Join(failures, "; "))
}

// ExtractChatTemplate returns the template text of a chat template file:
// the file itself (.jinja), or the chat_template member, a string or a list
// of {name, template} (every template joined).
func ExtractChatTemplate(name string, body []byte) (string, error) {
	if strings.HasSuffix(name, ".jinja") {
		return string(body), nil
	}
	var doc struct {
		ChatTemplate json.RawMessage `json:"chat_template"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("%s: %v", name, err)
	}
	if len(doc.ChatTemplate) == 0 || string(doc.ChatTemplate) == "null" {
		return "", fmt.Errorf("%w: %s has no chat_template", ErrNoChatTemplate, name)
	}
	var text string
	if err := json.Unmarshal(doc.ChatTemplate, &text); err == nil {
		return text, nil
	}
	var named []struct {
		Template string `json:"template"`
	}
	if err := json.Unmarshal(doc.ChatTemplate, &named); err != nil {
		return "", fmt.Errorf("%s chat_template: %v", name, err)
	}
	parts := make([]string, 0, len(named))
	for _, n := range named {
		parts = append(parts, n.Template)
	}
	return strings.Join(parts, "\n"), nil
}
