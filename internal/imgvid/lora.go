package imgvid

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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LoRA files in image orders (wire docs/ANCHOR_DIFFUSION_LORA_V1.md): an entry whose order_input carries a lora
// block of form imgvid-lora-v1 takes a six-member input, the imgvid-ref-v1 input plus loras, a list of
// {sha256, scale_milli} in application order. The file itself is never in the input: it is named by the SHA-256 of
// its canonical bytes, fetched by the Worker and every panel member from the Task Builders' LoRA stores (the panel
// member also from the Worker), and read by the checker from a local directory as <sha256>.safetensors. Cortex never
// parses a LoRA file; the checker owns its rules (section 3).

// LoraForm is the only lora block form.
const LoraForm = "imgvid-lora-v1"

// LoraFileFormat is the only LoRA file format.
const LoraFileFormat = "safetensors-lora-v1"

// LoraSpec is an entry's order_input.lora block. Only the members Cortex acts on are read; the rest (apply, rank,
// dtypes, component, targets) are part of the entry's bytes, and so of its model id, and are the checker's.
type LoraSpec struct {
	Form              string `json:"form"`
	MaxLoras          uint64 `json:"max_loras"`
	ScaleMilliMin     int64  `json:"scale_milli_min"`
	ScaleMilliMax     int64  `json:"scale_milli_max"`
	AllowDefaultScale bool   `json:"allow_default_scale,omitempty"`
	Apply             string `json:"apply"`
	File              struct {
		Format   string `json:"format"`
		MaxBytes int64  `json:"max_bytes"`
	} `json:"file"`
}

func (l *LoraSpec) validate() error {
	if l.Form != LoraForm {
		return fmt.Errorf("form %q is not supported", l.Form)
	}
	if l.MaxLoras == 0 {
		return errors.New("max_loras is 0")
	}
	if l.ScaleMilliMax < l.ScaleMilliMin {
		return errors.New("the scale_milli range is empty")
	}
	if strings.TrimSpace(l.Apply) == "" {
		return errors.New("no apply")
	}
	if l.File.Format != LoraFileFormat {
		return fmt.Errorf("file.format %q is not supported", l.File.Format)
	}
	if l.File.MaxBytes <= 0 {
		return errors.New("file.max_bytes must be positive")
	}
	return nil
}

// The rejection reasons the lora form adds, in the order they are checked (section 2 step 3); ReasonLoraCount is
// also the request refusal of section 4.
const (
	ReasonLoraHashFormat = "lora_hash_format"
	ReasonLoraScaleRange = "lora_scale_range"
	ReasonLoraDuplicate  = "lora_duplicate"
	ReasonLoraCount      = "lora_count"
)

// LoraRef is one element of an order's loras member, and of the checker request's.
type LoraRef struct {
	SHA256     string `json:"sha256"`
	ScaleMilli int64  `json:"scale_milli"`
}

var loraInputKeys = []string{"prompt", "negative_prompt", "seed", "guidance_milli", "reference_images", "loras"}

// loraElement is one element as typed: the hash string and the scale's integer text, which may lie beyond 64 bits.
type loraElement struct {
	sha256       string
	scale        string
	scaleOmitted bool
}

// parseLoraElements applies the wrong_type rule to the loras member: an array (null is not one) of objects with
// exactly the members sha256, a string, and scale_milli, a JSON integer, no member twice.
func parseLoraElements(raw json.RawMessage) ([]loraElement, bool) {
	return parseLoraElementsWithOptions(raw, false)
}

func parseLoraElementsWithOptions(raw json.RawMessage, allowDefaultScale bool) ([]loraElement, bool) {
	text := bytes.TrimSpace(raw)
	var items []json.RawMessage
	if len(text) == 0 || text[0] != '[' || json.Unmarshal(text, &items) != nil {
		return nil, false
	}
	out := make([]loraElement, 0, len(items))
	for _, item := range items {
		item = bytes.TrimSpace(item)
		if len(item) == 0 || item[0] != '{' {
			return nil, false
		}
		members, err := objectMembers(item) // refuses a member named twice
		if err != nil {
			return nil, false
		}
		for k := range members {
			if k != "sha256" && k != "scale_milli" {
				return nil, false
			}
		}
		hash, okHash := members["sha256"]
		if !okHash {
			return nil, false
		}
		var element loraElement
		if !isJSONString(hash) || json.Unmarshal(hash, &element.sha256) != nil {
			return nil, false
		}
		scale, okScale := members["scale_milli"]
		if !okScale || (allowDefaultScale && bytes.Equal(bytes.TrimSpace(scale), []byte("null"))) {
			if !allowDefaultScale {
				return nil, false
			}
			element.scaleOmitted = true
		} else {
			if !looksLikeInteger(scale) {
				return nil, false
			}
			element.scale = string(bytes.TrimSpace(scale))
		}
		out = append(out, element)
	}
	return out, true
}

// checkLoras applies the rules after the reference images, each over the whole array: hash format, scale range
// (an integer beyond 64 bits is out of range), duplicate, count.
func checkLoras(elements []loraElement, spec *LoraSpec) ([]LoraRef, error) {
	return checkLorasWithOptions(elements, spec, false)
}

func checkLorasWithOptions(elements []loraElement, spec *LoraSpec, allowDefaultScale bool) ([]LoraRef, error) {
	for _, element := range elements {
		if !IsLoraHash(element.sha256) {
			return nil, &InputError{ReasonLoraHashFormat}
		}
	}
	out := make([]LoraRef, 0, len(elements))
	for _, element := range elements {
		if allowDefaultScale && element.scaleOmitted {
			out = append(out, LoraRef{SHA256: element.sha256, ScaleMilli: 0})
			continue
		}
		scale, err := strconv.ParseInt(element.scale, 10, 64)
		if err != nil || scale < spec.ScaleMilliMin || scale > spec.ScaleMilliMax {
			return nil, &InputError{ReasonLoraScaleRange}
		}
		out = append(out, LoraRef{SHA256: element.sha256, ScaleMilli: scale})
	}
	seen := map[string]bool{}
	for _, lora := range out {
		if seen[lora.SHA256] {
			return nil, &InputError{ReasonLoraDuplicate}
		}
		seen[lora.SHA256] = true
	}
	if uint64(len(out)) > spec.MaxLoras {
		return nil, &InputError{ReasonLoraCount}
	}
	return out, nil
}

// IsLoraHash reports whether s names a LoRA file: 64 lowercase hex digits, no 0x.
func IsLoraHash(s string) bool { return len(s) == 64 && isLowerHex(s) }

// LoraFileName is the name a LoRA file has in a local LoRA directory, the one the checker and the ivc service read.
func LoraFileName(sha256Hex string) string { return sha256Hex + ".safetensors" }

// LoraSource is one place a LoRA file can be read from, by its hash. Open returns the body; the caller bounds it
// and hashes it, so a source is never trusted for the bytes.
type LoraSource struct {
	Name string
	Open func(ctx context.Context, sha256Hex string) (io.ReadCloser, error)
}

// ErrLoraUnavailable is returned when no source served a LoRA file that hashes to its name within the size bound.
var ErrLoraUnavailable = errors.New("no source served the LoRA file")

// FetchLoraFile makes <dir>/<sha256>.safetensors hold the LoRA file named sha256Hex, trying the sources in order
// and keeping the first body that is at most maxBytes long and hashes to the name. A file already there with the
// right hash and size is kept and no source is asked. The file is written to a temporary name and renamed, so a
// reader never sees a partial file. It returns the path, an error wrapping ErrLoraUnavailable when no source
// served the file, or another error for this node's own failure (its disk, a cancelled ctx).
func FetchLoraFile(ctx context.Context, dir, sha256Hex string, maxBytes int64, sources []LoraSource) (string, error) {
	return fetchLoraFile(ctx, dir, sha256Hex, maxBytes, sources, false)
}

// FetchLoraFileRetrying is FetchLoraFile for a panel member: when no source
// served the file and a source's failure may pass (a refusal while the
// Worker's chain view catches up, a 503, a dropped connection), the sources
// are asked again with backoff until ctx's deadline, leaving out those that
// failed for good (a 404, bytes of another hash, too many bytes). Without a
// deadline it asks once.
func FetchLoraFileRetrying(ctx context.Context, dir, sha256Hex string, maxBytes int64, sources []LoraSource) (string, error) {
	return fetchLoraFile(ctx, dir, sha256Hex, maxBytes, sources, true)
}

func fetchLoraFile(ctx context.Context, dir, sha256Hex string, maxBytes int64, sources []LoraSource, retry bool) (string, error) {
	if !IsLoraHash(sha256Hex) {
		return "", fmt.Errorf("%q is not a LoRA file name", sha256Hex)
	}
	if maxBytes <= 0 {
		return "", errors.New("no LoRA file size bound")
	}
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("no local LoRA directory")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", &localIOError{err}
	}
	path := filepath.Join(dir, LoraFileName(sha256Hex))
	if LoraFileMatches(path, sha256Hex, maxBytes) {
		// Kept: mark it used, so a cache pruned by age keeps what is in use.
		now := time.Now()
		_ = os.Chtimes(path, now, now)
		return path, nil
	}
	var failures []string
	_, bounded := ctx.Deadline()
	delay := readRetryFirst
	for pass := 1; ; pass++ {
		failures = failures[:0]
		var again []LoraSource
		for i, source := range sources {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			// Under a deadline each source gets an equal share of what is left, so
			// one slow source cannot spend the time the others would have needed.
			sourceCtx, cancel := ctx, context.CancelFunc(func() {})
			if deadline, ok := ctx.Deadline(); ok && len(sources)-i > 1 {
				sourceCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(sources)-i))
			}
			err := fetchLoraFrom(sourceCtx, source, dir, path, sha256Hex, maxBytes)
			cancel()
			if err == nil {
				return path, nil
			}
			var local *localIOError
			if errors.As(err, &local) {
				return "", err
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			failures = append(failures, source.Name+": "+err.Error())
			if retryableRead(err) {
				again = append(again, source)
			}
		}
		if !retry || !bounded || len(again) == 0 {
			break
		}
		if deadline, _ := ctx.Deadline(); time.Until(deadline) <= delay {
			failures = append(failures, fmt.Sprintf("gave up at the fetch deadline after %d passes", pass))
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
		delay = min(2*delay, readRetryMax)
		sources = again
	}
	if len(failures) == 0 {
		return "", fmt.Errorf("%w %s: no source to ask", ErrLoraUnavailable, sha256Hex)
	}
	return "", fmt.Errorf("%w %s (%s)", ErrLoraUnavailable, sha256Hex, strings.Join(failures, "; "))
}

// LoraFileMatches reports whether path holds a file of at most maxBytes bytes whose SHA-256 is sha256Hex.
func LoraFileMatches(path, sha256Hex string, maxBytes int64) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return false
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return false
	}
	return hex.EncodeToString(digest.Sum(nil)) == sha256Hex
}

// localWriter marks a write failure as this node's own, so io.Copy's error says which side failed.
type localWriter struct{ w io.Writer }

func (l localWriter) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if err != nil {
		err = &localIOError{err}
	}
	return n, err
}

func fetchLoraFrom(ctx context.Context, source LoraSource, dir, path, sha256Hex string, maxBytes int64) error {
	if source.Open == nil {
		return finalRead("source has no reader")
	}
	body, err := source.Open(ctx, sha256Hex)
	if err != nil {
		return err
	}
	defer body.Close()
	tmp, err := os.CreateTemp(dir, LoraFileName(sha256Hex)+".*.tmp")
	if err != nil {
		return &localIOError{err}
	}
	defer os.Remove(tmp.Name())
	digest := sha256.New()
	// One byte past the bound, so a body that would have been cut is refused rather than hashed short.
	n, err := io.Copy(localWriter{io.MultiWriter(tmp, digest)}, io.LimitReader(body, maxBytes+1))
	if err != nil {
		tmp.Close()
		return err
	}
	if n > maxBytes {
		tmp.Close()
		return finalRead("served more than the entry's %d bytes", maxBytes)
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != sha256Hex {
		tmp.Close()
		return finalRead("served %d bytes hashing to %s", n, got)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return &localIOError{err}
	}
	if err := tmp.Close(); err != nil {
		return &localIOError{err}
	}
	// The ivc service or the checker may run as another user: the file is readable by others, as the weights
	// themselves are.
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return &localIOError{err}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return &localIOError{err}
	}
	return nil
}

// LoraFileHandler serves GET and HEAD /lora/<sha256> from dir, the Worker's LoRA directory: the file
// <dir>/<sha256>.safetensors, or 404. The name is checked to be 64 lowercase hex before the directory is read, so
// no request names anything but a LoRA file. Files are only ever placed there by FetchLoraFile, under their hash;
// a member hashes what it gets in any case.
func LoraFileHandler(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, loraRoute)
		if !ok || !IsLoraHash(name) || strings.TrimSpace(dir) == "" {
			http.NotFound(w, r)
			return
		}
		file, err := os.Open(filepath.Join(dir, LoraFileName(name)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "", info.ModTime(), file)
	})
}
