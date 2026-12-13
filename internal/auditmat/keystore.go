// Package auditmat is the Worker side of the V1 audit material plane (C4):
// it keeps the per-object audit key of every sampled task until the audit
// concludes, packs, seals and uploads the material, checks the Task Builder's
// signed receipt, rescues the lock on chain when the Builder does not, serves
// the key back to a Task Builder, and destroys everything at the end.
//
// The whole package is inert unless audit_material.enabled is set; nothing in
// it runs on the inference or first-token path.
package auditmat

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/TrueOpen/wire/auditmaterial"
)

// DefaultKeyDir is the production key location (C4 design §1.2 第 2 条).
const DefaultKeyDir = "/mnt/trueopen-ramfs/audit-keys"

var (
	// ErrNotRAMFS means the key directory is not on a ramfs mount, which can
	// be swapped out to disk; the feature refuses to start.
	ErrNotRAMFS = errors.New("auditmat: key directory is not on a ramfs mount")
	// ErrKeyNotFound means no key with that fingerprint is retained.
	ErrKeyNotFound = errors.New("auditmat: audit key not retained")
)

// KeyStore keeps (K_obj, IV_0), the signed receipt and the sealed envelope of
// each sampled task under <dir>/<task_id hex>/, one set per key fingerprint
// (a task has a second key when it re-uploads). Directories are 0700 and files
// 0600; key files are created O_EXCL and never rewritten; destroy overwrites
// every file with zeros before unlinking it.
type KeyStore struct {
	dir string
	mu  sync.Mutex
}

// RAMFSCheck tells whether dir lies on a ramfs mount according to the mount
// table at mountsPath (normally /proc/mounts).
func RAMFSCheck(dir, mountsPath string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	f, err := os.Open(mountsPath)
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrNotRAMFS, mountsPath, err)
	}
	defer f.Close()
	best, bestType := "", ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		mount := unescapeMount(fields[1])
		if mount == abs || strings.HasPrefix(abs, strings.TrimSuffix(mount, "/")+"/") || mount == "/" {
			if len(mount) >= len(best) {
				best, bestType = mount, fields[2]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if bestType != "ramfs" {
		return fmt.Errorf("%w: %s is on %q (mount %q)", ErrNotRAMFS, abs, bestType, best)
	}
	return nil
}

func unescapeMount(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// OpenKeyStore opens (creating, 0700) the key directory. Unless
// allowNonRAMFS is set — tests only, never in production configuration — the
// directory must be on a ramfs mount.
func OpenKeyStore(dir string, allowNonRAMFS bool) (*KeyStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("auditmat: key directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if !allowNonRAMFS {
		if err := RAMFSCheck(dir, "/proc/mounts"); err != nil {
			return nil, err
		}
	}
	return &KeyStore{dir: dir}, nil
}

func taskDirName(taskID [32]byte) string { return hex.EncodeToString(taskID[:]) }

func (s *KeyStore) taskDir(taskID [32]byte) string { return filepath.Join(s.dir, taskDirName(taskID)) }

func fpName(fp [32]byte) string { return hex.EncodeToString(fp[:]) }

// PutKey retains a key under its fingerprint. A second put of the same key is
// a no-op; a different key can never overwrite a retained one.
func (s *KeyStore) PutKey(chainID string, taskID [32]byte, key auditmaterial.Key) ([32]byte, error) {
	fp := auditmaterial.Fingerprint(chainID, taskID, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fp, err
	}
	path := filepath.Join(dir, fpName(fp)+".key")
	raw := key.Bytes()
	defer auditmaterial.ZeroBytes(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fp, nil // same fingerprint, same key
	}
	if err != nil {
		return fp, err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return fp, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fp, err
	}
	if err := f.Close(); err != nil {
		return fp, err
	}
	return fp, syncDir(dir)
}

// Key returns the retained key with fingerprint fp. The caller zeroes it.
func (s *KeyStore) Key(chainID string, taskID, fp [32]byte) (auditmaterial.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.taskDir(taskID), fpName(fp)+".key"))
	if errors.Is(err, os.ErrNotExist) {
		return auditmaterial.Key{}, ErrKeyNotFound
	}
	if err != nil {
		return auditmaterial.Key{}, err
	}
	defer auditmaterial.ZeroBytes(raw)
	key, err := auditmaterial.KeyFromBytes(raw)
	if err != nil {
		return auditmaterial.Key{}, err
	}
	if auditmaterial.Fingerprint(chainID, taskID, key) != fp {
		key.Zero()
		return auditmaterial.Key{}, fmt.Errorf("auditmat: retained key does not match its fingerprint")
	}
	return key, nil
}

// Fingerprints lists the fingerprints retained for a task.
func (s *KeyStore) Fingerprints(taskID [32]byte) ([][32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.taskDir(taskID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out [][32]byte
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".key")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(name)
		if err != nil || len(raw) != 32 {
			continue
		}
		var fp [32]byte
		copy(fp[:], raw)
		out = append(out, fp)
	}
	return out, nil
}

// writeReplace writes data to path atomically (temp, fsync, rename, fsync dir).
func writeReplace(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// PutReceipt durably stores the accepted signed receipt (protobuf bytes) of
// the key with fingerprint fp.
func (s *KeyStore) PutReceipt(taskID, fp [32]byte, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeReplace(filepath.Join(dir, fpName(fp)+".receipt"), raw)
}

// Receipt reads the stored receipt of fingerprint fp.
func (s *KeyStore) Receipt(taskID, fp [32]byte) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.taskDir(taskID), fpName(fp)+".receipt"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return raw, err == nil, err
}

// PutEnvelope keeps the sealed envelope of fingerprint fp, so the same bytes
// can be uploaded again after a storage failure (C4 §1.3).
func (s *KeyStore) PutEnvelope(taskID, fp [32]byte, envelope []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeReplace(filepath.Join(dir, fpName(fp)+".enc"), envelope)
}

// Envelope reads the kept envelope of fingerprint fp.
func (s *KeyStore) Envelope(taskID, fp [32]byte) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.taskDir(taskID), fpName(fp)+".enc"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return raw, err == nil, err
}

// Tasks lists every task with retained material, in name order.
func (s *KeyStore) Tasks() ([][32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out [][32]byte
	for _, n := range names {
		raw, err := hex.DecodeString(n)
		if err != nil || len(raw) != 32 {
			continue
		}
		var id [32]byte
		copy(id[:], raw)
		out = append(out, id)
	}
	return out, nil
}

// Destroy overwrites every retained file of a task with zeros, fsyncs it,
// unlinks it and removes the task directory.
func (s *KeyStore) Destroy(taskID [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var firstErr error
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if err := zeroFile(path); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
		firstErr = err
	}
	if firstErr == nil {
		firstErr = syncDir(s.dir)
	}
	return firstErr
}

func zeroFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	zero := make([]byte, 32<<10)
	for left := info.Size(); left > 0; {
		n := min(left, int64(len(zero)))
		if _, err := f.Write(zero[:n]); err != nil {
			return err
		}
		left -= n
	}
	return f.Sync()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
