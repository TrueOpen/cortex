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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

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
	// ErrCapacity means the key directory is at its configured limit: no new
	// material is prepared until retained material is released at the end of
	// its audit. Nothing retained is ever evicted to make room.
	ErrCapacity = errors.New("auditmat: key directory is at its capacity limit")
)

// Limits bound the key directory, which lives in RAM (ramfs). Zero means no
// limit. BrakeBPS is the share of either limit, in basis points, from which
// AdmissionBrakeActive reports true so the node stops taking new orders while
// the material already retained still fits (zero means 8000, 80%).
type Limits struct {
	MaxBytes int64
	MaxTasks int
	BrakeBPS uint32
}

// DefaultBrakeBPS engages the admission brake at 80% of a limit (C4 §2.2 第 3 条).
const DefaultBrakeBPS = 8000

// Usage is what the key directory holds.
type Usage struct {
	Bytes int64
	Tasks int
	// Reserved is the room held for accepted orders not yet sampled.
	Reserved     int64
	Reservations int
}

// KeyStore keeps (K_obj, IV_0), the signed receipt and the sealed envelope of
// each sampled task under <dir>/<task_id hex>/, one set per key fingerprint
// (a task has a second key when it re-uploads). Directories are 0700 and files
// 0600; key files are created O_EXCL and never rewritten; destroy overwrites
// every file with zeros before unlinking it.
//
// Within one task and phase the same key and envelope are used for every
// upload attempt (PreparePhase / PhaseMaterial): a retry, or an upload to
// another Task Builder of the task, re-sends the identical envelope, so every
// receipt a Builder signs for the phase names the same bundle hash.
//
// The store tracks its own size against Limits.
type KeyStore struct {
	dir    string
	limits Limits
	mu     sync.Mutex
	used   int64
	sizes  map[[32]byte]int64
	brake  atomic.Bool
	// onBrake, when set, is told when the admission brake engages or releases.
	onBrake func(active bool, u Usage)
	// reservations hold room for the material of accepted orders that may
	// still be sampled (C4 code audit round 2 N5); reserved is their sum.
	reservations map[[32]byte]Reservation
	reserved     int64
}

// Reservation is the room held for one accepted order's audit material until
// the order is sampled (its material then takes the room), or until
// ExpiresHeight, by which its draw has passed.
type Reservation struct {
	Bytes         int64  `json:"bytes"`
	ExpiresHeight uint64 `json:"expires_height"`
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

// OpenKeyStore opens (creating, 0700) the key directory without limits.
// Unless allowNonRAMFS is set — tests only, never in production configuration
// — the directory must be on a ramfs mount.
func OpenKeyStore(dir string, allowNonRAMFS bool) (*KeyStore, error) {
	return OpenKeyStoreWithLimits(dir, allowNonRAMFS, Limits{})
}

// OpenKeyStoreWithLimits opens the key directory and measures what it already
// holds (material retained across a restart counts against the limits).
func OpenKeyStoreWithLimits(dir string, allowNonRAMFS bool, limits Limits) (*KeyStore, error) {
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
	if limits.BrakeBPS == 0 || limits.BrakeBPS > 10_000 {
		limits.BrakeBPS = DefaultBrakeBPS
	}
	ks := &KeyStore{dir: dir, limits: limits, sizes: map[[32]byte]int64{}, reservations: map[[32]byte]Reservation{}}
	if err := ks.measure(); err != nil {
		return nil, err
	}
	if err := ks.loadReservations(); err != nil {
		return nil, err
	}
	ks.updateBrake()
	return ks, nil
}

// measure sums the files of every task directory.
func (s *KeyStore) measure() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, ok := parseTaskDir(e)
		if !ok {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, e.Name()))
		if err != nil {
			return err
		}
		var n int64
		for _, f := range files {
			if info, err := f.Info(); err == nil && info.Mode().IsRegular() {
				n += info.Size()
			}
		}
		s.sizes[id] = n
		s.used += n
	}
	return nil
}

func parseTaskDir(e os.DirEntry) ([32]byte, bool) {
	var id [32]byte
	if !e.IsDir() {
		return id, false
	}
	raw, err := hex.DecodeString(e.Name())
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != e.Name() {
		return id, false
	}
	copy(id[:], raw)
	return id, true
}

// Dir is the key directory.
func (s *KeyStore) Dir() string { return s.dir }

// SetBrakeObserver registers the function told when the admission brake
// engages or releases. It is called with the store locked and must not call
// back into the store.
func (s *KeyStore) SetBrakeObserver(fn func(active bool, u Usage)) {
	s.mu.Lock()
	s.onBrake = fn
	s.mu.Unlock()
}

// Usage reports the bytes and task directories held, and the room reserved.
func (s *KeyStore) Usage() Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Usage{Bytes: s.used, Tasks: len(s.sizes), Reserved: s.reserved, Reservations: len(s.reservations)}
}

// AdmissionBrakeActive reports whether the key directory holds at least
// Limits.BrakeBPS of either limit. It is one atomic load, safe on any path.
func (s *KeyStore) AdmissionBrakeActive() bool { return s != nil && s.brake.Load() }

// account records that a file of the task changed size by delta. Callers
// hold s.mu.
func (s *KeyStore) account(taskID [32]byte, delta int64) {
	s.sizes[taskID] += delta
	s.used += delta
}

// updateBrake recomputes the brake; it returns the observer call to make
// (a no-op unless the state flipped). Callers hold s.mu, except at open.
func (s *KeyStore) updateBrake() func() {
	bps := int64(s.limits.BrakeBPS)
	active := (s.limits.MaxBytes > 0 && (s.used+s.reserved)*10_000 >= s.limits.MaxBytes*bps) ||
		(s.limits.MaxTasks > 0 && int64(len(s.sizes)+len(s.reservations))*10_000 >= int64(s.limits.MaxTasks)*bps)
	if s.brake.Swap(active) == active || s.onBrake == nil {
		return func() {}
	}
	fn, u := s.onBrake, Usage{Bytes: s.used, Tasks: len(s.sizes), Reserved: s.reserved, Reservations: len(s.reservations)}
	return func() { fn(active, u) }
}

// brakeAfter is deferred by every change: it recomputes the brake once the
// change is accounted and tells the observer when the brake flipped.
func (s *KeyStore) brakeAfter() { s.updateBrake()() }

func fileSize(path string) int64 {
	if info, err := os.Stat(path); err == nil {
		return info.Size()
	}
	return 0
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
	return fp, s.putKeyLocked(taskID, fp, key)
}

func (s *KeyStore) putKeyLocked(taskID, fp [32]byte, key auditmaterial.Key) error {
	dir, err := s.ensureTaskDirLocked(taskID)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, fpName(fp)+".key")
	raw := key.Bytes()
	defer auditmaterial.ZeroBytes(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil // same fingerprint, same key
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	s.account(taskID, int64(len(raw)))
	defer s.brakeAfter()
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// ensureTaskDirLocked creates the task directory and starts its accounting.
func (s *KeyStore) ensureTaskDirLocked(taskID [32]byte) (string, error) {
	dir := s.taskDir(taskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if _, ok := s.sizes[taskID]; !ok {
		s.sizes[taskID] = 0
	}
	return dir, nil
}

// writeAccounted replaces a file of a task and accounts the size change.
// Callers hold s.mu.
func (s *KeyStore) writeAccounted(taskID [32]byte, name string, data []byte) error {
	dir, err := s.ensureTaskDirLocked(taskID)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	old := fileSize(path)
	if err := writeReplace(path, data); err != nil {
		return err
	}
	s.account(taskID, int64(len(data))-old)
	return nil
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
//
// A receipt is never refused for capacity: it is small and it is what lets
// the Worker lock its material on chain.
func (s *KeyStore) PutReceipt(taskID, fp [32]byte, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.brakeAfter()
	return s.writeAccounted(taskID, fpName(fp)+".receipt", raw)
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
	defer s.brakeAfter()
	return s.writeAccounted(taskID, fpName(fp)+".enc", envelope)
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
	var out [][32]byte
	for _, e := range entries {
		if id, ok := parseTaskDir(e); ok {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return hex.EncodeToString(out[i][:]) < hex.EncodeToString(out[j][:]) })
	return out, nil
}

// Has reports whether anything of the task is retained.
func (s *KeyStore) Has(taskID [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sizes[taskID]
	if !ok {
		_, err := os.Stat(s.taskDir(taskID))
		ok = err == nil
	}
	return ok
}

// Destroy overwrites every retained file of a task with zeros, fsyncs it,
// unlinks it and removes the task directory.
func (s *KeyStore) Destroy(taskID [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.unreserveLocked(taskID); err != nil {
		return err
	}
	dir := s.taskDir(taskID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if n, ok := s.sizes[taskID]; ok {
			s.used -= n
			delete(s.sizes, taskID)
			defer s.brakeAfter()
		}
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
		s.used -= s.sizes[taskID]
		delete(s.sizes, taskID)
		defer s.brakeAfter()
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

// ---- per-phase material (one key and envelope per task and phase) ----

// PhaseMaterial returns the key and envelope prepared for a task's phase, if
// any. phase names the chain phase the material answers (PhaseKey). The
// caller zeroes the key.
func (s *KeyStore) PhaseMaterial(chainID string, taskID [32]byte, phase string) ([32]byte, auditmaterial.Key, []byte, bool, error) {
	return s.phaseMaterial(chainID, taskID, func(p string) bool { return p == phase })
}

// RetainedMaterial returns the key and envelope of any phase retained for a
// task (C4 code audit round 3 R1): a new phase re-seals the same plaintext
// under a new key instead of building it again from sources that may be gone,
// so no plaintext copy is kept outside this RAM-only directory. The caller
// zeroes the key.
func (s *KeyStore) RetainedMaterial(chainID string, taskID [32]byte) ([32]byte, auditmaterial.Key, []byte, bool, error) {
	return s.phaseMaterial(chainID, taskID, func(string) bool { return true })
}

func (s *KeyStore) phaseMaterial(chainID string, taskID [32]byte, match func(string) bool) ([32]byte, auditmaterial.Key, []byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.taskDir(taskID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return [32]byte{}, auditmaterial.Key{}, nil, false, nil
	}
	if err != nil {
		return [32]byte{}, auditmaterial.Key{}, nil, false, err
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".phase")
		if !ok {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || !match(string(raw)) {
			continue
		}
		fpRaw, err := hex.DecodeString(name)
		if err != nil || len(fpRaw) != 32 {
			continue
		}
		var fp [32]byte
		copy(fp[:], fpRaw)
		keyRaw, err := os.ReadFile(filepath.Join(dir, name+".key"))
		if err != nil {
			continue
		}
		key, err := auditmaterial.KeyFromBytes(keyRaw)
		auditmaterial.ZeroBytes(keyRaw)
		if err != nil || auditmaterial.Fingerprint(chainID, taskID, key) != fp {
			key.Zero()
			continue
		}
		envelope, err := os.ReadFile(filepath.Join(dir, name+".enc"))
		if err != nil {
			key.Zero()
			continue
		}
		return fp, key, envelope, true, nil
	}
	return [32]byte{}, auditmaterial.Key{}, nil, false, nil
}

// PreparePhase retains a new key and its envelope as the material of a
// task's phase: the key (O_EXCL), then the envelope, then the phase marker
// that makes PhaseMaterial find them. Nothing is uploaded before it returns,
// so a crash in between leaves at most an unused key that is destroyed with
// the task. It refuses with ErrCapacity when the material would not fit the
// limits; nothing retained is evicted.
func (s *KeyStore) PreparePhase(chainID string, taskID [32]byte, phase string, key auditmaterial.Key, envelope []byte) ([32]byte, error) {
	fp := auditmaterial.Fingerprint(chainID, taskID, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	need := int64(auditmaterial.KeySize+auditmaterial.IVSize) + int64(len(envelope)) + int64(len(phase))
	if s.limits.MaxBytes > 0 && s.used+need > s.limits.MaxBytes {
		return fp, fmt.Errorf("%w: %d of %d bytes held, %d more needed", ErrCapacity, s.used, s.limits.MaxBytes, need)
	}
	if _, known := s.sizes[taskID]; !known && s.limits.MaxTasks > 0 && len(s.sizes) >= s.limits.MaxTasks {
		return fp, fmt.Errorf("%w: %d of %d tasks held", ErrCapacity, len(s.sizes), s.limits.MaxTasks)
	}
	defer s.brakeAfter()
	if err := s.putKeyLocked(taskID, fp, key); err != nil {
		return fp, err
	}
	if err := s.writeAccounted(taskID, fpName(fp)+".enc", envelope); err != nil {
		return fp, err
	}
	if err := s.writeAccounted(taskID, fpName(fp)+".phase", []byte(phase)); err != nil {
		return fp, err
	}
	// The sampled order's material now takes the room held for it.
	return fp, s.unreserveLocked(taskID)
}

// ---- reservations (C4 code audit round 2 N5) ----

const reservationDir = "reservations"

// Reserve holds bytes for the audit material of an accepted order until it is
// sampled or until expiresHeight. It refuses with ErrCapacity when the
// material held and the room already reserved leave no room for it, so that
// the order is refused instead of being taken and, if sampled, found without
// room for its material. Reserving a task again replaces its reservation.
func (s *KeyStore) Reserve(taskID [32]byte, bytes int64, expiresHeight uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.reservations[taskID]
	reserved, count := s.reserved-old.Bytes, len(s.reservations)
	if had {
		count--
	}
	if s.limits.MaxBytes > 0 && s.used+reserved+bytes > s.limits.MaxBytes {
		return fmt.Errorf("%w: %d bytes held and %d reserved of %d, %d more needed", ErrCapacity, s.used, reserved, s.limits.MaxBytes, bytes)
	}
	if s.limits.MaxTasks > 0 && len(s.sizes)+count+1 > s.limits.MaxTasks {
		return fmt.Errorf("%w: %d tasks held and %d reserved of %d", ErrCapacity, len(s.sizes), count, s.limits.MaxTasks)
	}
	defer s.brakeAfter()
	r := Reservation{Bytes: bytes, ExpiresHeight: expiresHeight}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.dir, reservationDir), 0o700); err != nil {
		return err
	}
	if err := writeReplace(filepath.Join(s.dir, reservationDir, taskDirName(taskID)), raw); err != nil {
		return err
	}
	s.reservations[taskID] = r
	s.reserved = reserved + bytes
	return nil
}

// Resize sets the reservation of a task to bytes, once its material's size is
// known (a delivered image, video or speech file). It never refuses: the order
// is already taken. A task without a reservation is left alone.
func (s *KeyStore) Resize(taskID [32]byte, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reservations[taskID]
	if !ok || bytes < 0 || r.Bytes == bytes {
		return
	}
	defer s.brakeAfter()
	next := Reservation{Bytes: bytes, ExpiresHeight: r.ExpiresHeight}
	if raw, err := json.Marshal(next); err == nil {
		_ = writeReplace(filepath.Join(s.dir, reservationDir, taskDirName(taskID)), raw)
	}
	s.reservations[taskID] = next
	s.reserved += bytes - r.Bytes
}

// Unreserve drops the reservation of a task and reports whether it had one.
// Material already written for the task is not touched, nor is its accounting:
// PreparePhase dropped the reservation when the material took its room.
func (s *KeyStore) Unreserve(taskID [32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.reservations[taskID]; !ok {
		return false, nil
	}
	if err := s.unreserveLocked(taskID); err != nil {
		return false, err
	}
	return true, nil
}

// HasReservation reports whether a task holds a reservation.
func (s *KeyStore) HasReservation(taskID [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.reservations[taskID]
	return ok
}

// Reserved lists the tasks that hold a reservation.
func (s *KeyStore) Reserved() [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][32]byte, 0, len(s.reservations))
	for id := range s.reservations {
		out = append(out, id)
	}
	return out
}

func (s *KeyStore) unreserveLocked(taskID [32]byte) error {
	r, ok := s.reservations[taskID]
	if !ok {
		return nil
	}
	defer s.brakeAfter()
	if err := os.Remove(filepath.Join(s.dir, reservationDir, taskDirName(taskID))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.reservations, taskID)
	s.reserved -= r.Bytes
	return nil
}

// ExpireReservations drops every reservation whose height has passed.
func (s *KeyStore) ExpireReservations(head uint64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var expired [][32]byte
	for id, r := range s.reservations {
		if head > r.ExpiresHeight {
			expired = append(expired, id)
		}
	}
	for _, id := range expired {
		if err := s.unreserveLocked(id); err != nil {
			return 0, err
		}
	}
	return len(expired), nil
}

// loadReservations reads the reservations kept across a restart of the
// process (the directory is ramfs: a reboot loses them with the keys).
func (s *KeyStore) loadReservations() error {
	entries, err := os.ReadDir(filepath.Join(s.dir, reservationDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		raw, err := hex.DecodeString(e.Name())
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != e.Name() || !e.Type().IsRegular() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(s.dir, reservationDir, e.Name()))
		if err != nil {
			return err
		}
		var r Reservation
		if err := json.Unmarshal(body, &r); err != nil || r.Bytes < 0 {
			continue
		}
		var id [32]byte
		copy(id[:], raw)
		s.reservations[id] = r
		s.reserved += r.Bytes
	}
	return nil
}

// ---- task state (what the Worker knows of a sampled task locally) ----

// TaskState is kept per sampled task so the task can be driven and finally
// destroyed even when the chain no longer answers for it.
type TaskState struct {
	// SampledHeight is the height of the sampling event this node saw.
	SampledHeight uint64 `json:"sampled_height,omitempty"`
	// DrawHeight is the draw height the chain reported.
	DrawHeight uint64 `json:"draw_height,omitempty"`
	// Builder is the Task Builder that dispatched the task.
	Builder string `json:"builder,omitempty"`
}

const taskStateName = "task.json"

// LifecycleBase is the height the lifecycle cap counts from: the chain's draw
// height when known, otherwise the sampling event's height (never earlier
// than the draw, so the cap is never reached early).
func (t TaskState) LifecycleBase() uint64 {
	if t.DrawHeight != 0 {
		return t.DrawHeight
	}
	return t.SampledHeight
}

// TaskState reads the state kept for a task.
func (s *KeyStore) TaskState(taskID [32]byte) (TaskState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskStateLocked(taskID)
}

func (s *KeyStore) taskStateLocked(taskID [32]byte) (TaskState, bool, error) {
	raw, err := os.ReadFile(filepath.Join(s.taskDir(taskID), taskStateName))
	if errors.Is(err, os.ErrNotExist) {
		return TaskState{}, false, nil
	}
	if err != nil {
		return TaskState{}, false, err
	}
	var st TaskState
	if err := json.Unmarshal(raw, &st); err != nil {
		return TaskState{}, false, fmt.Errorf("auditmat: decode task state: %w", err)
	}
	return st, true, nil
}

// UpdateTaskState applies update to the task's state (zero when none is
// kept) and writes it when update reports a change. It is never refused for
// capacity: a sampled task must stay tracked.
func (s *KeyStore) UpdateTaskState(taskID [32]byte, update func(*TaskState) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, _, err := s.taskStateLocked(taskID)
	if err != nil {
		return err
	}
	if !update(&st) {
		return nil
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	defer s.brakeAfter()
	return s.writeAccounted(taskID, taskStateName, raw)
}
