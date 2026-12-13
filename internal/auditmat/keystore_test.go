package auditmat

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"
)

func testTask(b byte) [32]byte {
	var t [32]byte
	for i := range t {
		t[i] = b
	}
	return t
}

func TestRAMFSCheckReadsTheMountTable(t *testing.T) {
	dir := t.TempDir()
	mounts := filepath.Join(dir, "mounts")
	write := func(s string) {
		if err := os.WriteFile(mounts, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("overlay / overlay rw 0 0\nramfs /mnt/trueopen-ramfs ramfs rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n")
	if err := RAMFSCheck("/mnt/trueopen-ramfs/audit-keys", mounts); err != nil {
		t.Fatalf("ramfs refused: %v", err)
	}
	for _, path := range []string{"/dev/shm/audit-keys", "/mnt/trueopen-ramfs-other/x", "/root/keys"} {
		if err := RAMFSCheck(path, mounts); !errors.Is(err, ErrNotRAMFS) {
			t.Fatalf("%s accepted: %v", path, err)
		}
	}
	// A tmpfs mounted below the ramfs wins: the longest mount point counts.
	write("ramfs /mnt/trueopen-ramfs ramfs rw 0 0\ntmpfs /mnt/trueopen-ramfs/audit-keys tmpfs rw 0 0\n")
	if err := RAMFSCheck("/mnt/trueopen-ramfs/audit-keys/x", mounts); !errors.Is(err, ErrNotRAMFS) {
		t.Fatalf("nested tmpfs accepted: %v", err)
	}
	if err := RAMFSCheck("/x", filepath.Join(dir, "missing")); !errors.Is(err, ErrNotRAMFS) {
		t.Fatal("unreadable mount table accepted")
	}
}

func TestOpenKeyStoreRefusesANonRAMFSDirectory(t *testing.T) {
	if _, err := OpenKeyStore(t.TempDir(), false); !errors.Is(err, ErrNotRAMFS) {
		t.Fatalf("temp dir accepted as ramfs: %v", err)
	}
}

func TestKeyStoreRetainsReadsAndDestroys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	ks, err := OpenKeyStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	task := testTask(7)
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	fp, err := ks.PutKey("c", task, key)
	if err != nil {
		t.Fatal(err)
	}
	if fp != auditmaterial.Fingerprint("c", task, key) {
		t.Fatal("fingerprint")
	}
	// Permissions: 0700 directories, 0600 files.
	for _, p := range []string{dir, filepath.Join(dir, taskDirName(task))} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v", p, info.Mode())
		}
	}
	keyPath := filepath.Join(dir, taskDirName(task), fpName(fp)+".key")
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 44 {
		t.Fatalf("key file %v %v", info, err)
	}
	// Idempotent put; a different key under the same name cannot appear.
	if _, err := ks.PutKey("c", task, key); err != nil {
		t.Fatal(err)
	}
	got, err := ks.Key("c", task, fp)
	if err != nil || got != key {
		t.Fatalf("read back: %v", err)
	}
	// A corrupted key file is refused, not returned.
	if err := os.WriteFile(keyPath, make([]byte, 44), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Key("c", task, fp); err == nil {
		t.Fatal("corrupted key returned")
	}
	if _, err := ks.Key("c", task, testTask(9)); !errors.Is(err, ErrKeyNotFound) {
		t.Fatal("unknown fingerprint")
	}
	if err := ks.PutReceipt(task, fp, []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	if err := ks.PutEnvelope(task, fp, []byte("envelope")); err != nil {
		t.Fatal(err)
	}
	if r, ok, err := ks.Receipt(task, fp); err != nil || !ok || string(r) != "receipt" {
		t.Fatal("receipt")
	}
	info, _ = os.Stat(filepath.Join(dir, taskDirName(task), fpName(fp)+".receipt"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("receipt mode %v", info.Mode())
	}
	tasks, err := ks.Tasks()
	if err != nil || len(tasks) != 1 || tasks[0] != task {
		t.Fatal("tasks")
	}
	fps, err := ks.Fingerprints(task)
	if err != nil || len(fps) != 1 || fps[0] != fp {
		t.Fatal("fingerprints")
	}
	if err := ks.Destroy(task); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, taskDirName(task))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("task directory survived destroy")
	}
	if err := ks.Destroy(task); err != nil {
		t.Fatal("destroy is not idempotent")
	}
}
