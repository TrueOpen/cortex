package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

const preflightEnvClass = `{"driver":"570.00","gpu":"L40S","torch":"2.5.1"}`

// writePreflightRegistry writes a self-consistent registry file and returns its
// path and SHA-256, which is what a profile's ivc_registry block pins.
func writePreflightRegistry(t *testing.T, dir string) (string, string) {
	t.Helper()
	envClassID, err := imgvid.EnvClassID(json.RawMessage(preflightEnvClass))
	if err != nil {
		t.Fatal(err)
	}
	file := fmt.Sprintf(`{"format":"ivc-registry-1","env_class":%s,"env_class_id":%q,"models":{`+
		`"demo":{"calls_per_step":1,"specs":[`+
		`{"width":1024,"height":1024,"frames":null,"steps":30,"batch_cap":4,"work_units":420},`+
		`{"width":1024,"height":1024,"frames":null,"steps":50,"batch_cap":4,"work_units":null}]}}}`,
		preflightEnvClass, envClassID)
	path := filepath.Join(dir, "registry.json")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(file))
	return path, hex.EncodeToString(sum[:])
}

// freePort returns a port nothing is listening on. The window between closing
// and rebinding is why the preflight itself must not assume a bind succeeds.
func freePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

// preflightConfig is a node whose every check passes, so a test asserting on
// one check is not reading the result of another.
func preflightConfig(t *testing.T) config.DiffusionConfig {
	t.Helper()
	dir := t.TempDir()
	path, digest := writePreflightRegistry(t, dir)
	data := freePort(t)
	// Stands in for the checker service, which preflight only dials.
	service, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	return config.DiffusionConfig{
		ServiceURL:        "http://" + service.Addr().String(),
		RegistryPath:      path,
		RegistrySHA256:    digest,
		StateDir:          filepath.Join(dir, "state"),
		DataListen:        data,
		DataPublicBaseURL: "http://" + data,
	}
}

func checkByName(t *testing.T, report preflightReport, name string) preflightCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("report has no %q check: %+v", name, report.Checks)
	return preflightCheck{}
}

// The node matches a profile's registration_hash to an entry by recomputing
// the identities, never by reading the file's own table, so preflight shows
// what this build derives. An operator comparing that against the registered
// profile is comparing the thing that will actually be used.
func TestDiffusionPreflightRecomputesRegistryIdentities(t *testing.T) {
	report := runDiffusionPreflight(preflightConfig(t))

	if got := checkByName(t, report, "registry_file").Status; got != preflightOK {
		t.Errorf("registry_file = %s, want ok", got)
	}
	if got := checkByName(t, report, "registry_contents").Status; got != preflightOK {
		t.Errorf("registry_contents = %+v, want ok", checkByName(t, report, "registry_contents"))
	}
	if got := checkByName(t, report, "state_dir").Status; got != preflightOK {
		t.Errorf("state_dir = %+v, want ok", checkByName(t, report, "state_dir"))
	}
	if len(report.Entries) != 1 || report.Entries[0].Entry != "demo" {
		t.Fatalf("entries = %+v, want the one registered entry", report.Entries)
	}
	want, err := imgvid.ModelID(report.EnvClassID, json.RawMessage(
		`{"calls_per_step":1,"specs":[`+
			`{"width":1024,"height":1024,"frames":null,"steps":30,"batch_cap":4,"work_units":420},`+
			`{"width":1024,"height":1024,"frames":null,"steps":50,"batch_cap":4,"work_units":null}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if report.Entries[0].ModelID != want {
		t.Errorf("model id = %s, want %s", report.Entries[0].ModelID, want)
	}
	// A spec with no work_units is not open: no order can name it, so listing
	// it would tell the operator this node serves something it cannot be asked
	// for.
	if len(report.Entries[0].Specs) != 1 || report.Entries[0].Specs[0].TaskType != "IMAGE_GENERATION" {
		t.Errorf("specs = %+v, want only the open one", report.Entries[0].Specs)
	}
	if report.Entries[0].Specs[0].WorkUnits == nil || *report.Entries[0].Specs[0].WorkUnits != 420 {
		t.Errorf("work units = %+v, want 420", report.Entries[0].Specs[0].WorkUnits)
	}
}

// Holding a registry file other than the one the profile pins means working
// from a different set of registered specs than the panel does, so the check
// has to print both digests rather than only refuse.
func TestDiffusionPreflightRefusesAnotherRegistryFile(t *testing.T) {
	cfg := preflightConfig(t)
	cfg.RegistrySHA256 = strings.Repeat("ab", 32)

	report := runDiffusionPreflight(cfg)
	if report.OK {
		t.Fatal("report is OK with a registry file the profile does not pin")
	}
	check := checkByName(t, report, "registry_file")
	if check.Status != preflightFail {
		t.Fatalf("registry_file = %+v, want fail", check)
	}
	if !strings.Contains(check.Detail, cfg.RegistrySHA256) {
		t.Errorf("detail = %q, want the configured digest in it", check.Detail)
	}
	if len(report.Entries) != 0 {
		t.Errorf("entries = %+v, want nothing read out of a file that does not match", report.Entries)
	}
}

// Being sampled and unable to serve the opening is an UNAVAILABLE vote and a
// Worker timeout, found at that moment and not before. The check proves the
// public address reaches this process, not merely that something answers.
func TestDiffusionPreflightProvesThePublicAddressReachesThisHost(t *testing.T) {
	report := runDiffusionPreflight(preflightConfig(t))

	check := checkByName(t, report, "public_data_url")
	if check.Status != preflightOK {
		t.Fatalf("public_data_url = %+v, want ok", check)
	}
}

// With cortexd running the address is already taken, so the strong check
// cannot run. Answering "ok" there would be a claim the probe did not earn:
// a proxy routing somewhere else answers exactly the same way.
func TestDiffusionPreflightWillNotClaimTheAddressIsThisHostWhileItIsTaken(t *testing.T) {
	cfg := preflightConfig(t)
	listener, err := net.Listen("tcp", cfg.DataListen)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Stands in for the running file server, which serves /opening/<id> and
	// /input/<id> and answers 404 to anything else.
	server := &http.Server{Handler: http.HandlerFunc(http.NotFound)}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	report := runDiffusionPreflight(cfg)
	check := checkByName(t, report, "public_data_url")
	if check.Status != preflightWarn {
		t.Fatalf("public_data_url = %+v, want warn", check)
	}
	if !strings.Contains(check.Detail, "could not confirm") {
		t.Errorf("detail = %q, want it to say what the probe did not establish", check.Detail)
	}
	// A warning is not a failure: the node is probably fine, and refusing to
	// let the command exit 0 for it would train operators to ignore the exit
	// code.
	if !report.OK {
		t.Error("an unconfirmable public address failed the whole preflight")
	}
}

// A node with no diffusion block is not a broken diffusion node, but running
// preflight against one is a question with an answer, and the answer is that
// this node will neither offer nor accept image and video profiles.
func TestDiffusionPreflightSaysWhenDiffusionIsOff(t *testing.T) {
	report := runDiffusionPreflight(config.DiffusionConfig{})
	if report.OK || len(report.Checks) != 1 {
		t.Fatalf("report = %+v, want one failing check", report)
	}
	if !strings.Contains(report.Checks[0].Detail, "service_url") {
		t.Errorf("detail = %q, want it to name the field that turns diffusion on", report.Checks[0].Detail)
	}
}
