package imgvid

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func servedFixture(t *testing.T) (*FileServer, Generated, []byte, [32]byte, string) {
	t.Helper()
	dir := t.TempDir()
	opening := []byte("IVO1 the opening the Worker must keep")
	openingPath := filepath.Join(dir, "opening.ivo")
	if err := os.WriteFile(openingPath, opening, 0o600); err != nil {
		t.Fatal(err)
	}
	generated := Generated{
		RequestID: validRequestID, OpeningPath: openingPath,
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
	}
	input := []byte(`{"prompt":"a red bicycle","negative_prompt":"","seed":"42","guidance_milli":7500}`)
	server, err := NewFileServer("https://worker.example/ivc")
	if err != nil {
		t.Fatal(err)
	}
	return server, generated, input, sha256.Sum256(input), openingPath
}

func get(t *testing.T, handler http.Handler, method, path string) (int, []byte) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(method, path, nil))
	body, err := io.ReadAll(recorder.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return recorder.Code, body
}

// The Worker serves both files itself, so a panel member that cannot fetch
// either votes UNAVAILABLE and the Worker is timed out. The two URIs the
// opening submission records have to answer with exactly the recorded bytes.
func TestFileServerServesTheRecordedMaterial(t *testing.T) {
	server, generated, input, inputHash, _ := servedFixture(t)
	openingURI, anchorCommitURI, err := server.Serve(validRequestID, generated, input, inputHash)
	if err != nil {
		t.Fatal(err)
	}
	if openingURI != "https://worker.example/ivc/opening/"+validRequestID ||
		anchorCommitURI != "https://worker.example/ivc/input/"+validRequestID {
		t.Fatalf("uris = %q, %q", openingURI, anchorCommitURI)
	}
	opening, err := generated.ServeOpening()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{
		openingRoute + validRequestID: opening,
		inputRoute + validRequestID:   input,
	} {
		code, body := get(t, server, http.MethodGet, path)
		if code != http.StatusOK || string(body) != string(want) {
			t.Fatalf("%s = %d, %q", path, code, body)
		}
		// A member checks the size the chain recorded, so HEAD has to report
		// it without sending the body.
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodHead, path, nil))
		if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 ||
			recorder.Header().Get("Content-Length") != itoa(len(want)) {
			t.Errorf("HEAD %s = %d, %d bytes, length %q", path, recorder.Code, recorder.Body.Len(), recorder.Header().Get("Content-Length"))
		}
	}
}

// The task id in the path is a lookup key, never a path element: nothing a
// request can say may name a file the Worker did not register.
func TestFileServerServesNothingElse(t *testing.T) {
	server, generated, input, inputHash, _ := servedFixture(t)
	// A task id with letters in it, so that the case-folded path below is a
	// different string from the registered one.
	served := hexRepeat("ab")
	if _, _, err := server.Serve(served, generated, input, inputHash); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/",
		"/opening/",
		"/opening/" + validRequestID, // a task that was never registered
		"/opening/../../etc/passwd",
		"/opening/" + served + "/../../etc/passwd",
		"/input/" + strings.ToUpper(served),
		"/input/" + served + ".bak",
		"/store/" + served,
		"/opening/" + served[1:],
	} {
		if code, _ := get(t, server, http.MethodGet, path); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, code)
		}
	}
	// Only reads: the files are evidence, and nothing a member sends may
	// change them.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if code, _ := get(t, server, method, openingRoute+served); code != http.StatusMethodNotAllowed {
			t.Errorf("%s = %d, want 405", method, code)
		}
	}
}

// Serving other bytes is, to the panel, the Worker equivocating. Refusing is
// the same vote and the truth, so a store that no longer holds the recorded
// opening fails the request rather than answering with what it has.
func TestFileServerRefusesBytesThatAreNotTheRecordedOnes(t *testing.T) {
	server, generated, input, inputHash, openingPath := servedFixture(t)
	if _, _, err := server.Serve(validRequestID, generated, input, inputHash); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(openingPath, []byte("something else entirely"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(t, server, http.MethodGet, openingRoute+validRequestID); code != http.StatusInternalServerError {
		t.Errorf("a corrupted opening was served with %d", code)
	}
	// The input is held in memory and still answers.
	if code, _ := get(t, server, http.MethodGet, inputRoute+validRequestID); code != http.StatusOK {
		t.Errorf("the input stopped being served: %d", code)
	}
	if err := os.Remove(openingPath); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(t, server, http.MethodGet, openingRoute+validRequestID); code != http.StatusInternalServerError {
		t.Errorf("a missing opening was served with %d", code)
	}
}

// Registration refuses what a member would reject anyway, while the Worker can
// still regenerate: an input that is not the one the order hashed, and an
// opening the store has already lost.
func TestFileServerRefusesMaterialAMemberWouldReject(t *testing.T) {
	server, generated, input, inputHash, openingPath := servedFixture(t)
	if _, _, err := server.Serve(validRequestID, generated, []byte("other input"), inputHash); err == nil {
		t.Error("input that is not the order's was registered")
	}
	if _, _, err := server.Serve("not-a-task-id", generated, input, inputHash); err == nil {
		t.Error("a task id that is not 64 hex characters was registered")
	}
	if err := os.Remove(openingPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.Serve(validRequestID, generated, input, inputHash); err == nil {
		t.Error("an opening the store has lost was registered")
	}
	if server.Registered(validRequestID) {
		t.Error("a refused registration is still being served")
	}
}

// The files are kept until the audit is final and dropped afterwards.
func TestFileServerForgetsWhenTheAuditEnds(t *testing.T) {
	server, generated, input, inputHash, _ := servedFixture(t)
	if _, _, err := server.Serve(validRequestID, generated, input, inputHash); err != nil {
		t.Fatal(err)
	}
	if !server.Registered(validRequestID) {
		t.Fatal("the task is not being served")
	}
	server.Forget(validRequestID)
	if server.Registered(validRequestID) {
		t.Error("the task is still being served after its audit ended")
	}
	if code, _ := get(t, server, http.MethodGet, openingRoute+validRequestID); code != http.StatusNotFound {
		t.Errorf("a forgotten task answered with %d", code)
	}
}

func TestNewFileServerNeedsAnAddressAMemberCanReach(t *testing.T) {
	for _, base := range []string{"", "worker.example/ivc", "/ivc", "://bad"} {
		if _, err := NewFileServer(base); err == nil {
			t.Errorf("base %q was accepted", base)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
