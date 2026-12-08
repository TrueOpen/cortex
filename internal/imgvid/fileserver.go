package imgvid

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// The Worker's own file server (§6). The opening file and the order input are
// served by the Worker, never by a Builder, so a panel member that cannot
// fetch either votes UNAVAILABLE and the Worker is timed out. That makes this
// server part of the Worker's liability rather than a convenience, and it is
// why every answer is checked against the hash the chain recorded before the
// bytes leave: serving the wrong bytes is indistinguishable, to the panel,
// from serving nothing.
//
//	GET <base>/opening/<task_id>   the opening file, opening_uri
//	GET <base>/input/<task_id>     the order input bytes, anchor_commit_uri
//	GET <base>/lora/<sha256>       a LoRA file the Worker used (LoraFileHandler;
//	                               wire ANCHOR_DIFFUSION_LORA_V1 section 5.3)
//
// Nothing else is served, there is no listing, and the task id in the path is
// a lookup key in a map rather than a path element, so no request can name a
// file the Worker did not register.
const (
	openingRoute = "/opening/"
	inputRoute   = "/input/"
	loraRoute    = "/lora/"
)

// LoraRoute is the data endpoint's path element before a LoRA file's hash.
const LoraRoute = loraRoute

// Material is one task's files, kept until its audit is final.
type servedMaterial struct {
	openingPath      string
	openingHash      [32]byte
	openingSizeBytes uint64
	input            []byte
	inputHash        [32]byte
}

// FileServer serves the material of the tasks registered with it.
type FileServer struct {
	// base is the public prefix this server is reachable at. When the audit
	// has a frozen da_uri_prefix the caller passes a base under it; with none
	// frozen the URI is free, but a file that cannot be fetched is still the
	// Worker's.
	base   string
	mu     sync.RWMutex
	served map[string]servedMaterial
}

// NewFileServer returns a server that publishes URIs under base.
func NewFileServer(base string) (*FileServer, error) {
	parsed, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("parse the Worker's file server base %q: %w", base, err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("the Worker's file server base needs a scheme and a host, got %q", base)
	}
	return &FileServer{base: strings.TrimRight(base, "/"), served: map[string]servedMaterial{}}, nil
}

// Serve registers one task's material and returns the two URIs its opening
// submission records. The input is checked against the order's input_hash
// here: a member reads the input from this address when no Task Builder
// serves it, and input that does not match is the same to it as none.
func (s *FileServer) Serve(taskID string, generated Generated, input []byte, inputHash [32]byte) (openingURI, anchorCommitURI string, err error) {
	if !isLowerHex(taskID) || len(taskID) != RequestIDSize {
		return "", "", fmt.Errorf("task ID must be %d lowercase hex characters", RequestIDSize)
	}
	if sha256.Sum256(input) != inputHash {
		return "", "", errors.New("the input the Worker would serve is not the one the order hashed")
	}
	// Read the opening back now rather than at the first request: the Worker
	// can still regenerate it at this point, and discovering a lost store when
	// a panel member asks is too late.
	if _, err := generated.ServeOpening(); err != nil {
		return "", "", err
	}
	s.mu.Lock()
	s.served[taskID] = servedMaterial{
		openingPath: generated.OpeningPath, openingHash: generated.OpeningHash,
		openingSizeBytes: generated.OpeningSizeBytes, input: input, inputHash: inputHash,
	}
	s.mu.Unlock()
	return s.base + openingRoute + taskID, s.base + inputRoute + taskID, nil
}

// Forget drops a task's material once its audit is final.
func (s *FileServer) Forget(taskID string) {
	s.mu.Lock()
	delete(s.served, taskID)
	s.mu.Unlock()
}

// Registered reports whether the Worker is still serving a task.
func (s *FileServer) Registered(taskID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.served[taskID]
	return ok
}

func (s *FileServer) material(taskID string) (servedMaterial, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	material, ok := s.served[taskID]
	return material, ok
}

// ServeHTTP answers the two routes. A request for anything else, for a task
// that is not registered, or by any method other than GET and HEAD is refused
// without touching the store.
func (s *FileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var taskID string
	var opening bool
	switch {
	case strings.HasPrefix(r.URL.Path, openingRoute):
		taskID, opening = strings.TrimPrefix(r.URL.Path, openingRoute), true
	case strings.HasPrefix(r.URL.Path, inputRoute):
		taskID = strings.TrimPrefix(r.URL.Path, inputRoute)
	default:
		http.NotFound(w, r)
		return
	}
	// The task id is a lookup key, never a path element: a value that is not
	// 64 lowercase hex characters cannot name anything the Worker registered,
	// so it is refused before the store is read.
	if !isLowerHex(taskID) || len(taskID) != RequestIDSize {
		http.NotFound(w, r)
		return
	}
	material, ok := s.material(taskID)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, err := material.read(opening)
	if err != nil {
		// Serving bytes that are not the ones recorded would be read as the
		// Worker's own equivocation; refusing is the same vote and the truth.
		http.Error(w, "the recorded file is not available", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// read returns the bytes to serve, checked against what the chain recorded.
func (m servedMaterial) read(opening bool) ([]byte, error) {
	if !opening {
		if sha256.Sum256(m.input) != m.inputHash {
			return nil, errors.New("the held input is not the one the order hashed")
		}
		return m.input, nil
	}
	body, err := os.ReadFile(m.openingPath)
	if err != nil {
		return nil, err
	}
	if uint64(len(body)) != m.openingSizeBytes || sha256.Sum256(body) != m.openingHash {
		return nil, errors.New("the opening on disk is not the one recorded on chain")
	}
	return body, nil
}
