package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func fastRetries(t *testing.T) {
	t.Helper()
	first, max := readRetryFirst, readRetryMax
	readRetryFirst, readRetryMax = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { readRetryFirst, readRetryMax = first, max })
}

// A Worker whose data endpoint refuses a member while its chain view catches
// up (403), or asks it to come back (503), is read again until the fetch
// deadline: the member gets the opening once the Worker serves it (audit 3
// finding 7).
func TestWorkerReadsAreRetriedUntilTheFetchDeadline(t *testing.T) {
	fastRetries(t)
	opening := []byte("IVO1 opening")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			http.Error(w, "not a panel member yet", http.StatusForbidden)
		case 2:
			w.Header().Set("Retry-After", "0")
			http.Error(w, "chain view behind", http.StatusServiceUnavailable)
		default:
			_, _ = w.Write(opening)
		}
	}))
	defer server.Close()
	m := HTTPMaterial{OpeningURI: server.URL + "/opening/x"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := m.Opening(ctx)
	if err != nil || string(got) != string(opening) || calls.Load() != 3 {
		t.Fatalf("Opening = %q, %v after %d reads", got, err, calls.Load())
	}

	// A missing object is final: one read.
	calls.Store(0)
	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	defer missing.Close()
	if _, err := (HTTPMaterial{OpeningURI: missing.URL + "/opening/x"}).Opening(ctx); err == nil || calls.Load() != 1 {
		t.Fatalf("a 404 was read %d times (%v), want once", calls.Load(), err)
	}

	// Without a deadline there is one read, as before.
	calls.Store(0)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer refusing.Close()
	if _, err := (HTTPMaterial{OpeningURI: refusing.URL + "/opening/x"}).Opening(context.Background()); err == nil || calls.Load() != 1 {
		t.Fatalf("an unbounded read was tried %d times (%v), want once", calls.Load(), err)
	}

	// A read that keeps failing gives up at the deadline with the last answer.
	calls.Store(0)
	short, cancelShort := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelShort()
	_, err = (HTTPMaterial{OpeningURI: refusing.URL + "/opening/x"}).Opening(short)
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusServiceUnavailable || calls.Load() < 2 {
		t.Fatalf("gave up with %v after %d reads", err, calls.Load())
	}
}

// The input is read from the Builders and the Worker on every pass, and a
// Worker that answers 403 at first is asked again.
func TestInputIsRetriedAcrossSources(t *testing.T) {
	fastRetries(t)
	input := []byte(`{"prompt":"x"}`)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "not yet", http.StatusForbidden)
			return
		}
		_, _ = w.Write(input)
	}))
	defer server.Close()
	var builderCalls atomic.Int32
	m := HTTPMaterial{AnchorCommitURI: server.URL + "/input/x", BuilderInput: func(context.Context) ([]byte, error) {
		builderCalls.Add(1)
		return nil, errors.New("no Builder holds it")
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := m.Input(ctx)
	if err != nil || string(got) != string(input) || builderCalls.Load() != 3 {
		t.Fatalf("Input = %q, %v; Builders asked %d times", got, err, builderCalls.Load())
	}
}

// The fetch keeps the checker's estimate back from the judge's deadline, but
// never gets less than MinFetchBudget, or half the time left when that is
// shorter.
func TestFetchDeadlineLeavesTheCheckerItsTime(t *testing.T) {
	now := time.Unix(1_000, 0)
	for _, c := range []struct {
		left, check, fetch time.Duration
	}{
		{20 * time.Minute, 5 * time.Minute, 15 * time.Minute},
		{10 * time.Minute, 9*time.Minute + 30*time.Second, time.Minute},
		{80 * time.Second, 5 * time.Minute, 40 * time.Second},
		{0, time.Minute, 0},
	} {
		if got := FetchDeadline(now, now.Add(c.left), c.check).Sub(now); got != c.fetch {
			t.Fatalf("left %v check %v: fetch %v, want %v", c.left, c.check, got, c.fetch)
		}
	}
	if got := (CheckEstimate{}).For(ImageGeneration, 74_000); got != DefaultCheckTimeBase+185*time.Second {
		t.Fatalf("image estimate %v", got)
	}
	if got := (CheckEstimate{}).For(SpeechGeneration, 34_000); got != DefaultCheckTimeBase+340*time.Second {
		t.Fatalf("speech estimate %v", got)
	}
	if got := (CheckEstimate{Base: time.Second, WorkFactor: 2}).For(ImageGeneration, 100); got != 3*time.Second {
		t.Fatalf("configured estimate %v", got)
	}
}

// A Worker that stalls its opening past the fetch deadline is voted
// UNAVAILABLE, well before the judge's own deadline, so the vote can still be
// committed (audit 3 finding 2); the member's own stop (its context cancelled)
// is no vote at all.
func TestDecideVotesUnavailableAtTheFetchDeadline(t *testing.T) {
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	var registration, inputCase string
	for _, c := range v.RequestCases {
		if c.RequestJSON != nil && c.TaskType == "IMAGE_GENERATION" {
			registration, inputCase = c.RegistrationHashHex, c.InputCase
			break
		}
	}
	var input []byte
	for _, c := range v.InputCases {
		if c.Name == inputCase {
			input, _ = hex.DecodeString(c.InputHex)
		}
	}
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer stall.Close()
	opening := []byte("IVO1 opening")
	task := PanelTask{
		TaskID: validRequestID, RegistrationHash: registration, WorkUnits: 420, TaskType: ImageGeneration,
		Positions: [2]uint64{3, 12}, InputHash: sha256.Sum256(input),
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
	}
	material := HTTPMaterial{OpeningURI: stall.URL + "/opening/x", BuilderInput: func(context.Context) ([]byte, error) { return input, nil }}
	never := fakeChecker(t, `echo 'the checker must not have been reached'; exit 3`)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	task.FetchDeadline = time.Now().Add(300 * time.Millisecond)
	started := time.Now()
	vote, err := Decide(ctx, task, registry, material, fileStore{t.TempDir()}, never)
	if err != nil || vote.Verdict != OpeningUnavailable {
		t.Fatalf("Decide = %+v, %v; want UNAVAILABLE", vote, err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("the vote took %v: the fetch ran past its deadline", took)
	}

	// The member stopping (shutdown) mid-fetch is its own end, not a vote.
	stopped, stop := context.WithCancel(context.Background())
	task.FetchDeadline = time.Now().Add(5 * time.Second)
	go func() { time.Sleep(200 * time.Millisecond); stop() }()
	if vote, err := Decide(stopped, task, registry, material, fileStore{t.TempDir()}, never); err == nil {
		t.Fatalf("a member stopped mid-fetch voted %+v", vote)
	}
}
