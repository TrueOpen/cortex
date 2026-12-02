package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

type countingProfileReader struct {
	calls  int
	err    error
	answer func(modelID, version string) chainclient.CurrentModelProfileSnapshot
}

func (r *countingProfileReader) CurrentModelProfile(_ context.Context, modelID, version string) (chainclient.CurrentModelProfileSnapshot, error) {
	r.calls++
	if r.err != nil {
		return chainclient.CurrentModelProfileSnapshot{}, r.err
	}
	if r.answer != nil {
		return r.answer(modelID, version), nil
	}
	var s chainclient.CurrentModelProfileSnapshot
	s.Profile.ModelID = modelID
	s.Profile.ProfileVersion = chainclient.ProfileVersion(version)
	s.Profile.RequiredTopK = 20
	return s, nil
}

const cachedModel = "f5977e825943568850ccc6ae6ef62ae52da04531eb05b7ba86feea4977cc99e1"

// A (model, version) is read from the chain once; another version is its own
// read.
func TestRegisteredProfileCacheReadsEachVersionOnce(t *testing.T) {
	inner := &countingProfileReader{}
	cache := NewRegisteredProfileCache(inner)
	for i := 0; i < 3; i++ {
		got, err := cache.CurrentModelProfile(context.Background(), cachedModel, "2")
		if err != nil || got.Profile.RequiredTopK != 20 {
			t.Fatalf("read %d: %+v %v", i, got.Profile, err)
		}
	}
	if _, err := cache.CurrentModelProfile(context.Background(), cachedModel, "1"); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 2 {
		t.Fatalf("chain reads %d, want 2 (one per version)", inner.calls)
	}
}

// A failed read is not remembered: the next call reads the chain again.
func TestRegisteredProfileCacheDoesNotKeepFailures(t *testing.T) {
	inner := &countingProfileReader{err: errors.New("node unreachable")}
	cache := NewRegisteredProfileCache(inner)
	if _, err := cache.CurrentModelProfile(context.Background(), cachedModel, "2"); err == nil {
		t.Fatal("no error")
	}
	inner.err = nil
	if _, err := cache.CurrentModelProfile(context.Background(), cachedModel, "2"); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 2 {
		t.Fatalf("chain reads %d, want 2", inner.calls)
	}
}

// An answer for another profile than the one asked is returned but never seeds
// the asked key; a 0x prefix or upper case in the request still matches.
func TestRegisteredProfileCacheKeysOnlyTheProfileItAsked(t *testing.T) {
	inner := &countingProfileReader{answer: func(string, string) chainclient.CurrentModelProfileSnapshot {
		var s chainclient.CurrentModelProfileSnapshot
		s.Profile.ModelID, s.Profile.ProfileVersion = cachedModel, "1"
		return s
	}}
	cache := NewRegisteredProfileCache(inner)
	for i := 0; i < 2; i++ {
		_, _ = cache.CurrentModelProfile(context.Background(), cachedModel, "2")
	}
	if inner.calls != 2 {
		t.Fatalf("a mismatched answer was cached: %d reads", inner.calls)
	}
	// A request spelled with 0x and upper case is the same key once cached.
	inner2 := &countingProfileReader{}
	cache2 := NewRegisteredProfileCache(inner2)
	for _, spelling := range []string{cachedModel, "0x" + cachedModel, "0X" + strings.ToUpper(cachedModel)} {
		if _, err := cache2.CurrentModelProfile(context.Background(), spelling, "2"); err != nil {
			t.Fatal(err)
		}
	}
	if inner2.calls != 1 {
		t.Fatalf("three spellings of one model read the chain %d times", inner2.calls)
	}
	if !sameModelID("0x"+cachedModel, cachedModel) || sameModelID("", "") {
		t.Fatal("model id comparison")
	}
}

func TestRegisteredProfileCacheIsBounded(t *testing.T) {
	inner := &countingProfileReader{}
	cache := NewRegisteredProfileCache(inner).(*RegisteredProfileCache)
	for i := 0; i <= registeredProfileCacheLimit; i++ {
		if _, err := cache.CurrentModelProfile(context.Background(), cachedModel, fmt.Sprint(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if len(cache.entries) > registeredProfileCacheLimit {
		t.Fatalf("%d entries", len(cache.entries))
	}
}

func TestRegisteredProfileCacheKeepsANilReaderNil(t *testing.T) {
	if NewRegisteredProfileCache(nil) != nil {
		t.Fatal("a nil reader became a non-nil cache")
	}
}

type countingEndpoints struct {
	mu    sync.Mutex
	calls map[string]int
	fail  map[string]bool
}

func (e *countingEndpoints) ResolveBuilderEndpoint(_ context.Context, operator string) (BuilderEndpoint, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls[operator]++
	if e.fail[operator] {
		return BuilderEndpoint{}, errors.New("unreachable")
	}
	return BuilderEndpoint{OperatorAddress: operator, Endpoint: "https://" + operator}, nil
}

// Every configured Builder is resolved on each pass, a failing one does not
// stop the others, and passes repeat on the interval.
func TestBuilderEndpointWarmerResolvesEveryConfiguredBuilder(t *testing.T) {
	endpoints := &countingEndpoints{calls: map[string]int{}, fail: map[string]bool{"builder-b": true}}
	warmer := NewBuilderEndpointWarmer(endpoints, []string{"builder-a", "builder-b", "builder-c"}, 10*time.Millisecond, nil)
	warmer.Warm(context.Background())
	if endpoints.calls["builder-a"] != 1 || endpoints.calls["builder-b"] != 1 || endpoints.calls["builder-c"] != 1 {
		t.Fatalf("calls %v", endpoints.calls)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Millisecond)
	defer cancel()
	if err := warmer.Run(ctx); err != nil {
		t.Fatal(err)
	}
	endpoints.mu.Lock()
	defer endpoints.mu.Unlock()
	if endpoints.calls["builder-c"] < 3 {
		t.Fatalf("passes %v", endpoints.calls)
	}
}

func TestBuilderEndpointWarmerNeedsSomethingToWarm(t *testing.T) {
	if NewBuilderEndpointWarmer(nil, []string{"b"}, 0, nil) != nil || NewBuilderEndpointWarmer(&countingEndpoints{}, nil, 0, nil) != nil {
		t.Fatal("a warmer with nothing to warm")
	}
	if BuilderWarmInterval >= 30*time.Second || BuilderWarmInterval <= 0 {
		t.Fatalf("warm interval %s must be inside the directory cache window", BuilderWarmInterval)
	}
}
