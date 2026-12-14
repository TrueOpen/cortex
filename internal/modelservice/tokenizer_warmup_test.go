package modelservice

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
)

// warmupProfile is the chain-resolved test profile with its manifest noted,
// as a request or a preload leaves it.
func warmupProfile() localModelProfile {
	snapshot := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	return localModelProfile{ModelID: testQwenModelID(), ProfileVersion: "1", chain: &snapshot}
}

// Worker orders of a profile are held back only while its first tokenizer
// load runs. Any end of that load releases it for good: ok (outputs built
// from the vocabulary), a deterministic failure (per-token bytes, reported
// degraded), a transient one.
func TestTokenizerWarmupHoldsOnlyTheFirstLoad(t *testing.T) {
	ctx := context.Background()
	notObtained := fmt.Errorf("%w: hf hub cache unset", modelmanifest.ErrTokenizerNotObtained)
	for _, test := range []struct {
		name      string
		files     modelmanifest.TokenizerFiles
		err       error
		state     TokenizerState
		wantVocab bool
	}{
		{"loads", modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}, nil, TokenizerOK, true},
		{"deterministic failure", modelmanifest.TokenizerFiles{JSON: []byte(`{"decoder":{"type":"Metaspace"},"model":{"type":"BPE","vocab":{"a":0}}}`)}, nil, TokenizerUnsupported, false},
		{"transient failure", modelmanifest.TokenizerFiles{}, notObtained, TokenizerMissing, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			release := make(chan struct{})
			svc := &LocalService{}
			svc.SetTokenizerSource(tokenizerSourceFunc(func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
				<-release
				return test.files, test.err
			}))
			profile := warmupProfile()
			_, done := svc.startVocabularyLoad(ctx, profile)
			for range 3 {
				if warming, why := svc.ProfileTokenizerWarming(ctx, testProfileRef()); !warming || why == "" {
					t.Fatalf("ProfileTokenizerWarming during the first load = %v %q, want held", warming, why)
				}
			}
			if n := svc.TokenizerWarmupRefusals(); n != 3 {
				t.Fatalf("refusals = %d, want 3", n)
			}
			close(release)
			<-done
			if warming, _ := svc.ProfileTokenizerWarming(ctx, testProfileRef()); warming {
				t.Fatal("held after the first load ended")
			}
			if got := svc.vocabularyFor(ctx, profile) != nil; got != test.wantVocab {
				t.Fatalf("vocabulary after the load = %v, want %v", got, test.wantVocab)
			}
			if status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]; status.State != test.state {
				t.Fatalf("status = %+v, want %s", status, test.state)
			}
			// A retry after a failure never holds again.
			svc.vocabMu.Lock()
			svc.vocabularies[profile.chain.ManifestHash.Hex()].retryAt = time.Now().Add(-time.Second)
			svc.vocabMu.Unlock()
			svc.vocabularyFor(ctx, profile)
			if warming, _ := svc.ProfileTokenizerWarming(ctx, testProfileRef()); warming {
				t.Fatal("held during a later load")
			}
		})
	}
}

// Whatever keeps the first load from ending, the hold lasts at most
// tokenizerWarmupCap (30 s) and is then gone for good.
func TestTokenizerWarmupHoldIsCapped(t *testing.T) {
	if tokenizerWarmupCap != 30*time.Second {
		t.Fatalf("tokenizerWarmupCap = %v, the documented cap is 30s", tokenizerWarmupCap)
	}
	ctx := context.Background()
	release := make(chan struct{})
	defer close(release)
	svc := &LocalService{}
	svc.SetTokenizerSource(tokenizerSourceFunc(func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
		<-release
		return modelmanifest.TokenizerFiles{}, nil
	}))
	svc.vocabularyFor(ctx, warmupProfile())
	if warming, _ := svc.ProfileTokenizerWarming(ctx, testProfileRef()); !warming {
		t.Fatal("not held during the first load")
	}
	svc.vocabMu.Lock()
	svc.profileTokenizers[profileTokenizerKey(testQwenModelID(), "1")].heldSince = time.Now().Add(-31 * time.Second)
	svc.vocabMu.Unlock()
	for range 2 {
		if warming, _ := svc.ProfileTokenizerWarming(ctx, testProfileRef()); warming {
			t.Fatal("held past the cap while the load is still stuck")
		}
	}
}

// A profile nothing has resolved yet is held, and the hold starts its
// resolution and load in the background rather than waiting for the
// readiness pass; the load ending releases it.
func TestTokenizerWarmupStartsALoadNotYetStarted(t *testing.T) {
	stub := &vocabStub{t: t, decode: hfDecode}
	srv := stub.start()
	svc := chainBoundLocalService(srv.URL)
	svc.SetTokenizerSource(tokenizerFiles(modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}))
	ctx := context.Background()
	if warming, why := svc.ProfileTokenizerWarming(ctx, testProfileRef()); !warming || why == "" {
		t.Fatalf("an unresolved profile = %v %q, want held", warming, why)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0].OK() {
		if time.Now().After(deadline) {
			t.Fatalf("the hold did not start the load: %+v", svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0])
		}
		time.Sleep(5 * time.Millisecond)
	}
	if warming, _ := svc.ProfileTokenizerWarming(ctx, testProfileRef()); warming {
		t.Fatal("held after the load it started ended")
	}
}

// No tokenizer source (dev path, or a node not on transport local): never held.
func TestTokenizerWarmupWithoutASource(t *testing.T) {
	if warming, _ := (&LocalService{}).ProfileTokenizerWarming(context.Background(), testProfileRef()); warming {
		t.Fatal("held without a tokenizer source")
	}
}
