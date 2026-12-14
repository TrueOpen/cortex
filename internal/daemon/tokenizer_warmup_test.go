package daemon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

// fakeWarmer holds the profiles in warming.
type fakeWarmer struct {
	warming map[string]bool
	asked   atomic.Int32
}

func (f *fakeWarmer) ProfileTokenizerWarming(_ context.Context, ref modelservice.ProfileRef) (bool, string) {
	f.asked.Add(1)
	if f.warming[ref.ModelID+"@"+ref.ProfileVersion] {
		return true, "the first load of its tokenizer is running"
	}
	return false, ""
}

// The standing Worker handraise leaves a text profile out of its offer while
// that profile's tokenizer is on its first load and offers it again once the
// load ends; other profiles are offered throughout. The Verifier forms of the
// gate never consult the hold.
func TestWorkerHandraiseWaitsForTheProfileTokenizer(t *testing.T) {
	ctx := context.Background()
	ab1, ab2, cd1 := hrProfile(hrModelAB, 1), hrProfile(hrModelAB, 2), hrProfile(hrModelCD, 1)
	warmer := &fakeWarmer{warming: map[string]bool{hrModelAB + "@1": true, hrModelCD + "@1": true}}
	// AB@1 and AB@2 are text profiles; CD@1 is not, so its "warming" is never read.
	hold := &tokenizerWarmupHold{warmer: warmer, text: map[string]bool{hrModelAB + "@1": true, hrModelAB + "@2": true}}
	gate := handraise.NewNodeCapabilityGate(handraise.LocalNodeCapabilities{})
	gate.SetWorkerProfileHold(hold)

	g := newTestGates(t, newFakeHandraiseChain(t), &fakeHandraiseLocal{ready: true, free: 3, freeOK: true}, hrBids())
	g.capGate = gate
	r := g.evaluate(ctx, 100, true)
	if r.state == nil || !slices.Equal(r.state.Profiles, []HandraiseProfile{ab2, cd1}) {
		t.Fatalf("offer while AB@1 loads = %+v (%s), want AB@2 and CD@1 only", r.state, r.why)
	}
	for _, p := range r.profiles {
		if p.HandraiseProfile == ab1 && !strings.Contains(p.why, "still loading") {
			t.Fatalf("AB@1 left out for %q, want the tokenizer warming reason", p.why)
		}
	}

	spec := handraise.ProfileSpec{ModelID: hrModelAB, ProfileVersion: 1}
	if err := gate.CanWorkerHandraiseOrAccept(100, spec); !errors.Is(err, handraise.ErrProfileTokenizerWarming) {
		t.Fatalf("CanWorkerHandraiseOrAccept = %v, want ErrProfileTokenizerWarming", err)
	}
	// Verifier duties (panel handraise, Verifier eligibility, VerifierWorkGate) use the
	// plain gate: never held.
	before := warmer.asked.Load()
	if err := gate.CanHandraiseOrAccept(100, spec); err != nil {
		t.Fatalf("Verifier gate = %v while the Worker hold is on", err)
	}
	if admitted, _, why, err := handraise.NewVerifierWorkGate(1000, gate).TryAdmitHandraise(100, "task", 1, 10, spec); !admitted || err != nil {
		t.Fatalf("VerifierWorkGate refused (%s, %v) while the Worker hold is on", why, err)
	}
	if warmer.asked.Load() != before {
		t.Fatal("a Verifier gate consulted the tokenizer hold")
	}

	warmer.warming = map[string]bool{}
	r = g.evaluate(ctx, 100, true)
	if r.state == nil || !slices.Equal(r.state.Profiles, []HandraiseProfile{ab1, ab2, cd1}) {
		t.Fatalf("offer after the load = %+v (%s), want all three", r.state, r.why)
	}
}

// newTokenizerWarmupHold holds only llm_text_v1 profiles of a local model
// service.
func TestTokenizerWarmupHoldCoversTextProfilesOnly(t *testing.T) {
	cfg := config.Config{
		ModelManagement: config.ModelManagementConfig{Transport: "local"},
		LocalIdentity: config.LocalIdentityConfig{SupportedModelProfiles: []string{
			hrModelAB + "@1=llm_text_v1", hrModelCD + "@1=image_generation_v1",
		}},
	}
	warmer := &fakeWarmer{warming: map[string]bool{hrModelAB + "@1": true, hrModelCD + "@1": true}}
	hold := newTokenizerWarmupHold(cfg, warmer)
	if err := hold.WorkerProfileHold(hrModelAB, 1); !errors.Is(err, handraise.ErrProfileTokenizerWarming) {
		t.Fatalf("text profile = %v, want held", err)
	}
	if err := hold.WorkerProfileHold(hrModelCD, 1); err != nil {
		t.Fatalf("image profile = %v, want never held", err)
	}
	cfg.ModelManagement.Transport = "grpc"
	if newTokenizerWarmupHold(cfg, warmer) != nil {
		t.Fatal("a hold on a node without a local model service")
	}
}

// With the real model service: a profile whose resolution fails ends its
// warm-up (the resolution is the hold's own trigger), so the Worker is not
// kept out of the network by a Keeper it cannot read.
func TestTokenizerWarmupHoldReleasesWhenTheProfileCannotResolve(t *testing.T) {
	cfg := config.Config{
		ModelManagement: config.ModelManagementConfig{Transport: "local"},
		LocalIdentity:   config.LocalIdentityConfig{SupportedModelProfiles: []string{bindTestModelID + "@1=llm_text_v1"}},
	}
	local := modelservice.NewLocalService(vllmServing(t, "org/model").URL, "local", 1, 0, 0)
	local.SetTokenizerSource(noTokenizerSource{})
	local.SetProfileResolver(failingProfileResolver{err: errors.New("keeper unreachable")})
	gate := handraise.NewNodeCapabilityGate(handraise.LocalNodeCapabilities{})
	gate.SetWorkerProfileHold(newTokenizerWarmupHold(cfg, local))
	spec := handraise.ProfileSpec{ModelID: bindTestModelID, ProfileVersion: 1}
	if err := gate.CanWorkerHandraiseOrAccept(100, spec); !errors.Is(err, handraise.ErrProfileTokenizerWarming) {
		t.Fatalf("before the resolution = %v, want held", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for gate.CanWorkerHandraiseOrAccept(100, spec) != nil {
		if time.Now().After(deadline) {
			t.Fatal("still held after the resolution failed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
