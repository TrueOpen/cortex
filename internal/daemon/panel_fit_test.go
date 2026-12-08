package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

type fitProfiles struct {
	profile chainclient.CurrentModelProfileSnapshot
}

func (f fitProfiles) CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error) {
	return f.profile, nil
}

type fitOrders struct {
	facts chainclient.DiffusionOrderFacts
}

func (f fitOrders) DiffusionOrderFacts(context.Context, string) (chainclient.DiffusionOrderFacts, error) {
	return f.facts, nil
}

type fitWindows struct{ vote, reveal uint64 }

func (f fitWindows) PanelVoteWindows(context.Context, string) (uint64, uint64, error) {
	return f.vote, f.reveal, nil
}

type fitChecks struct {
	registration string
	estimate     imgvid.CheckEstimate
}

func (f fitChecks) CheckTime(registration string, taskType imgvid.TaskType, w uint64) (time.Duration, bool) {
	if registration != f.registration {
		return 0, false
	}
	return f.estimate.For(taskType, w), true
}

func diffusionFitProfile(registration string) chainclient.CurrentModelProfileSnapshot {
	var p chainclient.CurrentModelProfileSnapshot
	p.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
	p.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{RegistrationHash: registration}}
	return p
}

// A node raises its hand for an image, video or speech round only when one of
// its checkers holds the profile's registration and the estimated check, plus
// a minute for the material, fits the commit phase at the block interval in
// effect (audit 3 finding 2). Other profiles are not its checkers' business.
func TestDiffusionPanelFit(t *testing.T) {
	const reg = "ab"
	base := DiffusionPanelFit{
		Profiles: fitProfiles{diffusionFitProfile(reg)},
		Orders:   fitOrders{chainclient.DiffusionOrderFacts{TaskType: 7, WorkUnits: 74_000}},
		Windows:  fitWindows{vote: 1_800, reveal: 900},
		Checks:   fitChecks{registration: reg},
		Interval: func() time.Duration { return time.Second },
		Poll:     10 * time.Second,
	}
	for _, c := range []struct {
		name string
		edit func(*DiffusionPanelFit)
		fits bool
	}{
		// 897 s of commit phase against 2 min + 185 s + 1 min.
		{"a 720p video fits a 900 block commit phase", func(*DiffusionPanelFit) {}, true},
		{"not a diffusion profile", func(f *DiffusionPanelFit) {
			f.Profiles, f.Checks = fitProfiles{}, nil
		}, true},
		{"no checker at all", func(f *DiffusionPanelFit) { f.Checks = nil }, false},
		{"no checker holds the registration", func(f *DiffusionPanelFit) { f.Checks = fitChecks{registration: "cd"} }, false},
		{"a speech order recomputed whole does not fit", func(f *DiffusionPanelFit) {
			f.Orders = fitOrders{chainclient.DiffusionOrderFacts{TaskType: 8, WorkUnits: 74_000}}
		}, false},
		{"a short commit phase", func(f *DiffusionPanelFit) { f.Windows = fitWindows{vote: 400, reveal: 200} }, false},
		{"a slow chain gives more time", func(f *DiffusionPanelFit) {
			f.Windows = fitWindows{vote: 400, reveal: 200}
			f.Interval = func() time.Duration { return 3 * time.Second }
		}, true},
		{"no interval reported falls back to the configured one", func(f *DiffusionPanelFit) {
			f.Windows = fitWindows{vote: 400, reveal: 200}
			f.Interval, f.FallbackInterval = func() time.Duration { return 0 }, 3*time.Second
		}, true},
	} {
		f := base
		c.edit(&f)
		fits, why, err := f.Fits(context.Background(), "aa", []byte{1}, 1)
		if err != nil || fits != c.fits {
			t.Fatalf("%s: fits %v (%s), %v; want %v", c.name, fits, why, err, c.fits)
		}
		if !fits && why == "" {
			t.Fatalf("%s: refused without a reason", c.name)
		}
	}
}

type refuseFit struct{ calls int }

func (r *refuseFit) Fits(context.Context, string, []byte, uint32) (bool, string, error) {
	r.calls++
	return false, "cannot judge it", nil
}

// A round the node cannot judge in time gets no hand-raise and takes no place.
func TestPanelHandraiseSkipsARoundThatDoesNotFit(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(1)
	fit := &refuseFit{}
	h.p.cfg.Capacity, h.p.cfg.Fit = capacity, fit
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	h.p.Step(context.Background())
	if len(h.sender.sent) != 0 || len(h.signed) != 0 || fit.calls != 1 {
		t.Fatalf("sent %d, signed %d, fit asked %d times", len(h.sender.sent), len(h.signed), fit.calls)
	}
	if s := capacity.State(); s.Open != 0 {
		t.Fatalf("a skipped round holds a place: %+v", s)
	}
}
