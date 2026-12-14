package daemon

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/v1verify"
)

// V1Judge decides which configured model profiles this node can judge in
// V1 (package C round 2, N3): readiness fails while one it cannot judge is
// configured, and no model support intent is prepared for one.
type V1Judge struct {
	Keeper V1VerifyKeeper
	// Profiles are local_identity.supported_model_profiles.
	Profiles []config.ModelProfileRef
	// Tokenizer: the model service tokenizes order input.
	Tokenizer bool
	// BillingSpec reports whether v1_verify.billing_spec_dir holds a spec
	// for the profile; nil: no directory configured.
	BillingSpec func(modelID string, version uint32) bool
	// OrderWorkUnits: this node can read an order's W.
	OrderWorkUnits bool
}

// billingQuery is nil when the chain serves the billing attestation query
// (any answer for an unknown task but "unknown query path") or declares the
// billing check off.
func (j V1Judge) billingQuery(ctx context.Context) error {
	_, err := j.Keeper.TaskBillingAttestation(ctx, make([]byte, 32))
	switch {
	case err == nil, errors.Is(err, chainclient.ErrNotFound):
		return nil
	case errors.Is(err, chainclient.ErrBillingQueryMissing):
		return V1VerifyChain{Keeper: j.Keeper}.billingQueryMayBeMissing(ctx)
	}
	return err
}

// Profile is nil when this node can judge V1 audits of the profile.
func (j V1Judge) Profile(ctx context.Context, modelID string, version uint32) error {
	snap, err := j.Keeper.CurrentModelProfile(ctx, modelID, strconv.FormatUint(uint64(version), 10))
	if err != nil {
		return fmt.Errorf("read profile %s@%d: %w", modelID, version, err)
	}
	a := v1verify.Ability{StepSeed: v1verify.StepSeedServed(), OrderWorkUnits: j.OrderWorkUnits, Tokenizer: j.Tokenizer,
		BillingSpec: j.BillingSpec != nil && j.BillingSpec(modelID, version)}
	if snap.Profile.RuntimeClass == chainclient.RuntimeClassCausalLMPrefillLogprobs {
		a.BillingQuery = j.billingQuery(ctx) == nil
	}
	return v1verify.Judgeable(snap.Profile, a)
}

// Readiness is nil when every configured profile can be judged.
func (j V1Judge) Readiness(ctx context.Context) error {
	if len(j.Profiles) == 0 {
		return errors.New("v1_verify: no model profile is configured")
	}
	var errs []error
	for _, p := range j.Profiles {
		if err := j.Profile(ctx, p.ModelID, p.ProfileVersion); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SupportGate refuses a model support intent for a model this node cannot
// judge under every configured profile of it.
func (j V1Judge) SupportGate(ctx context.Context, modelID string) error {
	found := false
	for _, p := range j.Profiles {
		if p.ModelID != modelID {
			continue
		}
		found = true
		if err := j.Profile(ctx, p.ModelID, p.ProfileVersion); err != nil {
			return fmt.Errorf("v1_verify: no verification support is declared: %w", err)
		}
	}
	if !found {
		return fmt.Errorf("v1_verify: model %s is not in local_identity.supported_model_profiles", modelID)
	}
	return nil
}

// v1ReadinessHolder holds the V1 readiness check of the runtime.
type v1ReadinessHolder struct {
	fn atomic.Pointer[func(context.Context) error]
}

// SetV1VerifyReadiness makes fn part of the model support readiness.
func (r *Runtime) SetV1VerifyReadiness(fn func(context.Context) error) {
	if r == nil || fn == nil {
		return
	}
	r.v1Readiness.fn.Store(&fn)
}

func (r *Runtime) checkV1VerifyReadiness(ctx context.Context) error {
	if r == nil {
		return nil
	}
	fn := r.v1Readiness.fn.Load()
	if fn == nil {
		return nil
	}
	return (*fn)(ctx)
}
