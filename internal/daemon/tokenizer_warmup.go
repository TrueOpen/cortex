package daemon

import (
	"context"
	"fmt"
	"strconv"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

// profileTokenizerWarmer is what the Worker hold reads: *modelservice.LocalService.
type profileTokenizerWarmer interface {
	ProfileTokenizerWarming(context.Context, modelservice.ProfileRef) (bool, string)
}

// tokenizerWarmupHold keeps a configured llm_text_v1 profile out of Worker
// handraises and acceptances while its tokenizer vocabulary is on its first
// load (handraise.WorkerProfileHold), so the first orders after a restart are
// not built from the engine's per-token bytes. Profiles of other
// capabilities, and Verifier duties, are never held. The hold itself --
// which loads hold, the cap, starting a load that has not started -- is the
// model service's (ProfileTokenizerWarming).
type tokenizerWarmupHold struct {
	warmer profileTokenizerWarmer
	text   map[string]bool // modelservice profile key (model_id@version) of each text profile
}

func newTokenizerWarmupHold(cfg config.Config, warmer profileTokenizerWarmer) *tokenizerWarmupHold {
	refs := ConfiguredTextProfiles(cfg)
	if warmer == nil || len(refs) == 0 {
		return nil
	}
	h := &tokenizerWarmupHold{warmer: warmer, text: make(map[string]bool, len(refs))}
	for _, ref := range refs {
		h.text[ref.ModelID+"@"+ref.ProfileVersion] = true
	}
	return h
}

func (h *tokenizerWarmupHold) WorkerProfileHold(modelID string, profileVersion uint32) error {
	version := strconv.FormatUint(uint64(profileVersion), 10)
	if h == nil || !h.text[modelID+"@"+version] {
		return nil
	}
	warming, why := h.warmer.ProfileTokenizerWarming(context.Background(), modelservice.ProfileRef{ModelID: modelID, ProfileVersion: version})
	if !warming {
		return nil
	}
	return fmt.Errorf("%w: profile %s@%s: %s", handraise.ErrProfileTokenizerWarming, modelID, version, why)
}
