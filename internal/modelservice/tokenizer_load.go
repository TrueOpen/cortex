package modelservice

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
)

// How a profile's vocabulary is obtained, off the request path.
//
// A vocabulary is 7-20 MB of tokenizer.json to read, hash and parse. It is
// loaded in the background -- when the daemon's readiness pass resolves the
// configured profiles (PreloadProfileTokenizers), and as a fallback when a
// request resolves a profile that has none yet -- never on a request: a
// request that finds no loaded vocabulary builds its output from the
// engine's per-token bytes, exactly as when the profile has none. Loads are
// keyed by the profile's manifest_hash, run one per key (a second caller
// joins the first), and different keys load in parallel.
//
// The outcome of every load is kept and reported per profile
// (ProfileTokenizerStatuses): the daemon puts it in the readiness snapshot,
// cortexctl diagnostics, /readyz and /metrics, so a registered profile that
// serves without its vocabulary is visible rather than one warn line.

// TokenizerSource returns the tokenizer files a registered profile's manifest
// pins, the tokenizer.json verified against the manifest's digest (JSON nil
// when the manifest pins none). *modelmanifest.Fetcher implements it.
type TokenizerSource interface {
	TokenizerFiles(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error)
}

// SetTokenizerSource installs where profile tokenizers come from. Without one
// every chat output is built from the engine's per-token logprob bytes, the
// behaviour before vocabularies were read.
func (s *LocalService) SetTokenizerSource(source TokenizerSource) {
	s.mu.Lock()
	s.tokenizerSource = source
	s.mu.Unlock()
}

// TokenizerState is the outcome of a profile's latest vocabulary load.
type TokenizerState string

const (
	// TokenizerPending: the profile has not been resolved yet.
	TokenizerPending TokenizerState = "pending"
	// TokenizerLoading: the first load is running.
	TokenizerLoading TokenizerState = "loading"
	// TokenizerOK: committed outputs are built from the vocabulary.
	TokenizerOK TokenizerState = "ok"
	// TokenizerNotPinned: the manifest pins no tokenizer.json.
	TokenizerNotPinned TokenizerState = "not_pinned"
	// TokenizerMissing: no configured source holds the pinned tokenizer.json
	// (no cache copy, no hub cache configured, or no snapshot of the
	// manifest's source revision in it).
	TokenizerMissing TokenizerState = "missing"
	// TokenizerHashMismatch: a source holds a tokenizer.json that does not
	// hash to the manifest digest.
	TokenizerHashMismatch TokenizerState = "hash_mismatch"
	// TokenizerUnsupported: the tokenizer's decoder or model is not one whose
	// decode is the concatenation of its pieces.
	TokenizerUnsupported TokenizerState = "unsupported"
	// TokenizerInvalid: the pinned tokenizer.json does not parse.
	TokenizerInvalid TokenizerState = "invalid"
	// TokenizerError: anything else -- the profile or its manifest could not
	// be read, a file could not be opened.
	TokenizerError TokenizerState = "error"
	// TokenizerDisabled: this node reads no profile tokenizers.
	TokenizerDisabled TokenizerState = "disabled"
)

// TokenizerStates lists every state, for exporters that report one series
// per state.
var TokenizerStates = []TokenizerState{TokenizerPending, TokenizerLoading, TokenizerOK, TokenizerNotPinned, TokenizerMissing,
	TokenizerHashMismatch, TokenizerUnsupported, TokenizerInvalid, TokenizerError, TokenizerDisabled}

// Retry policy. A transient failure (missing, error: a file not there yet, a
// manifest not reachable) is retried every vocabularyRetry, the cadence the
// request path always had. A deterministic one (not_pinned, hash_mismatch,
// unsupported, invalid: a property of the hash-pinned manifest or tokenizer
// bytes, or of a snapshot file only an operator can fix) is retried after
// vocabularyBackoffInitial, doubling up to vocabularyBackoffMax.
const (
	vocabularyRetry          = time.Minute
	vocabularyBackoffInitial = time.Minute
	vocabularyBackoffMax     = time.Hour
	// vocabularyLoadTimeout bounds one background load, manifest fetch
	// included.
	vocabularyLoadTimeout = 2 * time.Minute
	// tokenizerWarmupCap bounds how long ProfileTokenizerWarming holds a
	// profile's Worker orders back, whatever the reason the first load has
	// not ended. A load is ~0.5 s for a 12.8 MB tokenizer (27B, measured) and
	// a few seconds for a 20 MB one on a slow CPU, plus a manifest read from
	// the cache; 30 s covers that with margin, while a Worker kept out of
	// the network much longer would cost more than the few outputs the old
	// path gets wrong. Past it the profile is offered from per-token bytes,
	// with a warning.
	tokenizerWarmupCap = 30 * time.Second
)

// vocabularyEntry is the load state of one manifest_hash.
type vocabularyEntry struct {
	vocab    *TokenVocabulary
	state    TokenizerState
	reason   string
	attempts int // loads that ended, successful or not
	// deterministicFailures counts consecutive deterministic failures; it
	// sets the backoff.
	deterministicFailures int
	retryAt               time.Time
	loadDuration          time.Duration
	// inflight is non-nil while a load runs and is closed when it ends.
	inflight chan struct{}
}

// profileTokenizer is what a profile key (model_id@profile_version) resolved
// to: its manifest_hash, or why it could not be resolved.
type profileTokenizer struct {
	manifest   string
	resolveErr string
	preloading bool
	// heldSince is when ProfileTokenizerWarming first held the profile back;
	// holdExpired is set once the hold outlived tokenizerWarmupCap.
	heldSince   time.Time
	holdExpired bool
}

var closedVocabularyWait = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// vocabularyFor returns the vocabulary the committed output of profile is
// built from, or nil to build it from the engine's per-token bytes as before:
// on the dev path, without a tokenizer source, when the manifest pins no
// tokenizer.json, when it cannot be obtained or parsed, and while it is still
// loading. It never waits: a profile with no settled vocabulary gets a
// background load started (unless one is running or the last failure is
// still backing off) and this request is served without it. A missing
// vocabulary never fails the task -- the decode corroboration still judges
// whatever is built. A loaded vocabulary is kept for the life of the
// process, since a manifest_hash never changes what it pins.
func (s *LocalService) vocabularyFor(ctx context.Context, profile localModelProfile) *TokenVocabulary {
	vocab, _ := s.startVocabularyLoad(ctx, profile)
	return vocab
}

// startVocabularyLoad returns profile's loaded vocabulary, or starts (or
// joins) its background load and returns a channel closed when that load
// ends. The channel is already closed when there is nothing to wait for.
func (s *LocalService) startVocabularyLoad(ctx context.Context, profile localModelProfile) (*TokenVocabulary, <-chan struct{}) {
	if profile.chain == nil {
		return nil, closedVocabularyWait
	}
	s.mu.RLock()
	source := s.tokenizerSource
	s.mu.RUnlock()
	if source == nil {
		return nil, closedVocabularyWait
	}
	key := profile.chain.ManifestHash.Hex()
	s.vocabMu.Lock()
	defer s.vocabMu.Unlock()
	s.noteProfileManifestLocked(profile.ModelID, profile.ProfileVersion, key)
	if s.vocabularies == nil {
		s.vocabularies = make(map[string]*vocabularyEntry)
	}
	entry := s.vocabularies[key]
	if entry == nil {
		entry = &vocabularyEntry{state: TokenizerLoading}
		s.vocabularies[key] = entry
	}
	switch {
	case entry.vocab != nil:
		return entry.vocab, closedVocabularyWait
	case entry.inflight != nil:
		return nil, entry.inflight
	case entry.attempts > 0 && time.Now().Before(entry.retryAt):
		return nil, closedVocabularyWait
	}
	entry.inflight = make(chan struct{})
	done := entry.inflight
	// The load outlives the request or readiness pass that started it.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vocabularyLoadTimeout)
	snapshot := *profile.chain
	go func() {
		defer cancel()
		s.loadVocabulary(loadCtx, source, key, profile.ModelID, profile.ProfileVersion, snapshot)
	}()
	return nil, done
}

func (s *LocalService) loadVocabulary(ctx context.Context, source TokenizerSource, key, modelID, profileVersion string, snapshot chainclient.CurrentProfileSnapshot) {
	started := time.Now()
	files, err := source.TokenizerFiles(ctx, snapshot)
	var vocab *TokenVocabulary
	configNote := files.ConfigNote
	if err == nil && files.JSON != nil {
		vocab, err = ParseTokenizerVocabularyWithConfig(files.JSON, files.Config)
		if err != nil && files.Config != nil {
			// A tokenizer_config.json that does not parse leaves the
			// vocabulary to tokenizer.json alone; an id only it would have
			// added then sends its output down the per-token path (Covers).
			if alone, aloneErr := ParseTokenizerVocabulary(files.JSON); aloneErr == nil {
				configNote = fmt.Sprintf("%s not merged: %v", modelmanifest.TokenizerConfigPath, err)
				vocab, err = alone, nil
			}
		}
	}
	elapsed := time.Since(started)
	state, reason, deterministic := classifyVocabularyLoad(files, vocab, err)
	if state == TokenizerOK {
		reason = configNote
	}

	s.vocabMu.Lock()
	entry := s.vocabularies[key]
	entry.attempts++
	entry.state, entry.reason, entry.loadDuration = state, reason, elapsed
	entry.vocab = vocab
	switch {
	case state == TokenizerOK:
		entry.deterministicFailures = 0
		entry.retryAt = time.Time{}
	case deterministic:
		entry.deterministicFailures++
		entry.retryAt = time.Now().Add(vocabularyBackoff(entry.deterministicFailures))
	default:
		entry.deterministicFailures = 0
		entry.retryAt = time.Now().Add(vocabularyRetry)
	}
	retryAt := entry.retryAt
	close(entry.inflight)
	entry.inflight = nil
	s.vocabMu.Unlock()

	log := slog.Default().With("model_id", modelID, "profile_version", profileVersion, "manifest_hash", key,
		"load_ms", elapsed.Milliseconds())
	if state == TokenizerOK {
		log.Info("profile tokenizer loaded; committed outputs are built from its vocabulary",
			"tokens", len(vocab.pieces), "config", configNote)
		return
	}
	log.Warn("profile tokenizer unavailable; committed outputs are built from the engine's per-token bytes",
		"state", string(state), "reason", reason, "retry_at", retryAt)
}

// vocabularyBackoff is the wait after the n-th consecutive deterministic
// failure: vocabularyBackoffInitial doubled n-1 times, at most
// vocabularyBackoffMax.
func vocabularyBackoff(n int) time.Duration {
	wait := vocabularyBackoffInitial
	for i := 1; i < n && wait < vocabularyBackoffMax; i++ {
		wait *= 2
	}
	return min(wait, vocabularyBackoffMax)
}

// classifyVocabularyLoad names a load's outcome and whether a retry could
// change it without an operator.
func classifyVocabularyLoad(files modelmanifest.TokenizerFiles, vocab *TokenVocabulary, err error) (state TokenizerState, reason string, deterministic bool) {
	switch {
	case err == nil && vocab != nil:
		return TokenizerOK, "", false
	case err == nil:
		return TokenizerNotPinned, "the profile manifest pins no tokenizer.json", true
	case errors.Is(err, modelmanifest.ErrTokenizerNotObtained) && errors.Is(err, modelmanifest.ErrHashMismatch):
		return TokenizerHashMismatch, err.Error(), true
	case errors.Is(err, modelmanifest.ErrTokenizerNotObtained):
		return TokenizerMissing, err.Error(), false
	case errors.Is(err, ErrUnsupportedTokenizer):
		return TokenizerUnsupported, err.Error(), true
	case errors.Is(err, ErrInvalidTokenizer):
		return TokenizerInvalid, err.Error(), true
	}
	return TokenizerError, err.Error(), false
}

func profileTokenizerKey(modelID, profileVersion string) string {
	return modelID + "@" + profileVersion
}

func (s *LocalService) noteProfileManifestLocked(modelID, profileVersion, manifest string) {
	if s.profileTokenizers == nil {
		s.profileTokenizers = make(map[string]*profileTokenizer)
	}
	key := profileTokenizerKey(modelID, profileVersion)
	p := s.profileTokenizers[key]
	if p == nil {
		p = &profileTokenizer{}
		s.profileTokenizers[key] = p
	}
	p.manifest, p.resolveErr = manifest, ""
}

// ProfileRef names one configured profile.
type ProfileRef struct {
	ModelID        string
	ProfileVersion string
}

// PreloadProfileTokenizers starts, without waiting, the vocabulary load of
// every profile in refs: each is resolved against the chain (as a request
// would) and its tokenizer loaded in the background. A profile already
// loaded, loading, being resolved, or backing off a failure is left alone,
// so calling this on every readiness pass costs nothing once settled.
func (s *LocalService) PreloadProfileTokenizers(ctx context.Context, refs []ProfileRef) {
	s.mu.RLock()
	source := s.tokenizerSource
	s.mu.RUnlock()
	if source == nil {
		return
	}
	for _, ref := range refs {
		key := profileTokenizerKey(ref.ModelID, ref.ProfileVersion)
		s.vocabMu.Lock()
		if s.profileTokenizers == nil {
			s.profileTokenizers = make(map[string]*profileTokenizer)
		}
		p := s.profileTokenizers[key]
		if p == nil {
			p = &profileTokenizer{}
			s.profileTokenizers[key] = p
		}
		if p.preloading {
			s.vocabMu.Unlock()
			continue
		}
		p.preloading = true
		s.vocabMu.Unlock()
		resolveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vocabularyLoadTimeout)
		go func(ref ProfileRef) {
			defer cancel()
			s.resolveAndStartVocabulary(resolveCtx, ref)
			s.vocabMu.Lock()
			s.profileTokenizers[key].preloading = false
			s.vocabMu.Unlock()
		}(ref)
	}
}

// LoadProfileTokenizer resolves ref, starts or joins its vocabulary load and
// waits for it to end (or ctx), then reports the profile's status. Nothing
// on the request path calls it.
func (s *LocalService) LoadProfileTokenizer(ctx context.Context, ref ProfileRef) ProfileTokenizerStatus {
	if done := s.resolveAndStartVocabulary(ctx, ref); done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	return s.ProfileTokenizerStatuses([]ProfileRef{ref})[0]
}

func (s *LocalService) resolveAndStartVocabulary(ctx context.Context, ref ProfileRef) <-chan struct{} {
	profile, err := s.resolveLocalProfile(ctx, ref.ModelID, ref.ProfileVersion)
	if err == nil && profile.chain == nil {
		err = errors.New("the profile is not chain-resolved, so no manifest pins a tokenizer")
	}
	if err != nil {
		s.vocabMu.Lock()
		if s.profileTokenizers == nil {
			s.profileTokenizers = make(map[string]*profileTokenizer)
		}
		key := profileTokenizerKey(ref.ModelID, ref.ProfileVersion)
		p := s.profileTokenizers[key]
		if p == nil {
			p = &profileTokenizer{}
			s.profileTokenizers[key] = p
		}
		p.resolveErr = err.Error()
		s.vocabMu.Unlock()
		return nil
	}
	_, done := s.startVocabularyLoad(ctx, profile)
	return done
}

// ProfileTokenizerStatus is one profile's vocabulary state.
type ProfileTokenizerStatus struct {
	ModelID        string
	ProfileVersion string
	State          TokenizerState
	// Reason says why State is not ok, or for ok how tokenizer_config.json
	// was used when that is worth saying; empty otherwise.
	Reason string
	// Tokens is the vocabulary's id space when State is ok.
	Tokens int
	// LoadDuration is how long the latest load took (fetch, hash, parse).
	LoadDuration time.Duration
	// RetryAt is when the next load may start after a failure.
	RetryAt time.Time
}

// OK reports whether committed outputs of the profile are built from its
// vocabulary.
func (s ProfileTokenizerStatus) OK() bool { return s.State == TokenizerOK }

// ProfileTokenizerStatuses reports the vocabulary state of each profile in
// refs, in order.
func (s *LocalService) ProfileTokenizerStatuses(refs []ProfileRef) []ProfileTokenizerStatus {
	s.mu.RLock()
	source := s.tokenizerSource
	s.mu.RUnlock()
	s.vocabMu.Lock()
	defer s.vocabMu.Unlock()
	out := make([]ProfileTokenizerStatus, 0, len(refs))
	for _, ref := range refs {
		status := ProfileTokenizerStatus{ModelID: ref.ModelID, ProfileVersion: ref.ProfileVersion}
		p := s.profileTokenizers[profileTokenizerKey(ref.ModelID, ref.ProfileVersion)]
		var entry *vocabularyEntry
		if p != nil && p.manifest != "" {
			entry = s.vocabularies[p.manifest]
		}
		switch {
		case source == nil:
			status.State, status.Reason = TokenizerDisabled, "no tokenizer source is configured"
		case entry != nil && entry.attempts > 0:
			status.State, status.Reason, status.LoadDuration, status.RetryAt = entry.state, entry.reason, entry.loadDuration, entry.retryAt
			if entry.vocab != nil {
				status.Tokens = len(entry.vocab.pieces)
			}
		case entry != nil:
			status.State = TokenizerLoading
		case p != nil && p.resolveErr != "":
			status.State, status.Reason = TokenizerError, "resolve profile: "+p.resolveErr
		default:
			status.State, status.Reason = TokenizerPending, "the profile has not been resolved yet"
		}
		out = append(out, status)
	}
	return out
}

// VocabularyUnknownIDFallbacks counts chat outputs built from the engine's
// per-token bytes although the profile's vocabulary was loaded, because a
// committed id was not in it, since the process started.
func (s *LocalService) VocabularyUnknownIDFallbacks() uint64 {
	return s.vocabUnknownIDFallbacks.Load()
}

// ProfileTokenizerWarming reports whether Worker orders of ref should be held
// back because its tokenizer vocabulary is on its first load, and why.
//
// It holds only while no load of the profile has ended: the first load is
// running, or the profile has not been resolved yet -- in which case its
// resolution and load are started here, in the background. Any end releases
// the profile for good: ok; a deterministic failure (served from per-token
// bytes, reported degraded); a transient one such as missing, which may
// never clear by itself (hf_hub_cache unset) and must not keep the Worker
// out of the network; a failed resolution. So does tokenizerWarmupCap. A
// node without a tokenizer source never holds.
func (s *LocalService) ProfileTokenizerWarming(ctx context.Context, ref ProfileRef) (bool, string) {
	s.mu.RLock()
	source := s.tokenizerSource
	s.mu.RUnlock()
	if source == nil {
		return false, ""
	}
	key := profileTokenizerKey(ref.ModelID, ref.ProfileVersion)
	now := time.Now()
	s.vocabMu.Lock()
	if s.profileTokenizers == nil {
		s.profileTokenizers = make(map[string]*profileTokenizer)
	}
	p := s.profileTokenizers[key]
	if p == nil {
		p = &profileTokenizer{}
		s.profileTokenizers[key] = p
	}
	reason, start := "", false
	switch {
	case p.holdExpired:
	case p.manifest != "":
		if entry := s.vocabularies[p.manifest]; entry == nil || entry.attempts == 0 {
			reason = "the first load of its tokenizer is running"
			start = entry == nil
		}
	case p.resolveErr != "" && !p.preloading:
		// The resolution failed: the load cannot start, and an order would
		// fail on the same resolution anyway.
	default:
		reason, start = "its tokenizer load has not started", !p.preloading
	}
	if reason == "" {
		s.vocabMu.Unlock()
		return false, ""
	}
	first := p.heldSince.IsZero()
	if first {
		p.heldSince = now
	}
	if now.Sub(p.heldSince) >= tokenizerWarmupCap {
		p.holdExpired = true
		heldFor := now.Sub(p.heldSince)
		s.vocabMu.Unlock()
		slog.Default().Warn("profile tokenizer still not loaded; Worker orders are taken again and built from the engine's per-token bytes",
			"model_id", ref.ModelID, "profile_version", ref.ProfileVersion, "held_for", heldFor.String(), "why", reason)
		return false, ""
	}
	s.vocabMu.Unlock()
	s.tokenizerWarmupRefusals.Add(1)
	if first {
		slog.Default().Info("holding Worker orders until the profile tokenizer loads",
			"model_id", ref.ModelID, "profile_version", ref.ProfileVersion, "why", reason, "at_most", tokenizerWarmupCap.String())
	}
	if start {
		s.PreloadProfileTokenizers(ctx, []ProfileRef{ref})
	}
	return true, reason
}

// TokenizerWarmupRefusals counts Worker handraises and acceptances refused by
// ProfileTokenizerWarming since the process started.
func (s *LocalService) TokenizerWarmupRefusals() uint64 {
	return s.tokenizerWarmupRefusals.Load()
}
