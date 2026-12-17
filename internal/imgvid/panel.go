package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// The panel member's side of §7. A member reads the order input, the opening
// file and the delivered file, checks each against the chain's hash, and the
// first check that does not hold decides the vote. The order is the contract's
// and not a convenience: it decides whose fault a task is, and a member that
// checked in another order could call the Worker's failure the Builders' or
// the other way round.
//
//	1. input: none matching input_hash from either source     UNAVAILABLE
//	2. request cannot be built or the checker refuses it      abstain, REQUEST_INVALID
//	3. opening: not fetched, or not the recorded hash/size    UNAVAILABLE
//	3a. LoRA files of the request (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4):
//	    one not obtained from the Task Builders' stores or the Worker,
//	    hashing to its name and within file.max_bytes        UNAVAILABLE
//	4..9 are the checker's, and come back as its vote.

// PositionVerdict is one recorded sample value and what the member decided
// about it. The entries name the audit's two raw values in recorded order,
// equal values included, and are matched entry by entry.
type PositionVerdict struct {
	Position uint64
	Verdict  Outcome
}

// Vote is a panel member's reveal: the verdict, the per-position verdicts a
// PASS or REJECT carries, and the reason an abstention carries.
type Vote struct {
	Verdict       Outcome
	Positions     []PositionVerdict
	AbstainReason string
}

// PanelTask is what the chain and the order say about one audited task, as a
// member reads it before it fetches anything.
type PanelTask struct {
	TaskID           string
	RegistrationHash string
	WorkUnits        uint64
	TaskType         TaskType
	// Positions are the audit's two recorded raw values, in recorded order.
	Positions [2]uint64
	// InputHash, OpeningHash and OutputHash are the chain's; OpeningSizeBytes
	// is the recorded opening size, which is checked with the hash.
	InputHash        [32]byte
	OpeningHash      [32]byte
	OpeningSizeBytes uint64
	OutputHash       [32]byte
	// AnchorRoot is the receipt's root, which the opening must rebuild.
	AnchorRoot [32]byte
	// FetchDeadline ends the fetch of the material, well before the judge's
	// own deadline (ctx's), which also has to hold the checker run (see
	// FetchDeadline the function). Material the Worker has not served by then
	// is UNAVAILABLE, a vote cast in time. Zero lets the fetch run to ctx's
	// deadline.
	FetchDeadline time.Time
	// MM7DeadlineFunc, when set by V1 StepComputer, computes a wall-clock
	// deadline from remaining chain blocks and measured block time strictly
	// for MM7 image/speech step checkers (populating CORTEX_CHECKER_DEADLINE_UNIX),
	// while MM7UntilHeightFunc bounds MM7 recompute by computeLimit height.
	// Neither function is ever applied to TextComputer or non-MM7 Video (ivcw/ivc4)
	// tasks, preserving 0ee8a0f non-height-cancelled Compute semantics (R6-C4).
	MM7DeadlineFunc    func(ctx context.Context) (time.Time, bool)
	MM7UntilHeightFunc func(ctx context.Context) (context.Context, context.CancelFunc)
}

// Material is the member's access to the three files of a task. Each returns
// the bytes it obtained, or an error when it could not obtain any: the member
// has already retried, and a failure here is a vote, not a retry.
type Material interface {
	// Input is served by the Task Builders and by the Worker's
	// anchor_commit_uri; either source counts.
	Input(ctx context.Context) ([]byte, error)
	// Opening is served by the Worker alone, from opening_uri.
	Opening(ctx context.Context) ([]byte, error)
	// Delivered is served by the Task Builders.
	Delivered(ctx context.Context) ([]byte, error)
}

// LoraMaterial is the optional part of a Material that obtains the LoRA files
// a request names (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4). It is asked for
// by type assertion, so a Material without it still compiles; Decide refuses to
// vote on a request with LoRAs when the Material or the Store lacks it.
type LoraMaterial interface {
	// Lora writes the file named sha256Hex to dir as <sha256Hex>.safetensors,
	// from the Task Builders' stores first and the Worker's data endpoint
	// after, keeping only bytes that hash to the name and are at most maxBytes
	// long. An error wrapping ErrLoraUnavailable means no source served it;
	// any other error is the member's own.
	Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error
}

// Store writes the member's own copy of a file and returns its path, so the
// checker reads from disk rather than from this process.
type Store interface {
	Put(name string, content []byte) (path string, err error)
}

// LoraStore is the optional part of a Store that gives a task its own LoRA
// directory, the checker's lora_dir, and removes it once the member voted
// (section 5.5: a panel member may delete after it voted).
type LoraStore interface {
	LoraDir(taskID string) (string, error)
	ReleaseLoraDir(taskID string)
}

// CASMaterial is the optional part of a Material that pulls and decrypts
// TVP2-protected MediaCAS assets (voice_prompt_sha256, audio_sha256, and
// private LoRA adapters) as RolePanelVerifier into a task-isolated directory,
// returning a release closure that zeroizes and deletes temporary files and
// closes the in-RAM secret buffers once verification finishes.
type CASMaterial interface {
	PrepareTaskCAS(ctx context.Context, taskID string, registry Registry, request Request) (casDir string, loraDir string, release func() error, unavailable bool, err error)
}

// LoraScaleResolver optionally resolves omitted/defaulted LoRA weights (scale_milli == 0)
// against the node's local whitelisted LoRA catalog using uint32(math.Round(default_weight * 1000)) (D-10).
type LoraScaleResolver interface {
	ResolveLoraScaleMilli(sha256Hex string, scaleMilli int64) (int64, error)
}

// ErrOwnMaterial is Decide's refusal to vote when the checker cannot read the
// files the member itself fetched and checked: the member's own failure.
var ErrOwnMaterial = errors.New("the member's own material is unreadable")

// ErrRegistrationNotHeld is Decide's refusal to judge a task whose profile
// registration the registry it was handed does not hold. It is the member's
// own configuration (a stale registry file, a checker pointed at the wrong
// one), never a verdict on the order: no vote is cast.
var ErrRegistrationNotHeld = errors.New("the registry this node judges with does not hold the profile's registration")

// ErrCASGatewayFileUnavailable signals that the external Gateway / Builder MediaCAS
// failed to serve a required task asset (404, 401/403 when local credentials are
// configured, 429/5xx, timeout, hash mismatch, or legacy TVP1 format), attributing
// the abstention to GATEWAY_FILE on-chain rather than leaving the Verifier silent
// (which would record verifier_miss) or blaming an honest Worker (R2-CX-01).
var ErrCASGatewayFileUnavailable = errors.New("gateway MediaCAS failed to serve a valid task asset")

// Decide runs §7 for one task and returns the reveal. It never returns an
// outcome it did not reach: an error here means the member could not vote at
// all, which is its own miss and not a verdict.
//
// The material is fetched under task.FetchDeadline. Material the Worker serves
// (the opening, the input when no Builder has it) that has not arrived by then
// is UNAVAILABLE, so a Worker that stalls its own data endpoint gets the vote
// it earned in time to commit it, not a silent member: a member left silent
// by the Worker is a member faulted for the Worker's doing.
func Decide(ctx context.Context, task PanelTask, registry Registry, material Material, store Store, checker *Checker) (Vote, error) {
	fetchCtx, cancel := ctx, context.CancelFunc(func() {})
	if !task.FetchDeadline.IsZero() {
		fetchCtx, cancel = context.WithDeadline(ctx, task.FetchDeadline)
	}
	defer cancel()
	// stopped is the member's own end (shutdown, or its judge deadline when
	// the fetch had a deadline of its own), which is no vote.
	stopped := func() error {
		if errors.Is(ctx.Err(), context.Canceled) || (!task.FetchDeadline.IsZero() && ctx.Err() != nil) {
			return ctx.Err()
		}
		return nil
	}
	// 0. A registry that does not hold the profile's registration is this
	// node's configuration, not the order: the member cannot judge the round
	// and must not vote on it, so the round is left without its vote rather
	// than turned into a REQUEST_INVALID abstention that would blame the
	// dispatch Builder and hide the member's own miss.
	entryName, canonicalRegHash, err := registry.VerifyRegistrationHash(task.RegistrationHash)
	if err != nil {
		return Vote{}, fmt.Errorf("%w: %v", ErrRegistrationNotHeld, err)
	}
	// 1. The input decides what was asked. Without it the member cannot build
	// the request, and the input is the Worker's own material too, so a member
	// that cannot get it from either source votes UNAVAILABLE.
	input, err := material.Input(fetchCtx)
	if local := (*localIOError)(nil); errors.As(err, &local) {
		return Vote{}, err
	}
	if err != nil && stopped() != nil {
		return Vote{}, stopped()
	}
	if err != nil || sha256.Sum256(input) != task.InputHash {
		return Vote{Verdict: OpeningUnavailable}, nil
	}
	// 2. An input or a W that does not make a request is the dispatch
	// Builder's fault: the order should not have been dispatched.
	request, err := BuildRequest(registry, task.RegistrationHash, task.WorkUnits, task.TaskType, task.TaskID, input)
	if err != nil {
		var refused *RequestError
		var invalid *InputError
		if errors.As(err, &refused) || errors.As(err, &invalid) {
			return abstain(ReasonRequestInvalid)
		}
		return Vote{}, err
	}
	if request.Model != entryName {
		return Vote{}, fmt.Errorf("%w: resolved model %q != verified entry %q", ErrRegistrationNotHeld, request.Model, entryName)
	}
	// 3. The storage checked the opening's hash when the Worker uploaded it,
	// so an opening the member cannot obtain, or whose bytes are not the ones
	// recorded, is the Worker's own material: UNAVAILABLE, never a REJECT.
	opening, err := material.Opening(fetchCtx)
	if local := (*localIOError)(nil); errors.As(err, &local) || errors.Is(err, ErrOwnMaterial) {
		return Vote{}, err
	}
	if err != nil && stopped() != nil {
		return Vote{}, stopped()
	}
	if err != nil || uint64(len(opening)) != task.OpeningSizeBytes || sha256.Sum256(opening) != task.OpeningHash {
		return Vote{Verdict: OpeningUnavailable}, nil
	}
	// 3a. Private MediaCAS assets (voice_prompt_sha256, audio_sha256, and/or
	// private TVP1 LoRAs) and public LoRA files, fetched before replay.
	// Omitted LoRA weights were already resolved exclusively from the registered
	// Entry's lora_whitelist inside BuildRequest (中-3); never substitute local
	// catalog defaults or a hardcoded 1000 fallback.
	casDir := ""
	loraDir := ""
	needsVoiceCAS := request.Speech != nil && request.Speech.VoicePromptSHA256 != ""
	needsAudioCAS := request.Transcribe != nil && request.Transcribe.AudioSHA256 != ""
	needsLoRA := len(request.Loras) > 0
	if needsLoRA {
		for _, l := range request.Loras {
			if l.ScaleMilli <= 0 {
				return abstain(ReasonRequestInvalid)
			}
		}
	}
	if needsVoiceCAS || needsAudioCAS || needsLoRA {
		if casMat, ok := material.(CASMaterial); ok {
			cDir, cLoraDir, releaseCAS, unavailable, err := casMat.PrepareTaskCAS(fetchCtx, task.TaskID, registry, request)
			if releaseCAS != nil {
				defer func() { _ = releaseCAS() }()
			}
			if err != nil {
				if stopped() != nil {
					return Vote{}, stopped()
				}
				if errors.Is(err, ErrCASGatewayFileUnavailable) {
					return abstain(ReasonGatewayFile)
				}
				return Vote{}, err
			}
			if unavailable {
				return Vote{Verdict: OpeningUnavailable}, nil
			}
			casDir = cDir
			loraDir = cLoraDir
		}
	}
	if needsLoRA && loraDir == "" {
		dir, release, unavailable, err := fetchLoras(ctx, fetchCtx, task.TaskID, registry, request, material, store)
		// The cache is released whatever happened: a fetch that failed holds
		// it too, and a reference never given back stops it being pruned.
		if release != nil {
			defer release()
		}
		if err != nil {
			return Vote{}, err
		}
		if unavailable {
			return Vote{Verdict: OpeningUnavailable}, nil
		}
		loraDir = dir
	}

	entry, eErr := registry.Entry(request.Model)
	if eErr != nil {
		return Vote{}, eErr
	}
	// A speech or transcription checker does not map recorded positions to image/video denoising steps.
	// Image/video diffusion maps positions against effective_denoise_steps (E-3).
	steps := []uint64{}
	effectiveDenoiseSteps := request.Steps
	if request.Speech == nil && request.Transcribe == nil {
		_, effSteps, effErr := EffectiveDenoiseSteps(entry, request)
		if effErr != nil || effSteps < 2 {
			return abstain(ReasonRequestInvalid)
		}
		effectiveDenoiseSteps = effSteps
		sampled, err := SampleFromRaw(task.Positions, effectiveDenoiseSteps)
		if err != nil {
			return Vote{}, err
		}
		steps = []uint64{sampled[0], sampled[1]}
	}
	inputPath, err := store.Put(task.TaskID+".input.bin", input)
	if err != nil {
		return Vote{}, err
	}
	openingPath, err := store.Put(task.TaskID+".ivo", opening)
	if err != nil {
		return Vote{}, err
	}
	orderLoras := make([]LoraRef, len(request.Loras))
	copy(orderLoras, request.Loras)
	// The receipt's output_hash always goes to the checker: check 7 compares it
	// with the file hash the opening commits, and a mismatch is a REJECT the
	// Worker signed, whether or not any Task Builder serves the delivered file.
	verifyTask := VerifyTask{
		Request: request, Root: hex.EncodeToString(task.AnchorRoot[:]),
		InputFile: inputPath, InputSHA: hex.EncodeToString(task.InputHash[:]),
		OrderLoras: orderLoras,
		Opening:    openingPath, OpeningSHA: hex.EncodeToString(task.OpeningHash[:]),
		ReceiptFileSHA:           hex.EncodeToString(task.OutputHash[:]),
		Steps:                    steps, Positions: []uint64{task.Positions[0], task.Positions[1]},
		Label:                    task.TaskID, LoraDir: loraDir, CASDir: casDir,
		ExpectedRegistrationHash: canonicalRegHash,
		ExpectedRegistrySHA256:   registry.SHA256,
	}
	// A delivered file the Builders do not serve does not stop checks 4 to 7:
	// the checker runs without it and abstains for GATEWAY_FILE only after the
	// step, frame and receipt hash checks have passed. Only a file matching
	// output_hash is handed over. A local verifier disk read error on Delivered
	// is this member's own fault (中-8: never hidden or blamed on miner).
	delivered, delivErr := material.Delivered(fetchCtx)
	if local := (*localIOError)(nil); errors.As(delivErr, &local) || errors.Is(delivErr, ErrOwnMaterial) {
		return Vote{}, delivErr
	}
	if delivErr == nil && sha256.Sum256(delivered) == task.OutputHash {
		path, err := store.Put(task.TaskID+".bin", delivered)
		if err != nil {
			return Vote{}, err
		}
		verifyTask.Delivered = path
	}
	verifyCtx := ctx
	if task.TaskType != VideoGeneration && (entry.IsMM7() || checker.IsMM7()) {
		if task.MM7UntilHeightFunc != nil {
			var heightCancel context.CancelFunc
			verifyCtx, heightCancel = task.MM7UntilHeightFunc(verifyCtx)
			defer heightCancel()
		}
		if task.MM7DeadlineFunc != nil {
			if dl, ok := task.MM7DeadlineFunc(verifyCtx); ok {
				if existing, hasExisting := verifyCtx.Deadline(); !hasExisting || dl.Before(existing) {
					var verifyCancel context.CancelFunc
					verifyCtx, verifyCancel = context.WithDeadline(verifyCtx, dl)
					defer verifyCancel()
				}
			}
		}
	}
	result, err := checker.Verify(verifyCtx, request.Model, verifyTask)
	if err != nil {
		return Vote{}, err
	}
	if result.Vote == "ABSTAIN" && result.Kind == "opening_unavailable" {
		// The member fetched the opening and every LoRA file itself and checked
		// each against the chain's hash and its name before the checker ran, so a
		// checker that cannot read them is reading this member's own copies
		// (another directory, a full disk, a file cleared before the replay). That
		// is the member's failure: no vote, never UNAVAILABLE against the Worker.
		return Vote{}, fmt.Errorf("%w: the checker could not read this member's own verified copies: %s", ErrOwnMaterial, result.Reason)
	}
	if result.Vote == "ABSTAIN" && result.Kind == "gateway_file" && verifyTask.Delivered != "" && verifyTask.CASDir == "" {
		// When this member itself verified and wrote verifyTask.Delivered locally
		// (and no external MediaCAS directory is involved), a checker reporting
		// gateway_file failed to read this member's own local copy (中-8).
		return Vote{}, fmt.Errorf("%w: the checker could not read this member's own verified delivered copy: %s", ErrOwnMaterial, result.Reason)
	}
	if request.Speech != nil || request.Transcribe != nil {
		return SpeechPanelVote(result, task.Positions)
	}
	return PanelVote(result, task.Positions, effectiveDenoiseSteps)
}

// fetchLoras obtains the request's LoRA files into the task's LoRA directory,
// under fetchCtx. unavailable is true when a file could not be obtained from
// any source by the fetch deadline (fetchCtx's); an error is the member's own
// failure (no LoRA support, its disk, ctx itself ending), which is no vote at
// all. release, when not nil, must be called whatever the outcome.
func fetchLoras(ctx, fetchCtx context.Context, taskID string, registry Registry, request Request, material Material, store Store) (dir string, release func(), unavailable bool, err error) {
	source, ok := material.(LoraMaterial)
	if !ok {
		return "", nil, false, errors.New("the request names LoRA files and this member's material source cannot fetch them")
	}
	loraStore, ok := store.(LoraStore)
	if !ok {
		return "", nil, false, errors.New("the request names LoRA files and this member's store has no LoRA directory")
	}
	entry, err := registry.Entry(request.Model)
	if err != nil {
		return "", nil, false, err
	}
	if entry.OrderInput == nil || entry.OrderInput.Lora == nil {
		return "", nil, false, fmt.Errorf("entry %q registers no lora block", request.Model)
	}
	dir, err = loraStore.LoraDir(taskID)
	if err != nil {
		return "", nil, false, err
	}
	release = func() { loraStore.ReleaseLoraDir(taskID) }
	for _, lora := range request.Loras {
		err := source.Lora(fetchCtx, lora.SHA256, entry.OrderInput.Lora.File.MaxBytes, dir)
		var local *localIOError
		switch {
		case err == nil:
		case errors.As(err, &local):
			return "", release, false, err
		case errors.Is(err, ErrLoraUnavailable):
			return "", release, true, nil
		case ctx.Err() != nil:
			return "", release, false, ctx.Err()
		case fetchCtx.Err() != nil:
			// The fetch deadline passed with the file not served: the Worker
			// (the last source) did not serve what it used in time.
			return "", release, true, nil
		default:
			return "", release, false, err
		}
	}
	return dir, release, false, nil
}

// SpeechPanelVote turns the checker's verdict on a speech order into the reveal (wire ANCHOR_SPEECH_GENERATION_V1
// §7). Position verdicts carry no step: a PASS marks both recorded positions PASS and a REJECT marks both
// NO_VERDICT, whatever check decided it.
func SpeechPanelVote(result VerifyResult, positions [2]uint64) (Vote, error) {
	outcome, err := ClassifyVerdict(result.Vote, result.Kind)
	if err != nil {
		return Vote{}, err
	}
	switch outcome {
	case VerifierFailed, OpeningUnavailable:
		return Vote{Verdict: outcome}, nil
	case NoConsensus:
		return abstain(result.Kind)
	}
	verdict := Passed
	if outcome == WorkerFailed {
		verdict = NoConsensus
	}
	return Vote{Verdict: outcome, Positions: []PositionVerdict{{positions[0], verdict}, {positions[1], verdict}}}, nil
}

// PanelVote turns the checker's verdict into the reveal of §7.
//
// A REJECT from the replay (checker kind "steps") marks the differing
// position REJECT, a checked equal one PASS and one the member never reached
// NO_VERDICT; a REJECT from any other check marks both positions NO_VERDICT,
// because neither was judged by it, whatever the replay map says. A PASS has reached both, so both are PASS.
//
// VERIFIER_FAIL is the member's own failure: it must not reveal at all, and
// stays out of the round rather than voting that the Worker was fine or not.
func PanelVote(result VerifyResult, positions [2]uint64, steps uint64) (Vote, error) {
	outcome, err := ClassifyVerdict(result.Vote, result.Kind)
	if err != nil {
		return Vote{}, err
	}
	switch outcome {
	case VerifierFailed:
		return Vote{Verdict: VerifierFailed}, nil
	case OpeningUnavailable:
		return Vote{Verdict: OpeningUnavailable}, nil
	case NoConsensus:
		reason, err := AbstainReason(result.Kind)
		if err != nil {
			return Vote{}, err
		}
		return Vote{Verdict: NoConsensus, AbstainReason: reason}, nil
	}
	sampled, err := SampleFromRaw(positions, steps)
	if err != nil {
		return Vote{}, err
	}
	vote := Vote{Verdict: outcome, Positions: make([]PositionVerdict, 0, 2)}
	for i, position := range positions {
		verdict := Passed
		isReplayKind := result.Kind == replayKind || result.Kind == replayKindDenoise
		switch {
		case outcome == WorkerFailed && !isReplayKind:
			// A REJECT decided by any check other than the replay (the
			// opening, its structure, the frames or the delivered file)
			// judged neither position, even when the replay ran and matched
			// before it: both are NO_VERDICT (§7).
			verdict = NoConsensus
		case outcome == WorkerFailed:
			// Absent is not false: a step the member never reached is
			// unjudged, and claiming it passed or failed would be a claim the
			// member cannot back.
			replayed, reached := result.Replay[decimal(sampled[i])]
			switch {
			case !reached:
				verdict = NoConsensus
			case replayed:
				verdict = Passed
			default:
				verdict = WorkerFailed
			}
		}
		vote.Positions = append(vote.Positions, PositionVerdict{Position: position, Verdict: verdict})
	}
	return vote, nil
}

func abstain(kind string) (Vote, error) {
	reason, err := AbstainReason(kind)
	if err != nil {
		return Vote{}, err
	}
	return Vote{Verdict: NoConsensus, AbstainReason: reason}, nil
}

// replayKind ("steps") and replayKindDenoise ("denoise", emitted by embedded P1
// verifier with per-step Replay entries) are the checker kinds of a REJECT
// decided by the two sampled steps (§7 check 5, 低-6). When Replay is empty
// (e.g. ivc4 video trajectory denoise), !reached marks both positions NO_VERDICT.
const (
	replayKind        = "steps"
	replayKindDenoise = "denoise"
)

// ReasonRequestInvalid is the checker kind whose abstain reason is
// REQUEST_INVALID, reused for the two refusals a member makes before the
// checker is reached.
const ReasonRequestInvalid = "request_not_registered"

// ReasonGatewayFile is the checker kind whose abstain reason is GATEWAY_FILE,
// used when Gateway / Builder MediaCAS storage fails to serve voice or audio-in
// material while the Worker's own opening and input are valid (R2-CX-01).
const ReasonGatewayFile = "gateway_file"
