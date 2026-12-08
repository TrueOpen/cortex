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

// Store writes the member's own copy of a file and returns its path, so the
// checker reads from disk rather than from this process.
type Store interface {
	Put(name string, content []byte) (path string, err error)
}

// ErrRegistrationNotHeld is Decide's refusal to judge a task whose profile
// registration the registry it was handed does not hold. It is the member's
// own configuration (a stale registry file, a checker pointed at the wrong
// one), never a verdict on the order: no vote is cast.
var ErrRegistrationNotHeld = errors.New("the registry this node judges with does not hold the profile's registration")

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
	if _, err := registry.EntryForRegistration(task.RegistrationHash); err != nil {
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
	// 3. The storage checked the opening's hash when the Worker uploaded it,
	// so an opening the member cannot obtain, or whose bytes are not the ones
	// recorded, is the Worker's own material: UNAVAILABLE, never a REJECT.
	opening, err := material.Opening(fetchCtx)
	if err != nil && stopped() != nil {
		return Vote{}, stopped()
	}
	if err != nil || uint64(len(opening)) != task.OpeningSizeBytes || sha256.Sum256(opening) != task.OpeningHash {
		return Vote{Verdict: OpeningUnavailable}, nil
	}

	// A speech checker recomputes the whole order: the two recorded values map to no step, and the task names
	// none (wire ANCHOR_SPEECH_GENERATION_V1 §6).
	steps := []uint64{}
	if request.Speech == nil {
		sampled, err := SampleFromRaw(task.Positions, request.Steps)
		if err != nil {
			return Vote{}, err
		}
		steps = []uint64{sampled[0], sampled[1]}
	}
	openingPath, err := store.Put(task.TaskID+".ivo", opening)
	if err != nil {
		return Vote{}, err
	}
	// The receipt's output_hash always goes to the checker: check 7 compares it
	// with the file hash the opening commits, and a mismatch is a REJECT the
	// Worker signed, whether or not any Task Builder serves the delivered file.
	verifyTask := VerifyTask{
		Request: request, Root: hex.EncodeToString(task.AnchorRoot[:]),
		Opening: openingPath, OpeningSHA: hex.EncodeToString(task.OpeningHash[:]),
		ReceiptFileSHA: hex.EncodeToString(task.OutputHash[:]),
		Steps:          steps, Label: task.TaskID,
	}
	// A delivered file the Builders do not serve does not stop checks 4 to 7:
	// the checker runs without it and abstains for GATEWAY_FILE only after the
	// step, frame and receipt hash checks have passed. Only a file matching
	// output_hash is handed over.
	if delivered, err := material.Delivered(fetchCtx); err == nil && sha256.Sum256(delivered) == task.OutputHash {
		path, err := store.Put(task.TaskID+".bin", delivered)
		if err != nil {
			return Vote{}, err
		}
		verifyTask.Delivered = path
	}
	result, err := checker.Verify(ctx, request.Model, verifyTask)
	if err != nil {
		return Vote{}, err
	}
	if request.Speech != nil {
		return SpeechPanelVote(result, task.Positions)
	}
	return PanelVote(result, task.Positions, request.Steps)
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
		switch {
		case outcome == WorkerFailed && result.Kind != replayKind:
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

// replayKind is the checker kind of a REJECT decided by the two sampled
// steps, the only REJECT whose positions are judged one by one (§7 check 5).
const replayKind = "steps"

// ReasonRequestInvalid is the checker kind whose abstain reason is
// REQUEST_INVALID, reused for the two refusals a member makes before the
// checker is reached.
const ReasonRequestInvalid = "request_not_registered"
