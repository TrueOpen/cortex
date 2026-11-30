package modelservice

import (
	"errors"
	"strconv"
	"strings"
)

// The model boundary has exactly three kinds of failure, and the difference
// between them is what the scheduler does next -- not how severe they look.
//
// Until now a caller could only tell them apart by matching the message text,
// and nothing did: every failure took the same road, RetryCount++ and another
// full generation. A deterministic refusal therefore spent the whole retry
// budget re-asking a question whose answer cannot change, and on a real vLLM
// node each of those attempts is a multi-minute occupation of the only GPU the
// node has. That is the loop this classification exists to break: the class is
// the scheduler's instruction, carried on the error itself so it survives
// wrapping and needs no string comparison.
//
// The three are deliberately not a severity ladder:
//
//   - FaultTransient       the same call may succeed later. Retry it.
//   - FaultDeterministic   the same inputs reproduce it. Re-running the model
//     changes nothing, so stop calling the model and say why.
//   - FaultRegenerationForbidden  re-running the model is not merely useless,
//     it is unsafe: signed material naming the previous run's bytes already
//     exists, and a second run would sign different bytes for one task.
//
// FaultUnclassified is the default for an unmarked error and keeps the previous
// behaviour (bounded retries), because an error nobody has classified is not
// evidence that retrying is pointless.
type FaultClass uint8

const (
	FaultUnclassified FaultClass = iota
	FaultTransient
	FaultDeterministic
	FaultRegenerationForbidden
)

func (c FaultClass) String() string {
	switch c {
	case FaultTransient:
		return "transient"
	case FaultDeterministic:
		return "deterministic"
	case FaultRegenerationForbidden:
		return "regeneration-forbidden"
	default:
		return "unclassified"
	}
}

// Fault codes for the generation-evidence contract. They are stable operator
// -facing identifiers: a runbook, a dashboard and a durable halt record all name
// the same string, so renaming one is a breaking change to all three.
const (
	// FaultCodeTokenBudgetExceeded: the model returned more generated tokens
	// than the task's frozen max_output_tokens. The receipt would commit to a
	// generation the order never authorised.
	FaultCodeTokenBudgetExceeded = "GENERATION_TOKEN_BUDGET_EXCEEDED"
	// FaultCodeTokenEvidenceCountMismatch: the generated token ids and the
	// per-position values do not cover each other one to one. Nothing about the
	// budget is decided here -- the count itself is not trustworthy yet.
	FaultCodeTokenEvidenceCountMismatch = "GENERATION_TOKEN_EVIDENCE_COUNT_MISMATCH"
	// FaultCodeFinishReasonInconsistent: the finish reason contradicts the
	// generated tokens under the task's parameters.
	FaultCodeFinishReasonInconsistent = "GENERATION_FINISH_REASON_INCONSISTENT"
	// FaultCodeResponseEvidenceDisagreement: the InferResponse's own count or
	// finish reason contradicts the evidence artifacts it produced.
	FaultCodeResponseEvidenceDisagreement = "GENERATION_RESPONSE_EVIDENCE_DISAGREEMENT"
	// FaultCodeOutputFramesAlreadySigned: this task already has signed output
	// stream frames, so a fresh generation would sign a different prefix under
	// one task hash. Raised by the Worker, not by a model call — the code lives
	// here so every fault code an operator can see has one registry.
	FaultCodeOutputFramesAlreadySigned = "OUTPUT_FRAMES_ALREADY_SIGNED"
	// FaultCodeAnchorCommitTokenMismatch: the engine's AnchorCommitV1 names
	// other tokens than the completion delivered (ErrAnchorCommitMismatch), so
	// no receipt may be signed over it. Another generation cannot repair this
	// completion's commitment.
	FaultCodeAnchorCommitTokenMismatch = "ANCHOR_COMMIT_TOKEN_MISMATCH"
	// FaultCodeAnchorCommitEmptyGeneration: the completion delivered no
	// generated token (ErrAnchorCommitEmptyGeneration). The engine issues no
	// anchor commitment over a prompt alone, so a task whose Profile requires
	// WORKER_ANCHOR_OPENING ends without a receipt.
	FaultCodeAnchorCommitEmptyGeneration = "ANCHOR_COMMIT_EMPTY_GENERATION"
	// FaultCodeAnchorCommitUnavailable: a streamed completion was delivered
	// but the engine did not serve its anchor commitment: it no longer knows
	// the completion (404 past the grace period), refuses to finalise it (409
	// or another answer that is not a commitment), or was still not ready when
	// the commitment window ended. The output frames of this completion are
	// already signed, so generating again cannot repair it: the scheduler
	// stops at this reason instead of re-running the model and ending at
	// OUTPUT_FRAMES_ALREADY_SIGNED with the cause hidden.
	FaultCodeAnchorCommitUnavailable = "ANCHOR_COMMIT_UNAVAILABLE"
	// FaultCodeRequestRefused: the model service refused the request itself as
	// invalid (HTTP 400, 413 or 422; gRPC InvalidArgument or OutOfRange) -- an
	// output budget above the engine's context length, most of all. The request
	// is built from the task's frozen inputs, so sending it again is refused
	// again.
	FaultCodeRequestRefused = "MODEL_SERVICE_REQUEST_REFUSED"
	// FaultCodeAnchorSeedInputs: the seed binding is on and the request lacks
	// a fact the engine derives the sampling seed from (chain id, a canonical
	// task id, the order's generation parameters). Nothing is generated: the
	// validators would not reproduce a seed derived from anything else.
	FaultCodeAnchorSeedInputs = "ANCHOR_SEED_INPUTS"
	// FaultCodeAnchorSeedXArgsRejected: the engine refused the seed facts of
	// a generation request (400, slp_seed_xargs_unsupported) rather than
	// sample with a seed the validators would not reproduce. The task is not
	// generated again: it would send the same facts.
	FaultCodeAnchorSeedXArgsRejected = "ANCHOR_SEED_XARGS_REJECTED"
	// FaultCodeAnchorCommitSeedRule: the seed binding is on and the engine's
	// AnchorCommitV1 of a sampled order does not declare the seed rule
	// (ErrAnchorCommitSeedRule), so no receipt may be signed over it.
	FaultCodeAnchorCommitSeedRule = "ANCHOR_COMMIT_SEED_RULE"
)

// requestRefusedStatus reports whether an HTTP status means the model service
// rejected the request as invalid, as opposed to failing to serve it. 401, 403
// and 404 are left unclassified on purpose: they describe this node's
// configuration (a key, a model not loaded yet), which an operator can repair
// while the task waits, so they keep the bounded retries.
func requestRefusedStatus(status int) bool {
	switch status {
	case 400, 413, 422:
		return true
	}
	return false
}

// refusedRequest classifies a request the model service rejected as invalid.
func refusedRequest(err error, path string, status int) error {
	return Deterministic(FaultCodeRequestRefused, err, FaultStr("path", path), FaultInt("status", status))
}

// FaultField is one scalar diagnostic value carried by a Fault.
//
// Values are scalars only, and that is a rule rather than a convenience: this
// text reaches logs, the admin socket and a durable halt record. Prompts, model
// input, output text, signatures and key material must never be placed here.
// Counts, limits, lengths, identifiers and hashes are what belongs.
type FaultField struct {
	Key   string
	Value string
}

// FaultStr, FaultUint and FaultInt build a FaultField. They exist so that a call
// site reads as a list of measurements rather than a list of Sprintf calls.
func FaultStr(key, value string) FaultField { return FaultField{Key: key, Value: value} }
func FaultUint(key string, v uint64) FaultField {
	return FaultField{Key: key, Value: strconv.FormatUint(v, 10)}
}
func FaultInt(key string, v int) FaultField {
	return FaultField{Key: key, Value: strconv.Itoa(v)}
}

// Fault is a classified model-service failure. It wraps the underlying error so
// errors.Is/errors.As keep working through it, and it is itself discoverable
// with errors.As after any number of fmt.Errorf("%w") wrappings.
type Fault struct {
	Class  FaultClass
	Code   string
	Fields []FaultField
	err    error
}

func (f *Fault) Error() string {
	if f == nil {
		return "<nil model fault>"
	}
	var b strings.Builder
	if f.err != nil {
		b.WriteString(f.err.Error())
	}
	b.WriteString(" [")
	b.WriteString(f.Code)
	for _, field := range f.Fields {
		b.WriteByte(' ')
		b.WriteString(field.Key)
		b.WriteByte('=')
		b.WriteString(field.Value)
	}
	b.WriteByte(']')
	return b.String()
}

func (f *Fault) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.err
}

// NewFault classifies err. A nil err yields nil so the constructors can be used
// inline on a call that may not have failed.
func NewFault(class FaultClass, code string, err error, fields ...FaultField) error {
	if err == nil {
		return nil
	}
	return &Fault{Class: class, Code: code, Fields: fields, err: err}
}

// Transient marks a failure the same call may recover from.
func Transient(code string, err error, fields ...FaultField) error {
	return NewFault(FaultTransient, code, err, fields...)
}

// Deterministic marks a failure the same inputs reproduce. The caller must stop
// re-running the model rather than spend its retry budget on it.
func Deterministic(code string, err error, fields ...FaultField) error {
	return NewFault(FaultDeterministic, code, err, fields...)
}

// RegenerationForbidden marks a failure whose remedy must not be another
// generation, because signed material already names the previous run's bytes.
func RegenerationForbidden(code string, err error, fields ...FaultField) error {
	return NewFault(FaultRegenerationForbidden, code, err, fields...)
}

// ClassOf reports the class of err, looking through every wrapping layer.
//
// The pre-existing retryableError is read as FaultTransient rather than being
// migrated: it already marks exactly that, it is produced on the HTTP path in
// two places and by the gRPC transport, and re-spelling it would be a rename
// with no reader. A Fault found first wins, so an explicit classification always
// outranks the inferred one.
func ClassOf(err error) FaultClass {
	if err == nil {
		return FaultUnclassified
	}
	var fault *Fault
	if errors.As(err, &fault) {
		return fault.Class
	}
	var retryable retryableError
	if errors.As(err, &retryable) {
		return FaultTransient
	}
	return FaultUnclassified
}

// FaultCode is the stable code of err, or "" when it carries no Fault.
func FaultCode(err error) string {
	var fault *Fault
	if errors.As(err, &fault) {
		return fault.Code
	}
	return ""
}

// FaultFields are the structured diagnostics of err, or nil.
func FaultFields(err error) []FaultField {
	var fault *Fault
	if errors.As(err, &fault) {
		return fault.Fields
	}
	return nil
}
