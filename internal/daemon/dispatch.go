package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchstream"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// dispatchMessageSchemaVersion is schema_version of DispatchAcceptV1 and
// DispatchRejectV1, as in wire's dispatch vectors.
const dispatchMessageSchemaVersion = 1

// maxAcceptWindow caps how far ahead of this node's clock the C4 deadline
// taken from accept_deadline_ms (an absolute Unix-ms time on the Builder's
// clock, which this node does not trust) may lie: a Builder cannot make this
// node hold an answer, a lease or a deadline entry open for longer. Real
// windows are seconds; it needs no configuration.
const maxAcceptWindow = 5 * time.Minute

// ErrOfferDropped marks a DispatchOfferV1 that failed CD §5.1 check 1: it is
// not this node's ticket to answer, so it is logged and dropped and no reject
// is ever signed for it. Permanent for the stream Handler.
var ErrOfferDropped = errors.New("dispatch offer dropped")

// DispatchChainView is the chain authority the Dispatcher reads. Every read of
// one offer evaluation is pinned to the one committed height it started from
// (Q18), so a ticket is never judged on facts from two heights.
// *chainclient.KeeperABCIClient satisfies it.
type DispatchChainView interface {
	CommittedHeight(context.Context) (uint64, error)
	CortexNodeAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.CortexNodeSnapshot, error)
	ServiceBondAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.ServiceBondSnapshot, error)
	CurrentServiceKey(ctx context.Context, participantType, operatorAddress string, height uint64) (chainclient.ServiceKeySnapshot, error)
	ModelSupportScopeAt(ctx context.Context, operatorAddress, modelID, profileVersion string, height uint64) (chainclient.CommittedModelSupportScope, error)
	BuilderVrfKeyAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.VrfKeySnapshot, error)
	BuilderSetAt(ctx context.Context, height uint64) (chainclient.BuilderSetSnapshot, error)
	DispatchEpochAt(ctx context.Context, earliestSubmitHeight, height uint64) (chainclient.DispatchEpochSnapshot, error)
	SessionAt(ctx context.Context, sessionID []byte, height uint64) (chainclient.SessionSnapshot, error)
	DispatchParamsAt(ctx context.Context, height uint64) (chainclient.DispatchParamsSnapshot, error)
	WorkerLiabilityParamsAt(ctx context.Context, height uint64) (chainclient.WorkerLiabilityParamsSnapshot, error)
	// The S5 record reads are never memoised: each one asks for the latest
	// committed state.
	DispatchRecord(ctx context.Context, sessionID []byte, orderSequence uint64) (chainclient.DispatchRecordSnapshot, error)
	DispatchAssignment(ctx context.Context, taskID []byte) (chainclient.DispatchAssignmentSnapshot, error)
	// The S6 compensation reads, never memoised either.
	DispatchCompensationClaim(ctx context.Context, ticket []byte) (chainclient.DispatchClaimSnapshot, error)
	DispatchCompensationClaimsByBuilder(ctx context.Context, builder string) (uint64, []chainclient.DispatchClaimSnapshot, error)
	DispatchWinnerIneligible(ctx context.Context, ticket []byte) (chainclient.DispatchWinnerIneligibleSnapshot, error)
}

var _ DispatchChainView = (*chainclient.KeeperABCIClient)(nil)

// DispatchHandraise is the part of the StandingHandraiser the Dispatcher uses.
type DispatchHandraise interface {
	Current(builder string) (CurrentHandraise, bool)
	HoldsRoot(ctx context.Context, builder string, digest [32]byte) (bool, error)
	Refresh(ctx context.Context, builder string) error
	// RefreshCapacity is Refresh before a capacity reject: a shrink is signed
	// from the chain facts already held, without reading the chain.
	RefreshCapacity(ctx context.Context, builder string) error
	// ShrinkSoon asks for a fast shrink to every Builder but offering without
	// waiting: a lease just took a slot for offering's offer.
	ShrinkSoon(offering string)
	Notify()
}

var _ DispatchHandraise = (*StandingHandraiser)(nil)

// DispatchEnqueuer is the part of dispatchstream.Session the Dispatcher uses.
type DispatchEnqueuer interface {
	Enqueue(context.Context, dispatchstream.Outgoing) (uint64, error)
	WasSent(seq uint64) bool
	// Flush sends what is pending on the stream now and reports whether the
	// message Enqueue returned seq for was written to it by this process.
	Flush(ctx context.Context, seq uint64) bool
}

var _ DispatchEnqueuer = (*dispatchstream.Session)(nil)

// DispatchInputSink publishes verified input under the task hash (TD §2.2,
// §5.1). *evidence.Store satisfies it.
type DispatchInputSink interface {
	Write(context.Context, evidence.WriteRequest) (evidence.Ref, error)
}

var _ DispatchInputSink = (*evidence.Store)(nil)

// DispatchEvidenceDropper retires a never-recorded ticket's evidence scope.
// *evidence.Store satisfies it.
type DispatchEvidenceDropper interface {
	DropNamespace(context.Context, codec.Hash) error
}

var _ DispatchEvidenceDropper = (*evidence.Store)(nil)

// DispatcherConfig configures the Worker side of Phase 1 dispatch.
type DispatcherConfig struct {
	ChainID  string
	Operator string // this Cortex operator; tickets must target it
	// FeeDenom is tx.fee_denom: the EIP-712 order domain binds it, so the
	// order's user signature cannot be checked without it.
	FeeDenom    string
	Profiles    []config.ModelProfileRef // local_identity.supported_model_profiles
	MinPriceBid map[string]uint64        // dispatch.min_price_bid (check 6)
	// MaxInputBytes bounds input_size_bytes (check 7; config
	// dispatch.max_input_bytes); default and ceiling are
	// NexusTaskInputResolver's 64 MiB.
	MaxInputBytes uint64
	// MaxOutputTokens bounds the order's max_output_tokens (check 7); 0 sets
	// no limit (config dispatch.max_output_tokens).
	MaxOutputTokens uint64
	// AnchorMaxSequenceTokens bounds, for a Profile that requires the anchor
	// commitment, the longest sequence the order allows (anchorSequenceLimit);
	// 0 sets no limit. AnchorInputBytesPerToken is the bytes one prompt token
	// is assumed to take in that estimate; 0 is 1.
	AnchorMaxSequenceTokens  uint64
	AnchorInputBytesPerToken uint64
	// AnchorRequireSequenceLimit refuses every order of a Profile that
	// requires the anchor commitment while no sequence limit is known
	// (neither AnchorMaxSequenceTokens nor the sidecar's max_rows). cortexd
	// always sets it: a node must not serve such a Profile unprotected by
	// omission. Off, an unknown limit is no limit.
	AnchorRequireSequenceLimit bool
	// AcceptSignMargin is how much of the accept window must remain to sign
	// (C4). Local, default 0.
	AcceptSignMargin time.Duration
	InputRequestTTL  time.Duration // expiry of a re-sent input request; default 30s
	InputRetryEvery  time.Duration // re-request input this long after the last request; default 5s
	SweepEvery       time.Duration // default 250ms
	WarmEvery        time.Duration // RunWarm's committed-height poll; default 200ms

	Chain     DispatchChainView
	Local     HandraiseLocal // WorkloadReady and Draining; capacity is Leases
	Handraise DispatchHandraise
	Leases    *DispatchLeases
	Infer     DispatchInferStarter
	Inputs    DispatchInputSink
	Sign      dispatchwire.DigestSigner
	Store     *store.Store
	Builders  map[string]DispatchEnqueuer // one Session per configured Builder
	Now       func() time.Time
	Logger    *slog.Logger

	// Tx submits the receipt self-rescue (CD §5.2 W13, §8.2) under this
	// node's current service key; ServiceAddress is that key's address (the
	// Msg's submitter). Nil Tx: no self-rescue.
	Tx             txclient.Client
	ServiceAddress string
	// Submitter, when set, replaces Tx and ServiceAddress: it returns the
	// workload's current broadcaster and the service address that broadcaster
	// signs as, read together (Runtime.WorkloadSubmitter), so a claim or
	// rescue never names one key and is broadcast by another (S6). Nil Tx:
	// the workload is inactive; submissions wait.
	Submitter func() (txclient.Client, string)
	// Retiring names Builders being removed (dispatch.retiring_builders):
	// their offers are refused NO_CAPACITY (CD §15.3).
	Retiring map[string]bool
	// ReceiptRescueMarginBlocks is how many blocks before
	// infer_deadline_height an unaccepted receipt is self-submitted (CD §8.5).
	// Required with Tx; there is no built-in default (CD §15.3).
	ReceiptRescueMarginBlocks uint64

	// Evidence retires the evidence scope of a never-recorded ticket at GC
	// (S6). Nil: store rows only.
	Evidence DispatchEvidenceDropper
	// ClaimRetryBlocks spaces compensation claim re-submissions (default 5),
	// ClaimRecheckBlocks re-reads of a pending claim past its rebuttal
	// deadline (default 10), GCEveryBlocks GC passes (default 10). Local
	// pacing only.
	ClaimRetryBlocks, ClaimRecheckBlocks, GCEveryBlocks uint64
	// ConflictGraceBlocks is how long past max(D_ticket, recorded_height) a
	// ticket the record names as winner may keep conflicting with the chain's
	// task view before it fails closed (default ClaimRecheckBlocks).
	ConflictGraceBlocks uint64

	// Anchor probes the local engine for ADR-0040 anchor commitments: an
	// offer for a Profile requiring WORKER_ANCHOR_OPENING is refused unless it
	// reports a capable engine (nil: always refused).
	Anchor modelservice.AnchorCommitProber
	// AnchorAdmission is the anchor sidecar's admission signal: while it
	// refuses, an offer for a Profile requiring WORKER_ANCHOR_OPENING is
	// refused NO_CAPACITY. Nil means no gate.
	AnchorAdmission *AnchorAdmission
	// ChainPause is the chain's pause of dispatch to this Worker: while it is
	// set every offer is refused NO_CAPACITY. Nil means the chain is not asked.
	ChainPause *ChainPause
	// AuditOnly is a node with no model service: every offer is refused.
	AuditOnly bool
	// Diffusion serves image and video profiles (nil: an offer for one is
	// refused PROFILE_UNAVAILABLE).
	Diffusion *DiffusionWorker
	// AuditMaterial is the V1 audit material plane switch: on, an offer for
	// a Profile whose audit material this node cannot build is refused
	// PROFILE_UNAVAILABLE (C4 N3), and an accepted order holds room for its
	// material in MaterialRoom (N5).
	AuditMaterial bool
	// MaterialRoom holds that room (nil: none held).
	MaterialRoom MaterialRoom
	// MaterialReservationGraceBlocks is how long past the order's expiry
	// height the room is held: long enough for the receipt's draw.
	MaterialReservationGraceBlocks uint64
	// OfferInputCheckOff answers image, video and speech offers without the
	// offer-stage input read (config dispatch.offer_input_check_off): their
	// input is then first checked after the accept.
	OfferInputCheckOff bool
	// InlineInputMaxBytes is the largest DispatchOfferV1.inline_input this
	// node uses (config dispatch.inline_input_max_bytes); 0 uses none. It is
	// the bound the node's streams declare to their Builders. Inline input of
	// an order that is not a text order, or above the bound, is not used: the
	// input is then read after the accept, as before.
	InlineInputMaxBytes uint64
	// AsyncInlineInputCommit commits an inline offer's input on its own
	// goroutine after the accept is on the stream (commitInlineInputAsync)
	// instead of on the stream loop. The zero value keeps the input commit on
	// the loop; dispatch.async_inline_input_commit (off by default) sets it.
	AsyncInlineInputCommit bool
	// OfferInputAnswerMargin is how much of the accept window, besides
	// AcceptSignMargin, is kept for answering after the offer-stage input
	// check: the check is given up (and the offer accepted as before) when
	// it has not finished by then. Default 300 ms.
	OfferInputAnswerMargin time.Duration
}

// Dispatcher answers DispatchOfferV1, DispatchRevokeV1 and
// DispatchInputResponseV1 for every configured Builder (CD §4.2.0, §5.1, §5.2
// W1–W5). Every handler is idempotent per message, as the at-least-once
// stream Handler contract requires.
type Dispatcher struct {
	cfg      DispatcherConfig
	profiles map[HandraiseProfile]bool

	chain *dispatchFacts // cfg.Chain with per-height memo (I3)
	// head is the newest committed height RunWarm read; it judges whether the
	// held read-ahead height is fresh enough to answer an offer at.
	head atomic.Uint64

	// work serialises the store-side state machine: offer answers, revokes,
	// input responses and sweeps. It is a semaphore so a waiter gives up with
	// its context; chain reads for an offer happen before it is taken.
	work chan struct{}

	mu       sync.Mutex
	deadline map[layout.StoredHash]time.Time // C4 accept deadlines seen by this process
	received map[layout.StoredHash]time.Time // when each of those offers first reached this process
	rebound  map[string]bool
	recent   map[[32]byte]time.Time // Sessions RunWarm reads ahead (noteSession)
	wake     chan struct{}
	// recordCheckedAt is the committed height of the last notice-driven
	// record re-check (sweepRecords): the chain is asked again only once the
	// height moved.
	recordCheckedAt uint64
	// reasking are the tickets whose record re-asks are scheduled
	// (reaskRecord), guarded by mu.
	reasking map[layout.StoredHash]bool
	// S6: settledAt is the committed height of the last D_ticket settlement
	// pass; recoveryDue holds the Builders whose once-per-process gap
	// recovery is still owed (nil: not planned yet); conflictAlerted the tickets whose winner conflict was
	// alerted; claimTxWarned the one warning for claims without a Tx client;
	// gcAt and gcCursor pace and resume the GC.
	settledAt       uint64
	recoveryDue     map[string]bool
	conflictAlerted map[layout.StoredHash]bool
	claimTxWarned   bool
	gcAt            uint64
	gcCursor        layout.StoredHash
	// liab holds the task liability of accepted tickets the chain has not recorded yet (D9).
	liab *acceptedLiabilities

	// roomMu makes the release of a task's audit material room one step
	// against the Reserve of an offer and the storing of a receipt
	// (releaseMaterialRoom, StoreReceipt; those two share it); neither ReleaseTaskLease nor
	// StoreReceipt holds the work lock. The rest is sweepMaterialRoom's,
	// guarded by the work lock: when its last pass began, the tasks left of
	// it, and the tasks known to have a signed receipt.
	roomMu        sync.RWMutex
	roomCheckedAt time.Time
	roomQueue     []layout.StoredHash
	roomSigned    map[layout.StoredHash]bool

	// offerMu guards offerChecks (the offer-stage input reads in flight by
	// ticket) and inlineInputs (verified inline_input payloads staged between
	// HandleOffer and sendAccept, each at most InlineInputMaxBytes and dropped
	// when HandleOffer returns); afterFunc runs a function after a delay and
	// returns its stop (time.AfterFunc; tests replace it).
	offerMu      sync.Mutex
	offerChecks  map[layout.StoredHash]*offerInputCheck
	inlineInputs map[layout.StoredHash][]byte
	// inputCommits are the tickets whose inline input is being committed off
	// the stream loop (commitInlineInputAsync), guarded by offerMu; the sweep
	// and a redelivered offer leave them alone. inputCommitWG counts them.
	inputCommits  map[layout.StoredHash]struct{}
	inputCommitWG sync.WaitGroup
	// beforeInputCommitLock, when set (tests), runs in commitInlineInputAsync
	// after the input is published and before the work lock is taken.
	beforeInputCommitLock func()
	afterFunc             func(time.Duration, func()) func() bool
}

// NewDispatcher validates cfg and fills local defaults.
func NewDispatcher(ctx context.Context, cfg DispatcherConfig) (*Dispatcher, error) {
	var missing []string
	for name, absent := range map[string]bool{
		"ChainID": cfg.ChainID == "", "Operator": cfg.Operator == "", "FeeDenom": cfg.FeeDenom == "",
		"Chain": cfg.Chain == nil, "Local": cfg.Local == nil, "Handraise": cfg.Handraise == nil, "Leases": cfg.Leases == nil,
		"Infer": cfg.Infer == nil, "Inputs": cfg.Inputs == nil, "Sign": cfg.Sign == nil, "Store": cfg.Store == nil,
		"Builders": len(cfg.Builders) == 0,
	} {
		if absent {
			missing = append(missing, name)
		}
	}
	for b, e := range cfg.Builders {
		if e == nil {
			missing = append(missing, "Builders["+b+"]")
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("dispatcher: config missing %s", strings.Join(missing, ", "))
	}
	if (cfg.Tx != nil || cfg.Submitter != nil) && cfg.ReceiptRescueMarginBlocks == 0 {
		return nil, errors.New("dispatcher: receipt self-rescue needs ReceiptRescueMarginBlocks")
	}
	if cfg.Tx != nil && cfg.Submitter == nil && cfg.ServiceAddress == "" {
		return nil, errors.New("dispatcher: a Tx client needs its ServiceAddress")
	}
	if cfg.MaxInputBytes == 0 || cfg.MaxInputBytes > defaultTaskDataMaxBytes {
		cfg.MaxInputBytes = defaultTaskDataMaxBytes
	}
	if cfg.InputRequestTTL <= 0 {
		cfg.InputRequestTTL = 30 * time.Second
	}
	if cfg.InputRetryEvery <= 0 {
		cfg.InputRetryEvery = 5 * time.Second
	}
	if cfg.SweepEvery <= 0 {
		cfg.SweepEvery = 250 * time.Millisecond
	}
	if cfg.WarmEvery <= 0 {
		cfg.WarmEvery = 200 * time.Millisecond
	}
	if cfg.ClaimRetryBlocks == 0 {
		cfg.ClaimRetryBlocks = 5
	}
	if cfg.ClaimRecheckBlocks == 0 {
		cfg.ClaimRecheckBlocks = 10
	}
	if cfg.GCEveryBlocks == 0 {
		cfg.GCEveryBlocks = 10
	}
	if cfg.ConflictGraceBlocks == 0 {
		cfg.ConflictGraceBlocks = cfg.ClaimRecheckBlocks
	}
	if cfg.OfferInputAnswerMargin <= 0 {
		cfg.OfferInputAnswerMargin = defaultOfferInputAnswerMargin
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.Logger = cfg.Logger.With("component", "dispatcher")
	profiles := map[HandraiseProfile]bool{}
	for _, r := range cfg.Profiles {
		p, err := profileOf(r.ModelID, r.ProfileVersion)
		if err != nil {
			return nil, fmt.Errorf("dispatcher: %w", err)
		}
		profiles[p] = true
	}
	d := &Dispatcher{
		cfg: cfg, chain: newDispatchFacts(cfg.Chain), work: make(chan struct{}, 1),
		profiles: profiles, deadline: map[layout.StoredHash]time.Time{}, received: map[layout.StoredHash]time.Time{},
		rebound: map[string]bool{}, wake: make(chan struct{}, 1),
		conflictAlerted: map[layout.StoredHash]bool{}, offerChecks: map[layout.StoredHash]*offerInputCheck{}, reasking: map[layout.StoredHash]bool{},
		inlineInputs: map[layout.StoredHash][]byte{},
		inputCommits: map[layout.StoredHash]struct{}{},
		afterFunc:    func(after time.Duration, f func()) func() bool { return time.AfterFunc(after, f).Stop },
		liab:         newAcceptedLiabilities(),
	}
	if err := d.recoverAcceptedLiabilities(ctx); err != nil {
		return nil, fmt.Errorf("dispatcher: recover accepted liabilities: %w", err)
	}
	if err := d.recoverLeases(ctx); err != nil {
		return nil, err
	}
	if err := d.recoverAnchorSlots(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

// lock takes the work semaphore, or gives up with ctx: a stream Handler must
// return within its HandlerTimeout, and waiting longer is retryable.
func (d *Dispatcher) lock(ctx context.Context) error {
	select {
	case d.work <- struct{}{}:
		return nil
	case <-ctx.Done():
		return builderclient.Retryable(fmt.Errorf("dispatcher busy: %w", ctx.Err()))
	}
}

func (d *Dispatcher) unlock() { <-d.work }

// HandleFrame is the stream Handler for the Worker dispatch variants. S9
// routes handraise_root to the StandingHandraiser and the Verifier variants
// elsewhere.
func (d *Dispatcher) HandleFrame(ctx context.Context, from string, f *nexusv1.DispatchStreamFrameV1) error {
	switch {
	case f.GetOffer() != nil:
		return d.HandleOffer(ctx, from, f.GetOffer())
	case f.GetRevoke() != nil:
		return d.HandleRevoke(ctx, from, f.GetRevoke())
	case f.GetInputResponse() != nil:
		return d.HandleInputResponse(ctx, from, f.GetInputResponse())
	case f.GetRecordResult() != nil:
		return d.HandleRecordResult(ctx, from, f.GetRecordResult())
	}
	return fmt.Errorf("dispatcher: frame variant is not a Worker dispatch message")
}

// noteReceipt fixes the C4 accept deadline at this node's first receipt of
// the offer, the persisted value after a restart. accept_deadline_ms is an
// absolute Unix-ms time stamped by the Builder (#96), not a window: a ticket
// whose deadline has passed is already closed at the Builder, so it must not
// be accepted. It only ever decides "do not sign or send late".
func (d *Dispatcher) noteReceipt(ticket layout.StoredHash, deadlineMs uint64, rec layout.DispatchRecord, persisted bool) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if at, ok := d.deadline[ticket]; ok {
		return at
	}
	var at time.Time
	if persisted && rec.AcceptDeadlineUnixMs != 0 {
		at = time.UnixMilli(rec.AcceptDeadlineUnixMs)
	} else {
		// Round(0) strips the monotonic reading: the session decides expiry
		// on wall-clock milliseconds, and so must every comparison here.
		limit := d.cfg.Now().Round(0).Add(maxAcceptWindow)
		at = limit
		if deadlineMs < uint64(limit.UnixMilli()) {
			at = time.UnixMilli(int64(deadlineMs))
		}
	}
	d.deadline[ticket] = at
	d.received[ticket] = d.cfg.Now().Round(0)
	return at
}

// answerTiming says, for an offer whose answer missed the accept deadline,
// where its accept window went: how much of it was left when the offer reached
// this process, and how long the answer took from there. A window that was
// already short on arrival is the Builder's accept timeout against this link's
// latency; a long answer is this node's chain reads. Empty for an offer this
// process did not time (a redelivery answered from its record).
func (d *Dispatcher) answerTiming(ticket layout.StoredHash, deadline time.Time) string {
	d.mu.Lock()
	at, ok := d.received[ticket]
	d.mu.Unlock()
	if !ok {
		return ""
	}
	return fmt.Sprintf(": the offer arrived with %d ms of its accept window left and the answer took %d ms",
		deadline.Sub(at).Milliseconds(), d.cfg.Now().Round(0).Sub(at).Milliseconds())
}

func (d *Dispatcher) acceptDeadline(rec layout.DispatchRecord) time.Time {
	return d.deadlineOf(rec.TicketHash, rec.AcceptDeadlineUnixMs)
}

// deadlineOf is the C4 deadline this process noted for ticket, else the
// persisted one.
func (d *Dispatcher) deadlineOf(ticket layout.StoredHash, persistedMs int64) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if at, ok := d.deadline[ticket]; ok {
		return at
	}
	return time.UnixMilli(persistedMs)
}

func (d *Dispatcher) forgetDeadline(ticket layout.StoredHash) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.deadline, ticket)
	delete(d.received, ticket)
}

// drop logs an offer that is not answered (CD §5.1 check 1, or nothing left
// to answer) and returns it as ErrOfferDropped. With a ticket, the caller
// holds the work lock: a lease a redelivery left behind goes back unless the
// ticket is accepted (I1).
func (d *Dispatcher) drop(ctx context.Context, builder string, ticket layout.StoredHash, err error) error {
	offerTimingFrom(ctx).setOutcome("drop")
	d.liab.unstage(ticket) // a reservation for a dropped offer goes back (D9)
	if !ticket.IsZero() {
		if rerr := d.releaseIfNotAccepted(ctx, ticket); rerr != nil {
			return rerr
		}
	}
	d.cfg.Logger.Info("dispatch offer dropped (no reject is signed)",
		"builder", builder, "ticket", ticket.String(), "err", err)
	return fmt.Errorf("%w: %w", ErrOfferDropped, err)
}

// releaseIfNotAccepted returns ticket's lease unless its record holds a duty
// (accepted, pending-claim or recorded): the rule recoverLeases applies at
// start, and the sweep past the deadline.
func (d *Dispatcher) releaseIfNotAccepted(ctx context.Context, ticket layout.StoredHash) error {
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	if err == nil && rec.State.HoldsDuty() {
		return nil
	}
	if rerr := d.releaseLease(ctx, ticket); rerr != nil {
		return rerr
	}
	if err == nil {
		d.releaseMaterialRoom(ctx, rec.TaskID, false)
	}
	return nil
}

// release ends rec's local responsibility: it stops the inference, returns
// the lease, and only then writes state (dropping staged input in the same
// batch). Stop and release are idempotent, so a failure anywhere leaves the
// ticket in its old state for the sweep or the redelivery to finish (I2).
func (d *Dispatcher) release(ctx context.Context, rec layout.DispatchRecord, state layout.DispatchState, why string) error {
	return d.releaseWith(ctx, rec, state, why, nil)
}

// releaseWith is release that also applies set to the record in the state
// write.
func (d *Dispatcher) releaseWith(ctx context.Context, rec layout.DispatchRecord, state layout.DispatchState, why string, set func(*layout.DispatchRecord)) error {
	if err := d.cfg.Infer.StopDispatchedInfer(ctx, rec.TaskHash, rec.TicketHash); err != nil {
		return builderclient.Retryable(fmt.Errorf("stop inference: %w", err))
	}
	if err := d.releaseLease(ctx, rec.TicketHash); err != nil {
		return err
	}
	if err := d.releaseTaskLeaseOf(ctx, rec); err != nil {
		return err
	}
	if len(rec.Receipt) == 0 {
		// Released before a receipt was signed: no anchor commitment of this
		// ticket can reach the chain, so its audit slot goes back. With a
		// signed receipt the slot stays until the sidecar lists the task as
		// seen (or the TTL): the commitment may be on its way.
		d.cfg.AnchorAdmission.Release(rec.TicketHash)
	}
	if _, err := layout.UpdateDispatchDroppingInput(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.State, r.StateReason = state, why
		if set != nil {
			set(r)
		}
		return nil
	}); err != nil {
		return builderclient.Retryable(fmt.Errorf("record %s: %w", state, err))
	}
	d.releaseMaterialRoom(ctx, rec.TaskID, false)
	d.forgetDeadline(rec.TicketHash)
	d.cfg.Logger.Info("dispatch ticket released", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "state", state, "why", why)
	return nil
}

func (d *Dispatcher) releaseLease(ctx context.Context, ticket layout.StoredHash) error {
	d.liab.release(ticket)
	released, err := d.cfg.Leases.Release(ctx, ticket)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("release lease: %w", err))
	}
	if released {
		// A lease still under its ticket key belongs to a ticket whose order
		// is not recorded yet, so no receipt was signed for it: the audit
		// slot it holds, if any, goes back with it.
		d.cfg.AnchorAdmission.Release(ticket)
		d.cfg.Handraise.Notify()
	}
	return nil
}

// supersede releases older rounds of the same task from the same Builder
// before capacity is judged (CD §5.2 W3). A pending-claim round is released
// too (S5 Q16); a superseded ticket is never claimed (S6 Q4).
func (d *Dispatcher) supersede(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, self layout.StoredHash) error {
	taskID, ok := hash32(t.GetTaskId())
	if !ok {
		return nil
	}
	recs, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, taskID)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("records for task: %w", err))
	}
	for _, r := range recs {
		if r.TicketHash == self || r.Builder != builder || r.DispatchRound >= t.GetDispatchRound() {
			continue
		}
		if r.State != layout.DispatchOffered && r.State != layout.DispatchAccepted && r.State != layout.DispatchPendingClaim {
			continue
		}
		if err := d.release(ctx, r, layout.DispatchSuperseded, fmt.Sprintf("dispatch round %d of the task arrived", t.GetDispatchRound())); err != nil {
			return err
		}
	}
	return nil
}

// releaseTaskLeaseOf gives back the task-key lease rec's ticket holds, if
// any: Rebind runs before the Recorded write (I2), so a ticket released
// before that write may already hold it.
func (d *Dispatcher) releaseTaskLeaseOf(ctx context.Context, rec layout.DispatchRecord) error {
	if rec.TaskID.IsZero() {
		return nil
	}
	released, err := d.cfg.Leases.ReleaseTaskOf(ctx, rec.TaskID, rec.TicketHash)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("release task lease: %w", err))
	}
	if released {
		d.cfg.Handraise.Notify()
	}
	return nil
}

// ReleaseTaskLease returns a recorded task's (task_id, WORKER) lease and
// re-evaluates the standing handraise. A recorded ticket of the task whose
// lease never left its ticket key (a record written before its Rebind, by
// the order before I2) gives that lease back too. It takes no Dispatcher
// lock, so the runner may call it under its own
// (TaskRunnerConfig.ReleaseDispatchLease).
func (d *Dispatcher) ReleaseTaskLease(ctx context.Context, taskID layout.StoredHash) error {
	released, err := d.cfg.Leases.ReleaseTask(ctx, taskID)
	if err != nil {
		return err
	}
	recs, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, taskID)
	if err != nil {
		return fmt.Errorf("records for task %s: %w", taskID, err)
	}
	receipt := false
	for _, rec := range recs {
		receipt = receipt || len(rec.Receipt) > 0
		if rec.State != layout.DispatchRecorded {
			continue
		}
		dropped, err := d.cfg.Leases.Release(ctx, rec.TicketHash)
		if err != nil {
			return err
		}
		released = released || dropped
	}
	if receipt {
		d.narrowMaterialRoom(taskID, recs)
	}
	if !receipt {
		// The task ended here without a signed receipt (the inference
		// failed, an empty generation, the infer deadline passed): it leaves
		// no anchor commitment, so its audit slot goes back. A task that did
		// sign one keeps the slot until the sidecar lists it as seen.
		d.cfg.AnchorAdmission.ReleaseTask(taskID)
		d.releaseMaterialRoom(ctx, taskID, true)
	}
	if released {
		d.cfg.Handraise.Notify()
	}
	return nil
}

// MarkLeaseFinishing marks the lease of ticket (on its ticket key, or on
// taskID's key when the record has moved it) finishing: the order's output
// reached the dispatch Builder and the rest of its work runs from a delivery
// the runner holds, without the model, so its slot is offered again. marked
// is false when the finishing bound is full or off, or the ticket holds no
// lease; the lease then keeps its slot. The handraise is re-evaluated on a
// change. It takes no Dispatcher lock (TaskRunnerConfig.MarkDispatchLeaseFinishing).
func (d *Dispatcher) MarkLeaseFinishing(ctx context.Context, taskID, ticket layout.StoredHash) (bool, error) {
	marked, err := d.cfg.Leases.MarkFinishing(ctx, ticket, taskID)
	if err != nil {
		return false, err
	}
	if marked {
		d.cfg.Handraise.Notify()
	}
	return marked, nil
}

// ReleaseFailedInferLease returns the lease of ticket once the inference it
// stands for has failed for good on this node, wherever the lease is: on the
// task key (the chain record landed and moved it) or still on the ticket key
// (the failure came first: an engine refusal returns in milliseconds, the
// Builder's record takes a block or more). ReleaseTaskLease alone returns only
// the first and the ticket leases of recorded tickets, so a refusal that beat
// the record kept the slot until the chain closed the task. The record that
// lands afterwards finds no lease to move and creates none (recordedWinner).
// It takes no Dispatcher lock (TaskRunnerConfig.ReleaseFailedInferLease).
func (d *Dispatcher) ReleaseFailedInferLease(ctx context.Context, taskID, ticket layout.StoredHash) error {
	if err := d.ReleaseTaskLease(ctx, taskID); err != nil {
		return err
	}
	if ticket.IsZero() {
		return nil
	}
	dropped, err := d.cfg.Leases.Release(ctx, ticket)
	if err != nil {
		return err
	}
	if dropped {
		d.cfg.Handraise.Notify()
	}
	return nil
}

// inferFailedHere reports whether this node's inference for rec's ticket has
// failed for good: the infer record of the task is failed and names the
// ticket. A missing record is not a failure (the input may still be on its
// way).
func (d *Dispatcher) inferFailedHere(ctx context.Context, rec layout.DispatchRecord) (bool, error) {
	infer, err := layout.GetInferRecord(ctx, d.cfg.Store, rec.TaskHash)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return infer.Stage == layout.StageFailed && infer.DispatchTicketHash == rec.TicketHash, nil
}

// enqueueErr classifies an Enqueue failure: a message the outbox refuses as
// invalid can never be sent (permanent); anything else is a failure to persist
// it (retryable).
func enqueueErr(what string, err error) error {
	err = fmt.Errorf("enqueue %s: %w", what, err)
	if errors.Is(err, dispatchstream.ErrInvalidOutgoing) {
		return err
	}
	return builderclient.Retryable(err)
}

func profileOf(modelHex string, version uint32) (HandraiseProfile, error) {
	raw, err := hex.DecodeString(modelHex)
	if err != nil || len(raw) != 32 {
		return HandraiseProfile{}, fmt.Errorf("model_id %q is not 32-byte hex", modelHex)
	}
	var p HandraiseProfile
	copy(p.ModelID[:], raw)
	p.Version = version
	return p, nil
}

func hash32(b []byte) (layout.StoredHash, bool) {
	var h layout.StoredHash
	if len(b) != len(h) {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

// submitter is the (Tx, service address) pair one submission uses.
func (d *Dispatcher) submitter() (txclient.Client, string) {
	if d.cfg.Submitter != nil {
		return d.cfg.Submitter()
	}
	return d.cfg.Tx, d.cfg.ServiceAddress
}
