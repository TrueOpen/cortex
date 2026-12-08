package auditduty

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/verifier"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

// A Verifier panel round runs like a logprob verification round: three
// Verifiers are drawn, each commits to its result, then reveals it. The
// Runner does this node's part of it. The result itself, a verdict on the
// Worker's proof, is made by the operator's local Verifier program and read
// from the spool; the commit and the result are assembled, signed with the
// service key and delivered by internal/verifier, the code a logprob round
// uses.
//
// Rules the Runner keeps, whatever the chain or the program does:
//
//   - nothing is sent without a verdict file, and the Runner never makes up a
//     verdict of its own, UNAVAILABLE included: no file by the commit deadline
//     is this operator's own miss;
//   - a verdict file read after the commit deadline is not used;
//   - the salt and the verdict are stored durably before the commit is sent,
//     so a restart between commit and reveal still reveals;
//   - one commit per round: the first valid verdict file is final, and every
//     later send repeats the stored commit;
//   - only what was committed is revealed: the result is built from the stored
//     verdict and salt and refused unless it opens the stored commit hash.

// Chain is what the Runner reads from the chain.
type Chain interface {
	// PanelAssignments lists the open panel rounds the operator is a member of.
	PanelAssignments(ctx context.Context, operatorAddress string) ([]chainclient.PanelAssignment, error)
	// CommittedHeight is the last committed block height.
	CommittedHeight(ctx context.Context) (uint64, error)
	// PanelRevealWindow is the length of the reveal phase of the task's panel
	// rounds.
	PanelRevealWindow(ctx context.Context, taskID string) (uint64, error)
	// TaskReceiptFacts serves the task's accepted_task_hash and
	// generation_params_digest.
	TaskReceiptFacts(ctx context.Context, taskID string) (chainclient.TaskReceiptFactsAnswer, error)
	// AnchorAudit reads a task's audit row; chainclient.ErrNotFound when the
	// chain no longer holds it.
	AnchorAudit(ctx context.Context, taskID string) (*taskv1.AnchorAuditState, error)
	// VerifyCommit reads one member's commit row of a round
	// (task.v1.Query/VerifyCommit, which answers every panel round the audit
	// row records); chainclient.ErrNotFound when the member has none.
	VerifyCommit(ctx context.Context, taskID string, verifyRound uint32, verifierOperator string) (chainclient.VerifyCommitSnapshot, error)
}

// VerifierSource returns the Verifier that signs and delivers for this node
// now: its current service key binding and its commit and result exits. It
// fails while the node's service identity is not confirmed.
type VerifierSource func(ctx context.Context) (*verifier.Verifier, uint64, error)

// Config is what a Runner needs.
type Config struct {
	ChainID  string
	Operator string
	Chain    Chain
	Spool    *Spool
	// Verifier builds the signing and delivering Verifier and reports the
	// current service_authorization_nonce.
	Verifier VerifierSource
	// Judge decides the rounds this node can judge itself. A diffusion audit
	// is checked by `ivc`, which Cortex runs, so for those rounds Cortex is
	// the Verifier program and writes the verdict into the spool as one would.
	// Nil, or a round it does not handle, leaves the file to an external
	// program exactly as before.
	Judge     Judge
	PollEvery time.Duration
	// BlockInterval is the expected time between blocks. It turns a round's
	// commit deadline, a height, into the wall-clock deadline by which a
	// judge of the round must have finished; a judge still running then is
	// stopped (its checker process group killed). Zero: measured from the
	// heights this Runner reads, DefaultBlockInterval until it has a
	// measurement.
	BlockInterval time.Duration
	// Capacity counts this node's open panel duties for the hand-raiser, so
	// it holds back its hand while the node cannot take more work (see
	// capacity.go). The Runner reports the assigned rounds into it at every
	// poll. Nil: not counted.
	Capacity *PanelCapacity
	Logger   *slog.Logger
}

// Judge decides one panel round locally.
type Judge interface {
	// Judge returns the verdict for the round. ok is false when this judge
	// does not handle the round's kind of audit, which is not an error: the
	// round is then left to whatever program does. ctx carries the round's
	// deadline: the judge must give up when it passes.
	Judge(ctx context.Context, assignment AssignmentFile) (verdict VerdictFile, ok bool, err error)
}

// JudgeClaims is implemented by a Judge that can tell, without judging, that a
// round is its own to decide (no external program will write its verdict). A
// round it claims that has no time left to be judged and committed is closed
// at once instead of waiting out its deadline.
type JudgeClaims interface {
	Claims(assignment AssignmentFile) bool
}

// JudgeLanes is implemented by a Judge that runs more than one checker
// program. Rounds of one lane are judged one at a time, earliest commit
// deadline first; rounds of different lanes are judged side by side. A Judge
// without it has a single lane.
type JudgeLanes interface {
	Lane(assignment AssignmentFile) string
}

// DefaultBlockInterval is the block time assumed until the Runner has
// measured one (Config.BlockInterval unset).
const DefaultBlockInterval = time.Second

// judgeCommitMarginBlocks is how many blocks before a round's commit deadline
// its judge must have finished: the commit still has to be signed, sent and
// included.
const judgeCommitMarginBlocks = 3

// maxJudgeBackoff bounds the delay before a round whose judge failed (the
// checker crashed, ran out of GPU memory, timed out) is judged again.
const maxJudgeBackoff = 5 * time.Minute

// DefaultPollEvery paces the assignment poll.
const DefaultPollEvery = 10 * time.Second

// ledgerLimit bounds the rounds remembered after they closed.
const ledgerLimit = 4096

// Reasons a round is closed for this node without a revealed verdict.
const (
	closedNoVerdict    = "no_verdict_file_by_commit_deadline"
	closedLateVerdict  = "verdict_file_after_commit_deadline"
	closedCommitMissed = "commit_not_accepted_by_commit_deadline"
	closedRevealMissed = "result_not_accepted_by_round_end"
	closedByChain      = "round_closed_by_chain"
	// closedNoJudgeTime: the round reached this node's own judge with too
	// little time left before its commit deadline to judge it and commit.
	closedNoJudgeTime = "no_time_to_judge_before_commit_deadline"
	// closedCommitExpired and closedRevealExpired: the signed transaction
	// could no longer be included before the deadline (the chain height was
	// at the commit or reveal deadline, or the chain refused it with code 30).
	closedCommitExpired = "commit_tx_past_commit_deadline"
	closedRevealExpired = "result_tx_past_reveal_deadline"
)

// Runner moves assignments into the spool and commits to and reveals the
// verdicts the Verifier program writes there.
type Runner struct {
	cfg Config
	log *slog.Logger

	stepMu sync.Mutex // one Step at a time
	mu     sync.Mutex // the ledger
	ledger ledger
	wake   chan struct{}
	// refused remembers the files already reported, by digest, so a bad file
	// is logged once and not at every poll.
	refused     map[string]string
	unsupported bool
	// sendAfter holds back the next send of a round's commit ("c:"+key) or
	// result ("r:"+key): after a failure, with a growing delay, so a send the
	// chain refuses is not paid for at every poll; and after a relayed send,
	// until the chain had time to show it.
	sendAfter map[string]time.Time
	failures  map[string]int
	now       func() time.Time

	// The rounds this node judges itself run off the poll loop, so a long
	// checker run neither holds up the commits and reveals of other rounds
	// nor the next poll. judgeMu guards the fields below.
	judgeMu sync.Mutex
	// judging holds the rounds whose judge runs now, busy the lanes in use.
	judging map[string]bool
	busy    map[string]bool
	// judgeAfter and judgeFails back off a round whose judge failed.
	judgeAfter map[string]time.Time
	judgeFails map[string]int
	// notMine are the rounds the Judge does not handle (ok false).
	notMine map[string]bool
	// wanted collects, during one Step, the rounds to hand to the Judge.
	wanted  []judgeRequest
	judges  sync.WaitGroup
	heights blockClock
}

// judgeRequest is one round waiting for this node's own judge.
type judgeRequest struct {
	key            string
	assignment     AssignmentFile
	commitDeadline uint64
}

// blockClock estimates the block interval from the heights the Runner reads.
type blockClock struct {
	firstHeight, lastHeight uint64
	firstAt, lastAt         time.Time
}

func (c *blockClock) observe(height uint64, at time.Time) {
	if c.firstHeight == 0 || height < c.lastHeight {
		*c = blockClock{firstHeight: height, lastHeight: height, firstAt: at, lastAt: at}
		return
	}
	c.lastHeight, c.lastAt = height, at
}

// interval is the measured time per block, or 0 without enough blocks.
func (c *blockClock) interval() time.Duration {
	blocks := c.lastHeight - c.firstHeight
	if blocks < 5 || !c.lastAt.After(c.firstAt) {
		return 0
	}
	return c.lastAt.Sub(c.firstAt) / time.Duration(blocks)
}

// relayRecheck is how long a relayed commit or result is given to appear on
// chain before it is handed to the relay again.
const relayRecheck = 30 * time.Second

// maxSendBackoff bounds the delay between two failed sends of one message.
const maxSendBackoff = time.Minute

func (r *Runner) due(slot string) bool { return !r.now().Before(r.sendAfter[slot]) }

// noteSend records the outcome of a send: a failure backs off, a relayed send
// that the chain has not confirmed waits relayRecheck, anything else clears.
func (r *Runner) noteSend(slot string, err error, unconfirmed bool) {
	switch {
	case err != nil:
		r.failures[slot]++
		delay := r.cfg.PollEvery << min(r.failures[slot]-1, 6)
		if delay > maxSendBackoff {
			delay = maxSendBackoff
		}
		r.sendAfter[slot] = r.now().Add(delay)
	case unconfirmed:
		r.sendAfter[slot] = r.now().Add(relayRecheck)
	default:
		delete(r.sendAfter, slot)
		delete(r.failures, slot)
	}
}

type ledgerEntry struct {
	// Issued is set once the assignment was written for the program.
	Issued bool `json:"issued"`
	// Seq orders entries for pruning.
	Seq uint64 `json:"seq"`

	AssignmentHeight   uint64 `json:"assignment_height,omitempty"`
	VoteDeadlineHeight uint64 `json:"vote_deadline_height,omitempty"`
	CommitDeadline     uint64 `json:"commit_deadline_height,omitempty"`

	// Verdict is the first valid verdict file read for the round; it is final.
	Verdict *VerdictFile `json:"verdict,omitempty"`
	// FileDigest is the SHA-256 of that file's bytes.
	FileDigest string `json:"file_digest,omitempty"`
	// Salt, TaskHash and CommitHash are fixed with the verdict and never change.
	Salt       string `json:"salt,omitempty"`
	TaskHash   string `json:"task_hash,omitempty"`
	CommitHash string `json:"commit_hash,omitempty"`
	// Commit is the signed commit as it is sent; a resend repeats it.
	Commit *nodewire.VerifyCommitV1 `json:"commit,omitempty"`
	// CommitSent: the commit was handed to an exit. CommitAccepted: the chain
	// holds it (an accepted transaction of this node, or the chain's event).
	CommitSent     bool `json:"commit_sent,omitempty"`
	CommitAccepted bool `json:"commit_accepted,omitempty"`

	// RevealWindow is R, the length of the round's reveal phase; the commit
	// deadline is the vote deadline minus R.
	RevealWindow uint64 `json:"reveal_window_blocks,omitempty"`
	// RevealOpen is set by the chain's reveal-phase event of the round, or
	// derived from the members' commit rows when every member has committed.
	RevealOpen     bool   `json:"reveal_open,omitempty"`
	RevealDeadline uint64 `json:"reveal_deadline_height,omitempty"`
	// Receipt is the signed result as it is sent.
	Receipt        *nodewire.ResultReceiptV3 `json:"receipt,omitempty"`
	RevealSent     bool                      `json:"reveal_sent,omitempty"`
	RevealAccepted bool                      `json:"reveal_accepted,omitempty"`

	// Closed is why nothing more is sent for the round, when that is so.
	Closed string `json:"closed,omitempty"`
}

type ledger struct {
	Next   uint64                  `json:"next"`
	Rounds map[string]*ledgerEntry `json:"rounds"`
}

// NewRunner loads the ledger kept in the spool directory, so a verdict stays
// final and a committed round is still revealed after a restart.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.Chain == nil || cfg.Spool == nil || cfg.Operator == "" || cfg.ChainID == "" || cfg.Verifier == nil {
		return nil, errors.New("audit duty needs the chain reader, a spool, the chain id, the operator address and the signing Verifier")
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = DefaultPollEvery
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	r := &Runner{
		cfg: cfg, log: cfg.Logger.With("component", "audit-duty"), ledger: ledger{Rounds: map[string]*ledgerEntry{}},
		wake: make(chan struct{}, 1), refused: map[string]string{},
		sendAfter: map[string]time.Time{}, failures: map[string]int{}, now: time.Now,
		judging: map[string]bool{}, busy: map[string]bool{}, judgeAfter: map[string]time.Time{},
		judgeFails: map[string]int{}, notMine: map[string]bool{},
	}
	body, err := os.ReadFile(r.ledgerPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("audit duty ledger: %w", err)
	default:
		if err := json.Unmarshal(body, &r.ledger); err != nil {
			return nil, fmt.Errorf("audit duty ledger %s is unreadable; it holds the salts of committed rounds, so it is not rebuilt silently: %w", r.ledgerPath(), err)
		}
		if r.ledger.Rounds == nil {
			r.ledger.Rounds = map[string]*ledgerEntry{}
		}
	}
	return r, nil
}

func (r *Runner) ledgerPath() string { return filepath.Join(r.cfg.Spool.dir, "ledger.json") }

// Run polls until ctx ends. A failed step is logged and retried; it never
// ends the node.
func (r *Runner) Run(ctx context.Context) error {
	r.log.Info("audit capability is on: this node takes panel assignments, hands them to the local Verifier program, "+
		"and commits to and reveals the verdicts the program writes", "spool_dir", r.cfg.Spool.dir)
	t := time.NewTicker(r.cfg.PollEvery)
	defer t.Stop()
	// A judge still running when the node stops is cancelled with ctx; its
	// round is judged again after a restart if there is time left.
	defer r.judges.Wait()
	for {
		if err := r.Step(ctx); err != nil && ctx.Err() == nil {
			r.log.Warn("audit duty step failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-r.wake:
		}
	}
}

// ObserveEvent takes the chain's accepted-commit and reveal-phase events. The
// reveal phase of a round starts in the block the last member commits, which
// can be long before the commit deadline. The event is the quick way a
// Verifier learns it (as in a logprob round); the members' commit rows are the
// way that does not depend on receiving it (see everyMemberCommitted). An
// event of a round this node holds no verdict for changes nothing.
func (r *Runner) ObserveEvent(_ context.Context, event chainclient.KeeperEvent) error {
	round, err := strconv.ParseUint(strings.TrimSpace(event.Attributes["verify_round"]), 10, 32)
	if err != nil || round < 2 || event.TaskID == "" {
		return nil
	}
	key := roundKey(event.TaskID, uint32(round))
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.ledger.Rounds[key]
	if e == nil || e.Verdict == nil {
		return nil
	}
	changed := false
	switch event.Type {
	case chainclient.KeeperEventCommitAccepted:
		if event.Verifier == r.cfg.Operator && !e.CommitAccepted {
			e.CommitSent, e.CommitAccepted, changed = true, true, true
		}
	case chainclient.KeeperEventRevealPhaseStarted:
		if !e.RevealOpen {
			e.RevealOpen, changed = true, true
			e.RevealDeadline, _ = strconv.ParseUint(strings.TrimSpace(event.Attributes["reveal_deadline_height"]), 10, 64)
			r.log.Info("the chain opened the reveal phase of a panel round", "task_id", event.TaskID, "verify_round", round,
				"reveal_deadline_height", e.RevealDeadline)
		}
	}
	if !changed {
		return nil
	}
	if err := r.saveLocked(); err != nil {
		return err
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return nil
}

// Step runs one poll: new assignments in, verdict files read, commits and
// results sent, finished rounds cleared.
func (r *Runner) Step(ctx context.Context) error {
	r.stepMu.Lock()
	defer r.stepMu.Unlock()
	rows, err := r.cfg.Chain.PanelAssignments(ctx, r.cfg.Operator)
	if errors.Is(err, chainclient.ErrQueryUnsupported) {
		if !r.unsupported {
			r.unsupported = true
			r.log.Warn("this chain does not serve panel assignments; the audit capability is idle until it does")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read panel assignments: %w", err)
	}
	r.unsupported = false
	height, err := r.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		return fmt.Errorf("read the chain height: %w", err)
	}
	r.judgeMu.Lock()
	r.heights.observe(height, r.now())
	r.wanted = r.wanted[:0]
	r.judgeMu.Unlock()
	open := map[string]bool{}
	var firstErr error
	for _, row := range rows {
		key := roundKey(row.TaskID, row.PanelRound)
		if open[key] {
			continue // the same round listed twice in one answer
		}
		open[key] = true
		if err := r.stepRound(ctx, key, row, height); err != nil {
			r.log.Warn("panel round step failed; it is retried at the next poll", "task_id", row.TaskID, "panel_round", row.PanelRound, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	r.startJudges(ctx, height)
	r.pruneJudges(open)
	r.reportCapacity(ctx, open, height)
	if err := r.clearFinished(ctx, open); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// reportCapacity tells the hand-raiser which listed rounds still need this
// node's judge and commit, and settles the hand-raises whose rounds were drawn
// without it.
func (r *Runner) reportCapacity(ctx context.Context, open map[string]bool, height uint64) {
	if r.cfg.Capacity == nil {
		return
	}
	needWork := map[string]bool{}
	r.mu.Lock()
	for key := range open {
		e := r.ledger.Rounds[key]
		if e == nil || (e.Closed == "" && !e.CommitSent && (e.CommitDeadline == 0 || height <= e.CommitDeadline)) {
			needWork[key] = true
		}
	}
	r.mu.Unlock()
	r.cfg.Capacity.setAssigned(open, needWork, height)
	r.judgeMu.Lock()
	interval := r.blockInterval()
	r.judgeMu.Unlock()
	r.cfg.Capacity.noteBlockInterval(interval)
	r.settleRaises(ctx, height)
}

// JudgeBudget is how long this node's judge of a round drawn now has, for a
// commit phase of commitBlocks at interval per block: the time to its commit
// deadline less judgeCommitMarginBlocks, less one poll for the round to reach
// the judge. Zero when nothing is left.
func JudgeBudget(commitBlocks uint64, interval, poll time.Duration) time.Duration {
	if commitBlocks <= judgeCommitMarginBlocks || interval <= 0 {
		return 0
	}
	blocks := commitBlocks - judgeCommitMarginBlocks
	if blocks > uint64(math.MaxInt64/int64(interval)) {
		return time.Duration(math.MaxInt64)
	}
	return max(time.Duration(blocks)*interval-poll, 0)
}

// freshHeight re-reads the chain height before something is signed and sent:
// a poll that spent time on other rounds must not sign with a stale view of
// the deadline. A failed read keeps the height the poll started with.
func (r *Runner) freshHeight(ctx context.Context, height uint64) uint64 {
	if h, err := r.cfg.Chain.CommittedHeight(ctx); err == nil && h > height {
		return h
	}
	return height
}

// wantJudge notes a round this node may decide itself, by writing the
// verdict file an external program would have written. It is judged after the
// poll (startJudges), off the poll loop. A round that already has a verdict
// file is never judged again, so a verdict is still decided once per round.
func (r *Runner) wantJudge(key string, row chainclient.PanelAssignment, commitDeadline uint64) {
	if r.cfg.Judge == nil {
		return
	}
	if _, _, found, err := r.cfg.Spool.Verdict(key); err == nil && found {
		return
	}
	assignment := AssignmentFile{
		Version: ProtocolVersion, ChainID: r.cfg.ChainID, VerifierOperator: r.cfg.Operator,
		TaskID: row.TaskID, PanelRound: row.PanelRound, Kind: row.Kind,
		AssignmentHeight: row.AssignmentHeight, VoteDeadlineHeight: row.VoteDeadlineHeight,
		ModelID: row.ModelID, ProfileVersion: row.ProfileVersion, RegistrationHash: row.RegistrationHash,
		AuditB64: EncodeAudit(row.Audit),
	}
	r.judgeMu.Lock()
	r.wanted = append(r.wanted, judgeRequest{key: key, assignment: assignment, commitDeadline: commitDeadline})
	r.judgeMu.Unlock()
}

// blockInterval is the configured block time, else the measured one, else
// DefaultBlockInterval. The caller holds judgeMu.
func (r *Runner) blockInterval() time.Duration {
	if r.cfg.BlockInterval > 0 {
		return r.cfg.BlockInterval
	}
	if measured := r.heights.interval(); measured > 0 {
		return measured
	}
	return DefaultBlockInterval
}

// judgeBudget is how long a judge of a round may run from now: until
// judgeCommitMarginBlocks before its commit deadline, at the block interval in
// effect. ok is false when no time is left.
func (r *Runner) judgeBudget(commitDeadline, height uint64) (budget time.Duration, ok bool) {
	if commitDeadline <= height+judgeCommitMarginBlocks {
		return 0, false
	}
	blocks := commitDeadline - height - judgeCommitMarginBlocks
	return time.Duration(blocks) * r.blockInterval(), true
}

func (r *Runner) laneOf(assignment AssignmentFile) string {
	if lanes, ok := r.cfg.Judge.(JudgeLanes); ok {
		return lanes.Lane(assignment)
	}
	return ""
}

// startJudges hands the rounds wanted in this poll to the Judge: in each lane
// that is free, the one with the earliest commit deadline. A judge runs in
// its own goroutine under a deadline tied to its round's commit deadline, so
// one long checker run (a speech order is recomputed whole) cannot make the
// node miss the vote window of every round behind it; a round whose judge
// failed waits a growing delay before it is judged again instead of being
// re-run at every poll. A judge that fails is logged and left to the
// deadline rather than turned into a vote: a verdict this node could not
// reach is its own miss, not a claim about the Worker.
func (r *Runner) startJudges(ctx context.Context, height uint64) {
	r.judgeMu.Lock()
	defer r.judgeMu.Unlock()
	wanted := append([]judgeRequest(nil), r.wanted...)
	sort.SliceStable(wanted, func(i, j int) bool { return wanted[i].commitDeadline < wanted[j].commitDeadline })
	now := r.now()
	for _, w := range wanted {
		if r.judging[w.key] || r.notMine[w.key] || now.Before(r.judgeAfter[w.key]) {
			continue
		}
		lane := r.laneOf(w.assignment)
		if r.busy[lane] {
			continue
		}
		budget, ok := r.judgeBudget(w.commitDeadline, height)
		if !ok {
			// No time left to judge and commit. A round only this node's
			// judge decides is closed now rather than started and abandoned;
			// any other round closes at its deadline unless a program writes
			// its verdict in time.
			if claims, is := r.cfg.Judge.(JudgeClaims); is && claims.Claims(w.assignment) {
				r.closeUnjudged(w, height)
			}
			continue
		}
		r.judging[w.key], r.busy[lane] = true, true
		r.judges.Add(1)
		go r.judge(ctx, w, lane, budget)
	}
}

// closeUnjudged closes a round this node's own judge cannot finish before the
// commit deadline. Its caller holds judgeMu.
func (r *Runner) closeUnjudged(w judgeRequest, height uint64) {
	if _, err := r.update(w.key, func(e *ledgerEntry) bool {
		if e.Closed != "" || e.Verdict != nil {
			return false
		}
		r.log.Warn("panel round not judged: its commit deadline is too close to judge and commit in time; nothing is sent for it",
			"task_id", w.assignment.TaskID, "panel_round", w.assignment.PanelRound,
			"commit_deadline_height", w.commitDeadline, "height", height, "margin_blocks", judgeCommitMarginBlocks)
		e.Closed = closedNoJudgeTime
		return true
	}); err != nil {
		r.log.Error("could not close an unjudged panel round in the ledger", "task_id", w.assignment.TaskID, "error", err)
	}
}

func (r *Runner) judge(ctx context.Context, w judgeRequest, lane string, budget time.Duration) {
	defer r.judges.Done()
	jctx, cancel := context.WithTimeout(ctx, budget)
	started := r.now()
	verdict, ok, err := r.cfg.Judge.Judge(jctx, w.assignment)
	timedOut := errors.Is(jctx.Err(), context.DeadlineExceeded)
	cancel()
	row := w.assignment
	if err == nil && ok {
		written, perr := r.cfg.Spool.PutVerdict(verdict)
		switch {
		case perr != nil:
			err = fmt.Errorf("write the verdict this node judged: %w", perr)
		case written:
			r.log.Info("round judged by this node", "task_id", row.TaskID, "panel_round", row.PanelRound,
				"vote", verdict.Vote, "abstain_reason", verdict.AbstainReason, "took", r.now().Sub(started).Round(time.Millisecond))
		}
	}
	r.judgeMu.Lock()
	delete(r.judging, w.key)
	delete(r.busy, lane)
	switch {
	case err != nil:
		r.judgeFails[w.key]++
		delay := r.cfg.PollEvery << min(r.judgeFails[w.key]-1, 6)
		if delay > maxJudgeBackoff {
			delay = maxJudgeBackoff
		}
		r.judgeAfter[w.key] = r.now().Add(delay)
		r.log.Error("this node could not judge the round itself; nothing is sent for it unless a program writes a verdict",
			"task_id", row.TaskID, "panel_round", row.PanelRound, "error", err, "attempt", r.judgeFails[w.key],
			"retry_after", delay, "budget", budget, "deadline_exceeded", timedOut)
	case !ok:
		r.notMine[w.key] = true
	default:
		delete(r.judgeAfter, w.key)
		delete(r.judgeFails, w.key)
	}
	r.judgeMu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// pruneJudges drops what the Runner remembers of the judging of rounds that
// are no longer open.
func (r *Runner) pruneJudges(open map[string]bool) {
	r.judgeMu.Lock()
	defer r.judgeMu.Unlock()
	for key := range r.judgeAfter {
		if !open[key] {
			delete(r.judgeAfter, key)
		}
	}
	for key := range r.judgeFails {
		if !open[key] {
			delete(r.judgeFails, key)
		}
	}
	for key := range r.notMine {
		if !open[key] {
			delete(r.notMine, key)
		}
	}
}

// stepRound advances one open round as far as it can go at this height.
func (r *Runner) stepRound(ctx context.Context, key string, row chainclient.PanelAssignment, height uint64) error {
	written, err := r.cfg.Spool.PutAssignment(AssignmentFile{
		Version: ProtocolVersion, ChainID: r.cfg.ChainID, VerifierOperator: r.cfg.Operator,
		TaskID: row.TaskID, PanelRound: row.PanelRound, Kind: row.Kind,
		AssignmentHeight: row.AssignmentHeight, VoteDeadlineHeight: row.VoteDeadlineHeight,
		ModelID: row.ModelID, ProfileVersion: row.ProfileVersion, RegistrationHash: row.RegistrationHash,
		AuditB64: EncodeAudit(row.Audit),
	})
	if err != nil {
		return err
	}
	if written {
		r.log.Info("panel assignment handed to the Verifier program", "task_id", row.TaskID, "panel_round", row.PanelRound,
			"vote_deadline_height", row.VoteDeadlineHeight)
	}
	e, err := r.update(key, func(e *ledgerEntry) bool {
		if e.Issued && e.AssignmentHeight == row.AssignmentHeight && e.VoteDeadlineHeight == row.VoteDeadlineHeight {
			return false
		}
		e.Issued, e.AssignmentHeight, e.VoteDeadlineHeight = true, row.AssignmentHeight, row.VoteDeadlineHeight
		return true
	})
	if err != nil {
		return err
	}
	if e.Closed != "" || e.RevealAccepted {
		return nil
	}
	if row.AssignmentHeight == 0 || row.VoteDeadlineHeight == 0 {
		return nil // the round is listed before its draw
	}
	if e.CommitDeadline == 0 {
		window, err := r.cfg.Chain.PanelRevealWindow(ctx, row.TaskID)
		if err != nil {
			return fmt.Errorf("read the reveal window: %w", err)
		}
		deadline := chainclient.PanelCommitDeadline(row.AssignmentHeight, row.VoteDeadlineHeight, window)
		if e, err = r.update(key, func(e *ledgerEntry) bool {
			e.CommitDeadline, e.RevealWindow = deadline, row.VoteDeadlineHeight-deadline
			return true
		}); err != nil {
			return err
		}
	}
	var audit taskv1.AnchorAuditState
	if err := proto.Unmarshal(row.Audit, &audit); err != nil {
		return fmt.Errorf("decode the audit row: %w", err)
	}
	if e.Verdict == nil && height <= e.CommitDeadline {
		r.wantJudge(key, row, e.CommitDeadline)
	}
	if e.Verdict == nil {
		if e, err = r.takeVerdict(ctx, key, row, &audit, e, height); err != nil || e.Verdict == nil {
			return err
		}
	} else {
		r.refuseSecondVerdict(key, e)
	}
	round := verifier.PanelRound{
		TaskID: row.TaskID, VerifyRound: row.PanelRound, CommitDeadlineHeight: e.CommitDeadline, VerifyDeadlineHeight: row.VoteDeadlineHeight,
	}
	if round.TaskHash, err = hex.DecodeString(e.TaskHash); err != nil {
		return fmt.Errorf("ledger task hash: %w", err)
	}
	if !e.CommitAccepted && r.due("c:"+key) {
		height = r.freshHeight(ctx, height)
		e, err = r.commit(ctx, key, round, e, height)
		r.noteSend("c:"+key, err, e.CommitSent && !e.CommitAccepted)
		if err != nil {
			return err
		}
	}
	if !e.CommitSent || e.Closed != "" || !r.due("r:"+key) {
		return nil
	}
	e, err = r.reveal(ctx, key, round, &audit, e, r.freshHeight(ctx, height))
	r.noteSend("r:"+key, err, e.RevealSent && !e.RevealAccepted)
	return err
}

// takeVerdict reads the round's verdict file. A valid file read no later than
// the commit deadline becomes the round's verdict, with a fresh salt, and is
// stored before anything is sent.
func (r *Runner) takeVerdict(ctx context.Context, key string, row chainclient.PanelAssignment, audit *taskv1.AnchorAuditState, e ledgerEntry, height uint64) (ledgerEntry, error) {
	file, raw, found, readErr := r.cfg.Spool.Verdict(key)
	if !found {
		if height > e.CommitDeadline {
			r.log.Warn("no verdict file by the commit deadline: nothing is sent for this round (this operator's own miss)",
				"task_id", row.TaskID, "panel_round", row.PanelRound, "commit_deadline_height", e.CommitDeadline, "height", height)
			return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedNoVerdict; return true })
		}
		return e, nil
	}
	digest := sha256.Sum256(raw)
	fileDigest := hex.EncodeToString(digest[:])
	if readErr == nil {
		readErr = file.Validate(r.cfg.ChainID, r.cfg.Operator)
	}
	if readErr == nil {
		readErr = file.MatchesAudit(audit.GetOpeningHash(), audit.GetWorkerProofHash(), audit.GetPositions())
	}
	if readErr != nil {
		if r.refused[key] != fileDigest {
			r.refused[key] = fileDigest
			r.log.Error("verdict file from the Verifier program refused; it is not repaired and nothing is sent for it",
				"file", key+".json", "error", readErr)
		}
		if height > e.CommitDeadline {
			return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedNoVerdict; return true })
		}
		return e, nil
	}
	if height > e.CommitDeadline {
		r.log.Error("verdict file appeared after the commit deadline: nothing is sent for this round",
			"task_id", row.TaskID, "panel_round", row.PanelRound, "commit_deadline_height", e.CommitDeadline, "height", height)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedLateVerdict; return true })
	}
	facts, err := r.cfg.Chain.TaskReceiptFacts(ctx, row.TaskID)
	if err != nil {
		return e, fmt.Errorf("read the task facts: %w", err)
	}
	if facts.TaskID != row.TaskID || len(facts.AcceptedTaskHash) != 32 {
		return e, fmt.Errorf("the chain answered the task facts of another task or without an accepted task hash")
	}
	v, _, err := r.cfg.Verifier(ctx)
	if err != nil {
		return e, err
	}
	verdict, err := file.ProofVerdict()
	if err != nil {
		return e, err
	}
	salt, err := verifier.NewPanelSalt()
	if err != nil {
		return e, err
	}
	round := verifier.PanelRound{TaskID: row.TaskID, VerifyRound: row.PanelRound, TaskHash: facts.AcceptedTaskHash}
	valueRoot, commitHash, err := v.PanelCommitment(round, verdict, salt)
	if err != nil {
		return e, err
	}
	if hex.EncodeToString(valueRoot[:]) != file.VerifierValueRoot {
		return e, fmt.Errorf("the value root derived for the commit is not the verdict file's")
	}
	r.log.Info("verdict received from the Verifier program", "task_id", row.TaskID, "panel_round", row.PanelRound, "vote", file.Vote,
		"commit_hash", commitHash.String())
	return r.update(key, func(e *ledgerEntry) bool {
		if e.Verdict != nil {
			return false
		}
		e.Verdict, e.FileDigest = &file, fileDigest
		e.Salt, e.TaskHash, e.CommitHash = hex.EncodeToString(salt[:]), hex.EncodeToString(facts.AcceptedTaskHash), hex.EncodeToString(commitHash[:])
		return true
	})
}

// refuseSecondVerdict reports a verdict file that differs from the one the
// round's verdict was taken from.
func (r *Runner) refuseSecondVerdict(key string, e ledgerEntry) {
	_, raw, found, _ := r.cfg.Spool.Verdict(key)
	if !found {
		return
	}
	digest := sha256.Sum256(raw)
	if got := hex.EncodeToString(digest[:]); got != e.FileDigest && r.refused[key] != got {
		r.refused[key] = got
		r.log.Error("a different verdict file for a round that already has one refused: a verdict is final",
			"file", key+".json", "kept", e.Verdict.Vote)
	}
}

// commit sends the round's commit. It is signed once and stored before it is
// sent; a later attempt repeats the stored commit (the chain answers a repeat
// with a no-op) unless the service key binding changed, in which case the
// same commit hash is signed again.
func (r *Runner) commit(ctx context.Context, key string, round verifier.PanelRound, e ledgerEntry, height uint64) (ledgerEntry, error) {
	if e.CommitSent {
		// Handed to an exit before (a relay, or a send before a restart): the
		// chain's commit row answers whether it landed, without waiting for
		// the accepted-commit event.
		if _, row := r.commitRow(ctx, round.TaskID, round.VerifyRound, r.cfg.Operator); row == rowFound {
			r.log.Info("panel commit found on chain", "task_id", round.TaskID, "panel_round", round.VerifyRound)
			return r.update(key, func(e *ledgerEntry) bool { e.CommitAccepted = true; return true })
		} else if row == rowAbsent && height > e.CommitDeadline {
			r.log.Error("the commit is not on chain and the commit deadline has passed: nothing more is sent for this round",
				"task_id", round.TaskID, "panel_round", round.VerifyRound, "commit_deadline_height", e.CommitDeadline, "height", height)
			return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedCommitMissed; return true })
		}
	}
	if height > e.CommitDeadline {
		if e.CommitSent {
			return e, nil // the chain did not say; the reveal step finds out whether it landed
		}
		r.log.Error("the commit was not accepted by the commit deadline: nothing more is sent for this round",
			"task_id", round.TaskID, "panel_round", round.VerifyRound, "commit_deadline_height", e.CommitDeadline, "height", height)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedCommitMissed; return true })
	}
	v, nonce, err := r.cfg.Verifier(ctx)
	if err != nil {
		return e, err
	}
	commitHash, err := hashFromHex(e.CommitHash)
	if err != nil {
		return e, err
	}
	if e.Commit == nil || e.Commit.ServiceAuthorizationNonce != nonce {
		signed, err := v.SignPanelCommit(ctx, round, commitHash)
		if err != nil {
			return e, err
		}
		if e, err = r.update(key, func(e *ledgerEntry) bool { e.Commit = &signed; return true }); err != nil {
			return e, err
		}
	}
	delivery, err := v.DeliverPanelCommit(ctx, round, *e.Commit)
	if txclient.IsDeadlinePassed(err) {
		// The commit can no longer land: resending it would only be refused
		// again (tx timeout height). The round is closed once, here.
		r.log.Warn("the commit transaction can no longer be included before the commit deadline: nothing more is sent for this round",
			"task_id", round.TaskID, "panel_round", round.VerifyRound, "commit_deadline_height", e.CommitDeadline, "height", height, "error", err)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedCommitExpired; return true })
	}
	if err != nil && !alreadyOnChain(err) {
		return e, fmt.Errorf("deliver the commit: %w", err)
	}
	accepted := delivery.ChainAccepted || err != nil
	r.log.Info("panel commit sent", "task_id", round.TaskID, "panel_round", round.VerifyRound, "commit_hash", e.CommitHash,
		"relayed", delivery.Relayed, "chain_accepted", accepted, "tx_hash", delivery.TxHash)
	return r.update(key, func(e *ledgerEntry) bool {
		e.CommitSent = true
		e.CommitAccepted = e.CommitAccepted || accepted
		return true
	})
}

// reveal sends the round's result once the reveal phase is open: the chain
// announced it, the commit deadline has passed, or another member's result is
// already on chain.
func (r *Runner) reveal(ctx context.Context, key string, round verifier.PanelRound, audit *taskv1.AnchorAuditState, e ledgerEntry, height uint64) (ledgerEntry, error) {
	var others bool
	var members []string
	var closedHeight uint64
	for _, state := range audit.GetPanelRounds() {
		if state.GetPanelRound() != round.VerifyRound {
			continue
		}
		members, closedHeight = state.GetMembers(), state.GetClosedHeight()
		for _, vote := range state.GetVotes() {
			if vote.GetVerifierOperatorAddress() == r.cfg.Operator {
				return r.update(key, func(e *ledgerEntry) bool { e.RevealSent, e.RevealAccepted = true, true; return true })
			}
			others = true
		}
	}
	if closedHeight != 0 {
		r.log.Error("the chain closed the round before this node's result was accepted", "task_id", round.TaskID,
			"panel_round", round.VerifyRound, "closed_height", closedHeight)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedByChain; return true })
	}
	if !e.RevealOpen && height <= e.CommitDeadline && !others {
		if !e.CommitAccepted {
			return e, nil
		}
		start, ok := r.everyMemberCommitted(ctx, round, members)
		if !ok {
			return e, nil
		}
		deadline := min(start+e.revealWindow(round), round.VerifyDeadlineHeight)
		r.log.Info("every member committed: the reveal phase of the panel round is open", "task_id", round.TaskID,
			"panel_round", round.VerifyRound, "reveal_phase_start_height", start, "reveal_deadline_height", deadline)
		var err error
		if e, err = r.update(key, func(e *ledgerEntry) bool { e.RevealOpen, e.RevealDeadline = true, deadline; return true }); err != nil {
			return e, err
		}
	}
	last := round.VerifyDeadlineHeight
	if e.RevealOpen && e.RevealDeadline != 0 && e.RevealDeadline < last {
		last = e.RevealDeadline
	}
	if height > last {
		r.log.Error("the result was not accepted by the end of the reveal phase", "task_id", round.TaskID, "panel_round", round.VerifyRound,
			"reveal_deadline_height", last, "height", height)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedRevealMissed; return true })
	}
	v, nonce, err := r.cfg.Verifier(ctx)
	if err != nil {
		return e, err
	}
	if e.Receipt == nil || e.Receipt.ServiceAuthorizationNonce != nonce {
		facts, err := r.cfg.Chain.TaskReceiptFacts(ctx, round.TaskID)
		if err != nil {
			return e, fmt.Errorf("read the task facts: %w", err)
		}
		if facts.TaskID != round.TaskID {
			return e, fmt.Errorf("the chain answered the task facts of another task")
		}
		round.GenerationParamsDigest = facts.GenerationParamsDigest
		verdict, err := e.Verdict.ProofVerdict()
		if err != nil {
			return e, err
		}
		salt, err := hashFromHex(e.Salt)
		if err != nil {
			return e, err
		}
		committed, err := hashFromHex(e.CommitHash)
		if err != nil {
			return e, err
		}
		receipt, err := v.SignPanelResult(ctx, round, verdict, salt, committed)
		if err != nil {
			return e, err
		}
		if e, err = r.update(key, func(e *ledgerEntry) bool { e.Receipt = &receipt; return true }); err != nil {
			return e, err
		}
	}
	delivery, err := v.DeliverPanelResult(ctx, round, *e.Receipt)
	if txclient.IsDeadlinePassed(err) {
		r.log.Warn("the result transaction can no longer be included before the reveal deadline: nothing more is sent for this round",
			"task_id", round.TaskID, "panel_round", round.VerifyRound, "reveal_deadline_height", last, "height", height, "error", err)
		return r.update(key, func(e *ledgerEntry) bool { e.Closed = closedRevealExpired; return true })
	}
	if err != nil && !alreadyOnChain(err) {
		// Not marked sent: the next poll tries again while the round is open.
		return e, fmt.Errorf("deliver the result: %w", err)
	}
	accepted := delivery.ChainAccepted || err != nil
	r.log.Info("panel result sent", "task_id", round.TaskID, "panel_round", round.VerifyRound, "vote", e.Verdict.Vote,
		"relayed", delivery.Relayed, "chain_accepted", accepted, "tx_hash", delivery.TxHash)
	return r.update(key, func(e *ledgerEntry) bool {
		e.RevealSent = true
		e.RevealAccepted = e.RevealAccepted || accepted
		return true
	})
}

// rowState is what the chain said about one member's commit row.
type rowState int

const (
	// rowUnknown: the chain did not answer for this round (a node before panel
	// rounds became queryable answers only rounds 1 and 2) or the read failed.
	// It changes nothing: the Runner keeps to the chain's events.
	rowUnknown rowState = iota
	rowAbsent
	rowFound
)

// commitRow reads one member's commit row of a round.
func (r *Runner) commitRow(ctx context.Context, taskID string, round uint32, member string) (uint64, rowState) {
	row, err := r.cfg.Chain.VerifyCommit(ctx, taskID, round, member)
	switch {
	case err == nil:
		return row.CommitHeight, rowFound
	case errors.Is(err, chainclient.ErrNotFound):
		return 0, rowAbsent
	default:
		r.log.Debug("panel commit row not readable; relying on the chain's events", "task_id", taskID, "panel_round", round,
			"member", member, "error", err)
		return 0, rowUnknown
	}
}

// everyMemberCommitted derives the start of the reveal phase from the chain's
// commit rows, as the chain itself does: once every member of the round has a
// commit, the reveal phase starts at the highest commit height. It is how a
// node that missed the reveal-phase event, or was down when it was emitted,
// still reveals in time.
func (r *Runner) everyMemberCommitted(ctx context.Context, round verifier.PanelRound, members []string) (uint64, bool) {
	if len(members) == 0 {
		return 0, false
	}
	var start uint64
	for _, member := range members {
		height, row := r.commitRow(ctx, round.TaskID, round.VerifyRound, member)
		if row != rowFound {
			return 0, false
		}
		start = max(start, height)
	}
	return start, true
}

// revealWindow is R of the round. A ledger written before R was recorded
// derives it from the two deadlines it holds.
func (e ledgerEntry) revealWindow(round verifier.PanelRound) uint64 {
	if e.RevealWindow != 0 {
		return e.RevealWindow
	}
	return round.VerifyDeadlineHeight - e.CommitDeadline
}

// alreadyOnChain reports the chain's refusal of a commit or result of this
// Verifier that differs only in its signature from the one it already holds
// (a re-signed repeat after a key rotation). The content cannot differ: both
// were built from the one stored verdict and salt.
func alreadyOnChain(err error) bool {
	text := err.Error()
	return strings.Contains(text, "conflicting verify commit replay") || strings.Contains(text, "conflicting verify result replay")
}

// clearFinished removes the files of rounds the chain no longer lists once the
// task's audit is final (or gone), and prunes the ledger.
func (r *Runner) clearFinished(ctx context.Context, open map[string]bool) error {
	assignments, err := r.cfg.Spool.AssignmentKeys()
	if err != nil {
		return err
	}
	verdicts, err := r.cfg.Spool.VerdictKeys()
	if err != nil {
		return err
	}
	final := map[string]bool{}
	isFinal := func(key string) bool {
		taskID, _, _ := strings.Cut(key, "-")
		if done, seen := final[taskID]; seen {
			return done
		}
		audit, err := r.cfg.Chain.AnchorAudit(ctx, taskID)
		done := errors.Is(err, chainclient.ErrNotFound) || (err == nil && audit.GetResultHeight() != 0)
		final[taskID] = done
		return done
	}
	for _, key := range assignments {
		if !open[key] && isFinal(key) {
			if err := r.cfg.Spool.RemoveAssignment(key); err != nil {
				return err
			}
		}
	}
	for _, key := range verdicts {
		r.mu.Lock()
		_, issued := r.ledger.Rounds[key]
		r.mu.Unlock()
		if !open[key] && !issued {
			if r.refused[key] != "unassigned" {
				r.refused[key] = "unassigned"
				r.log.Error("verdict file for a round this node was never assigned refused", "file", key+".json")
			}
			continue
		}
		if !open[key] && isFinal(key) {
			if err := r.cfg.Spool.RemoveVerdict(key); err != nil {
				return err
			}
			delete(r.refused, key)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ledger.Rounds) <= ledgerLimit {
		return nil
	}
	type aged struct {
		key string
		seq uint64
	}
	var closed []aged
	for key, e := range r.ledger.Rounds {
		if !open[key] {
			closed = append(closed, aged{key, e.Seq})
		}
	}
	sort.Slice(closed, func(i, j int) bool { return closed[i].seq < closed[j].seq })
	for i := 0; i < len(closed) && len(r.ledger.Rounds) > ledgerLimit; i++ {
		delete(r.ledger.Rounds, closed[i].key)
	}
	return r.saveLocked()
}

// update changes one ledger entry and stores the ledger before it returns, so
// what a caller sends next is already durable. change reports whether it
// changed anything. The returned entry is a copy.
func (r *Runner) update(key string, change func(*ledgerEntry) bool) (ledgerEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.ledger.Rounds[key]
	created := e == nil
	if created {
		r.ledger.Next++
		e = &ledgerEntry{Seq: r.ledger.Next}
		r.ledger.Rounds[key] = e
	}
	if change(e) || created {
		if err := r.saveLocked(); err != nil {
			return *e, err
		}
	}
	return *e, nil
}

// saveLocked writes the ledger and syncs it to disk before renaming it into
// place: the salt of a commit must survive a crash that follows the send.
func (r *Runner) saveLocked() error {
	body, err := json.Marshal(r.ledger)
	if err != nil {
		return err
	}
	tmp := r.ledgerPath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("audit duty ledger: %w", err)
	}
	if _, err = f.Write(body); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("audit duty ledger: %w", err)
	}
	if err := os.Rename(tmp, r.ledgerPath()); err != nil {
		return fmt.Errorf("audit duty ledger: %w", err)
	}
	if dir, err := os.Open(r.cfg.Spool.dir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func hashFromHex(text string) (codec.Hash, error) {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return codec.Hash{}, fmt.Errorf("ledger value %q is not a 32-byte hash", text)
	}
	return codec.Hash(raw), nil
}

// RoundState is what the Runner holds for one round, for the operator and for
// tests.
type RoundState struct {
	Vote           string
	CommitHash     string
	CommitSent     bool
	CommitAccepted bool
	RevealSent     bool
	RevealAccepted bool
	Closed         string
}

// Recorded returns the state kept for a round; ok is false when the round has
// no verdict and is not closed.
func (r *Runner) Recorded(taskID string, round uint32) (RoundState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.ledger.Rounds[roundKey(taskID, round)]
	if e == nil || (e.Verdict == nil && e.Closed == "") {
		return RoundState{}, false
	}
	state := RoundState{
		CommitHash: e.CommitHash, CommitSent: e.CommitSent, CommitAccepted: e.CommitAccepted,
		RevealSent: e.RevealSent, RevealAccepted: e.RevealAccepted, Closed: e.Closed,
	}
	if e.Verdict != nil {
		state.Vote = e.Verdict.Vote
	}
	return state, true
}
