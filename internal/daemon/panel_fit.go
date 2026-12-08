package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

// A hand-raise is a promise to judge the round and commit before its commit
// deadline (ADR-0046 decision 1). A node that raises its hand for an image,
// video or speech round it holds no checker registration for, or whose check
// cannot finish inside the commit phase, is drawn and then silent: a
// verifier_miss for a round it should never have taken. PanelFit is the
// question the hand-raiser asks before it reserves a place.

// PanelFit decides whether this node can judge a panel round in time.
type PanelFit interface {
	// Fits reports whether this node can judge the round; why says why not.
	// An error is a failed read, retried later.
	Fits(ctx context.Context, taskID string, modelID []byte, profileVersion uint32) (fits bool, why string, err error)
}

// PanelCheckTimer is the node's own judge of diffusion rounds: whether it
// holds the round's registration and how long the check of an order takes
// (auditduty.DiffusionJudge).
type PanelCheckTimer interface {
	CheckTime(registrationHash string, taskType imgvid.TaskType, workUnits uint64) (time.Duration, bool)
}

// PanelWindowReader reads a task's frozen panel windows.
type PanelWindowReader interface {
	PanelVoteWindows(ctx context.Context, taskID string) (vote, reveal uint64, err error)
}

// DiffusionPanelFit is the PanelFit of a node that judges image, video and
// speech rounds with its own checkers. A round of any other profile is left to
// the spool program as before and always fits.
type DiffusionPanelFit struct {
	Profiles KeeperProfileReader
	Orders   DiffusionOrderChain
	Windows  PanelWindowReader
	// Checks is the node's diffusion judge; nil when it runs no checker, so
	// it judges no diffusion round.
	Checks PanelCheckTimer
	// Interval is the block interval the Runner judges with; 0 (not known
	// yet) uses FallbackInterval, else auditduty.DefaultBlockInterval.
	Interval         func() time.Duration
	FallbackInterval time.Duration
	// Poll is the Runner's poll period: a drawn round reaches the judge at
	// most one poll late.
	Poll time.Duration
}

var _ PanelFit = DiffusionPanelFit{}

// Fits reads the round's profile, and for a diffusion profile the order's W
// and the task's panel windows, and compares the checker's estimate (plus the
// least fetch time) with the commit phase at the block interval in effect.
func (f DiffusionPanelFit) Fits(ctx context.Context, taskID string, modelID []byte, profileVersion uint32) (bool, string, error) {
	if f.Profiles == nil {
		return true, "", nil
	}
	profile, err := f.Profiles.CurrentModelProfile(ctx, hex.EncodeToString(modelID), strconv.FormatUint(uint64(profileVersion), 10))
	if err != nil {
		return false, "", fmt.Errorf("read the round's profile: %w", err)
	}
	if !profile.Profile.IsDiffusion() {
		return true, "", nil
	}
	registration := profile.Profile.DiffusionRegistrationHash()
	if f.Checks == nil {
		return false, "this node runs no step checker (verifier.audit.checker) for image, video or speech rounds", nil
	}
	if f.Orders == nil || f.Windows == nil {
		return false, "", errors.New("the fit check needs the Keeper task and panel window reads")
	}
	facts, err := f.Orders.DiffusionOrderFacts(ctx, taskID)
	if err != nil {
		return false, "", fmt.Errorf("read the order's W: %w", err)
	}
	taskType, ok := diffusionTaskType(facts.TaskType)
	if !ok {
		return false, fmt.Sprintf("task type %d is not an image, video or speech task", facts.TaskType), nil
	}
	estimate, held := f.Checks.CheckTime(registration, taskType, facts.WorkUnits)
	if !held {
		return false, fmt.Sprintf("no configured checker registry (verifier.audit.checker or more_checkers) holds registration %s", registration), nil
	}
	vote, reveal, err := f.Windows.PanelVoteWindows(ctx, taskID)
	if err != nil {
		return false, "", fmt.Errorf("read the panel windows: %w", err)
	}
	commit := vote
	if vote >= reveal {
		commit = vote - reveal
	}
	interval := time.Duration(0)
	if f.Interval != nil {
		interval = f.Interval()
	}
	if interval <= 0 {
		interval = f.FallbackInterval
	}
	if interval <= 0 {
		interval = auditduty.DefaultBlockInterval
	}
	budget := auditduty.JudgeBudget(commit, interval, f.Poll)
	if need := estimate + imgvid.MinFetchBudget; need > budget {
		return false, fmt.Sprintf("the check of W %d is estimated at %s and the material at least %s, more than the %s a member has before the commit deadline (%d commit blocks at %s)",
			facts.WorkUnits, estimate.Round(time.Second), imgvid.MinFetchBudget, budget.Round(time.Second), commit, interval), nil
	}
	return true, "", nil
}
