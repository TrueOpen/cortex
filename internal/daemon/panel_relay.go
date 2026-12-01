package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/verifier"
)

// A Verifier panel round has no verify responsibility record naming a
// receiving Builder, so its commit and result are offered to the task's
// selected Task Builders in the chain's order: any of them may batch them
// (the chain accepts a relayed commit or result of a panel round from a
// selected Task Builder's current service). The per-Builder relay and its
// error classification are those of a logprob round (taskCommitRelay,
// taskResultRelay).

// PanelTaskBuilders reads the selected Task Builders of a task.
type PanelTaskBuilders func(ctx context.Context, taskID string) ([]string, error)

// PanelCommitRelay returns the commit relay of a panel round, or nil when the
// node has no relay or no way to read the task's Builders: the commit exit
// then self-submits.
func PanelCommitRelay(relay VerifyCommitRelay, builders PanelTaskBuilders) verifier.CommitRelay {
	if relay == nil || builders == nil {
		return nil
	}
	return panelRelay{builders: builders, notOffered: verifier.ErrCommitRelayNotOffered,
		commit: func(ctx context.Context, task store.VerifyTask, req verifier.CommitRelayRequest) error {
			return taskCommitRelayFor(relay, task).RelayVerifyCommit(ctx, req)
		}}
}

// PanelResultRelay is PanelCommitRelay for the result.
func PanelResultRelay(relay VerifyResultRelay, builders PanelTaskBuilders) verifier.ResultRelay {
	if relay == nil || builders == nil {
		return nil
	}
	return panelRelay{builders: builders, notOffered: verifier.ErrResultRelayNotOffered,
		result: func(ctx context.Context, task store.VerifyTask, req verifier.ResultRelayRequest) error {
			return taskResultRelayFor(relay, task).RelayVerifyResult(ctx, req)
		}}
}

type panelRelay struct {
	builders   PanelTaskBuilders
	notOffered error
	commit     func(context.Context, store.VerifyTask, verifier.CommitRelayRequest) error
	result     func(context.Context, store.VerifyTask, verifier.ResultRelayRequest) error
}

func (r panelRelay) RelayVerifyCommit(ctx context.Context, req verifier.CommitRelayRequest) error {
	return r.each(ctx, req.TaskID, req.SessionID, func(task store.VerifyTask) error { return r.commit(ctx, task, req) })
}

func (r panelRelay) RelayVerifyResult(ctx context.Context, req verifier.ResultRelayRequest) error {
	return r.each(ctx, req.TaskID, req.SessionID, func(task store.VerifyTask) error { return r.result(ctx, task, req) })
}

// each offers the message to the task's Builders in order and stops at the
// first that takes it. When every Builder refused deterministically the relay
// is "not offered" and the exit self-submits; one Builder that could not be
// reached keeps the error transient, so a relay that may still carry the
// message is not raced by a self-submission.
func (r panelRelay) each(ctx context.Context, taskID, sessionID string, send func(store.VerifyTask) error) error {
	builders, err := r.builders(ctx, taskID)
	if err != nil {
		return fmt.Errorf("read the task's Builders: %w", err)
	}
	if len(builders) == 0 {
		return fmt.Errorf("%w: the task names no Task Builder", r.notOffered)
	}
	var transient error
	var refusals []error
	for _, builder := range builders {
		err := send(store.VerifyTask{TaskID: taskID, SessionID: sessionID, BuilderOperatorAddress: builder})
		switch {
		case err == nil:
			return nil
		case verifier.CommitRelayNotOffered(err) || verifier.ResultRelayNotOffered(err):
			refusals = append(refusals, fmt.Errorf("%s: %w", builder, err))
		default:
			transient = fmt.Errorf("%s: %w", builder, err)
		}
	}
	if transient != nil {
		return transient
	}
	return fmt.Errorf("%w: %v", r.notOffered, errors.Join(refusals...))
}
