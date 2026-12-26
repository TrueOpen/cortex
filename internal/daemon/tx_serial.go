package daemon

import (
	"context"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/txclient"
)

// supportSerialHold is the longest a model support confirmation keeps the transactions of the V1
// seats waiting. It lands within a few blocks as a rule; one that does not must not cost a seat its
// commit window, whatever the account sequence is then.
const supportSerialHold = 30 * time.Second

// SupportSubmitter is WorkloadSubmitter for the daily support confirmation: its transactions take
// turns with those of the V1 seats, which have the same account, so that neither is signed with
// the sequence of the other.
func (r *Runtime) SupportSubmitter() (txclient.Client, string) {
	tx, address := r.WorkloadSubmitter()
	if tx == nil {
		return tx, address
	}
	return serialTx{tx: tx, serial: r.WorkloadSerial(), hold: supportSerialHold}, address
}

// WorkloadSerial serialises the transactions the node waits for as its service account.
func (r *Runtime) WorkloadSerial() *sync.Mutex { return &r.workloadSerial }

type serialTx struct {
	tx     txclient.Client
	serial *sync.Mutex
	hold   time.Duration
}

func (s serialTx) Submit(ctx context.Context, req txclient.Request) (txclient.Observation, error) {
	s.serial.Lock()
	release := sync.OnceFunc(s.serial.Unlock)
	defer release()
	defer time.AfterFunc(s.hold, release).Stop()
	return s.tx.Submit(ctx, req)
}
