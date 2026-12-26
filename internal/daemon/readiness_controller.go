package daemon

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/diagnostics"
)

type WorkloadReadiness struct {
	ServiceAddress string
	// ServicePubkey is the compressed secp256k1 public key Keeper binds to the
	// current service address. Nexus role signatures carry it.
	ServicePubkey string
	// BoundServiceAddress is the service address the chain binds to this operator, whenever that
	// was read, also when the node cannot work under it. "" is not known.
	BoundServiceAddress string
	// IdentityEnded says why this node can no longer act as its operator at all: the service key
	// is revoked, or the operator left the network. "" while it can, and while the chain could not
	// be read.
	IdentityEnded     string
	Identity          diagnostics.DependencyStatus
	ModelSupport      diagnostics.DependencyStatus
	ModelService      diagnostics.DependencyStatus
	BuilderDescriptor diagnostics.DependencyStatus
	TxBroadcaster     diagnostics.DependencyStatus
	// Chain, Keeper and Store are probed on every pass. They used to be reported
	// from a startup constant that hardcoded readiness, so they stayed "ready"
	// through an outage that had already killed the process once.
	Chain  diagnostics.DependencyStatus
	Keeper diagnostics.DependencyStatus
	Store  diagnostics.DependencyStatus
	// ChainSync reports whether consumed Keeper events have caught up to the
	// chain tip within keeper.max_lag_blocks. A node replaying a backlog after
	// downtime is not ready to take new work, but it must keep consuming events
	// so it can catch up -- so staleness gates activation here rather than
	// stopping the poller.
	ChainSync diagnostics.DependencyStatus
	// DiffusionService is the ivc worker service (DependencyDiffusionService),
	// probed on every pass for a node with a diffusion block; unnamed, and not
	// reported, on a node without one.
	DiffusionService  diagnostics.DependencyStatus
	DependenciesReady bool
	// Streams are the DispatchStream rows (S9). Reported, never gating
	// Ready(): the streams run inside the workload (S9 Q4).
	Streams []diagnostics.DependencyStatus
	// V1Verify reports whether every configured profile can be judged by the
	// V1 Verifier path (package C round 2 N3). A warning only: it never gates
	// Ready(), workload activation or any transaction path (round 3 R2) --
	// one unjudgeable profile must not stop the node's other seats. The gate
	// is the support renewer and the admin support intent (round 3 R1).
	// Unnamed, and not reported, when v1_verify is off.
	V1Verify diagnostics.DependencyStatus
	// Tokenizers are the profile tokenizer rows (ProfileTokenizerRows), one
	// per configured text profile of a local model service. Reported, never
	// gating Ready(): a profile without its vocabulary still serves.
	Tokenizers []diagnostics.DependencyStatus
}

func (r WorkloadReadiness) Ready() bool {
	return r.DependenciesReady && r.Identity.Ready && r.ModelSupport.Ready && r.ChainSync.Ready && r.ServiceAddress != ""
}

// CanStart reports whether the workload may start. That needs less than Ready: a node whose model
// support has expired takes no new work, but it has to finish the work it holds.
func (r WorkloadReadiness) CanStart() bool {
	return r.DependenciesReady && r.Identity.Ready && r.ChainSync.Ready && r.ServiceAddress != "" && r.IdentityEnded == ""
}

// EndsWorkload reports whether a workload running as serviceAddress must stop. Only the end of its
// identity does that. A node that is not ready for another reason (support expired, behind the
// chain, a dependency down) stops taking new work -- every admission reads Ready -- and goes on
// with the orders and seats it accepted: missing them is a fault on the chain.
func (r WorkloadReadiness) EndsWorkload(serviceAddress string) bool {
	return r.IdentityEnded != "" || r.BoundServiceAddress != "" && r.BoundServiceAddress != serviceAddress
}

// DependencyStatuses lists every boundary this snapshot probed, in the order it
// should be reported. Callers that fan a snapshot out -- to the health
// endpoint, to the readiness log -- walk this instead of naming fields one by
// one: a dependency added to the struct and forgotten in one of those callers
// is exactly how a boundary stops being reported without anyone noticing.
func (r WorkloadReadiness) DependencyStatuses() []diagnostics.DependencyStatus {
	statuses := []diagnostics.DependencyStatus{
		r.Identity,
		r.ModelSupport,
		r.ModelService,
		r.BuilderDescriptor,
		r.TxBroadcaster,
		r.Chain,
		r.Keeper,
		r.Store,
		r.ChainSync,
	}
	if r.DiffusionService.Name != "" {
		statuses = append(statuses, r.DiffusionService)
	}
	if r.V1Verify.Name != "" {
		statuses = append(statuses, r.V1Verify)
	}
	statuses = append(statuses, r.Streams...)
	return append(statuses, r.Tokenizers...)
}

type ReadinessControllerConfig struct {
	Interval time.Duration
	Check    func(context.Context) WorkloadReadiness
	// Start must call started once its runners have actually been launched.
	// Until then the controller keeps workload readiness false.
	Start   func(context.Context, WorkloadReadiness, func()) error
	Stop    func()
	Observe func(WorkloadReadiness)
	// ObserveWorkload reports whether the workload runners are currently
	// running. It is called on every transition so readiness can distinguish a
	// node that is serving from one whose boundaries are merely reachable.
	ObserveWorkload func(running bool)
	// OnRetryableFailure reports a workload start that failed for a reason the
	// next attempt may resolve, so an operator can see it while the controller
	// keeps retrying.
	OnRetryableFailure func(error)
}

type ReadinessController struct {
	cfg ReadinessControllerConfig
}

func NewReadinessController(cfg ReadinessControllerConfig) *ReadinessController {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	return &ReadinessController{cfg: cfg}
}

func (c *ReadinessController) Run(ctx context.Context) error {
	if c == nil || c.cfg.Check == nil || c.cfg.Start == nil {
		return errors.New("readiness controller check and start functions are required")
	}

	var workloadCancel context.CancelFunc
	var workloadCtx context.Context
	var workloadDone <-chan error
	var activeServiceAddress string
	reportWorkload := func(running bool) {
		if c.cfg.ObserveWorkload != nil {
			c.cfg.ObserveWorkload(running)
		}
	}
	reportWorkload(false)
	stopWorkload := func() {
		if workloadCancel == nil {
			return
		}
		workloadCancel()
		<-workloadDone
		if c.cfg.Stop != nil {
			c.cfg.Stop()
		}
		workloadCancel = nil
		workloadCtx = nil
		workloadDone = nil
		activeServiceAddress = ""
		reportWorkload(false)
	}
	defer stopWorkload()

	for {
		readiness := c.cfg.Check(ctx)
		if c.cfg.Observe != nil {
			c.cfg.Observe(readiness)
		}
		if workloadCancel != nil && readiness.EndsWorkload(activeServiceAddress) {
			stopWorkload()
		}
		if workloadCancel == nil && readiness.CanStart() {
			var cancel context.CancelFunc
			workloadCtx, cancel = context.WithCancel(ctx)
			done := make(chan error, 1)
			workloadCancel = cancel
			workloadDone = done
			activeServiceAddress = readiness.ServiceAddress
			go func() {
				var startedOnce sync.Once
				done <- c.cfg.Start(workloadCtx, readiness, func() {
					startedOnce.Do(func() { reportWorkload(true) })
				})
			}()
		}

		timer := time.NewTimer(c.cfg.Interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case err := <-workloadDone:
			if !timer.Stop() {
				<-timer.C
			}
			cleanShutdown := isContextShutdown(workloadCtx, err)
			workloadCancel = nil
			workloadCtx = nil
			workloadDone = nil
			activeServiceAddress = ""
			reportWorkload(false)
			if c.cfg.Stop != nil {
				c.cfg.Stop()
			}
			// If parent shutdown and workload completion become ready together,
			// select may observe workloadDone first. Exit here rather than loop
			// once more and launch a replacement during shutdown.
			if ctx.Err() != nil {
				return nil
			}
			switch {
			case err == nil || cleanShutdown:
			case builderclient.IsRetryable(err):
				// A retryable workload failure must not take the daemon down.
				// A transport still bound to a previous instance of this
				// operator is released on its own, so the correct response is
				// to wait and retry -- while /readyz reports the node as not
				// serving, so a genuine double-start is visible rather than
				// silent.
				if c.cfg.OnRetryableFailure != nil {
					c.cfg.OnRetryableFailure(err)
				}
				if !waitForReadinessRetry(ctx, c.cfg.Interval) {
					return nil
				}
			default:
				return err
			}
		case <-timer.C:
		}
	}
}

func waitForReadinessRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
