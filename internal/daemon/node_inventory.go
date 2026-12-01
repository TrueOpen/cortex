package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/inventory"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// Defaults of the node inventory reporter.
const (
	// DefaultInventoryValidityBlocks keeps a report within the validity a
	// Builder accepts by default (Nexus node_inventory: 1800, hard cap 14400).
	DefaultInventoryValidityBlocks = 1800
	// MaxInventoryValidityBlocks is the Builders' hard cap.
	MaxInventoryValidityBlocks = config.MaxInventoryValidityBlocks
	DefaultInventoryRefresh    = time.Hour
	DefaultInventoryInterval   = 30 * time.Second

	inventoryUnsupportedRetry = time.Hour
	inventoryRefusedRetry     = 10 * time.Minute
	inventoryRateLimitedRetry = time.Minute
	inventoryResignRetry      = 30 * time.Second
	inventoryMaxBackoff       = 5 * time.Minute
)

// NodeInventoryConfig wires the reporter.
type NodeInventoryConfig struct {
	ChainID       string
	Operator      string
	Region        string
	CortexVersion string
	Collector     inventory.Collector
	Client        builderclient.NodeInventoryClient
	Endpoints     BuilderEndpointResolver
	Builders      []string
	// Height reads the committed chain height; ServiceNonce the operator's
	// current service binding nonce; Sign signs a digest with the current
	// service key. Sign fails while the node has no confirmed service key, and
	// the reporter simply tries again on the next tick.
	Height         func(context.Context) (uint64, error)
	ServiceNonce   func(context.Context) (uint64, error)
	Sign           func(context.Context, [32]byte) ([]byte, error)
	ValidityBlocks uint64
	RefreshEvery   time.Duration
	Interval       time.Duration
	Now            func() time.Time
	Logger         *slog.Logger
}

// NodeInventoryReporter keeps a signed report of this host's GPUs at every
// configured Builder (wire docs/NODE_INVENTORY_REPORT.md). It re-signs when
// the GPUs change, when the service key rotates and at half the report's
// validity, and sends the current report to each Builder that does not hold
// it yet. It is display data: a failure is logged and retried, and never
// touches readiness, dispatch or settlement.
type NodeInventoryReporter struct {
	cfg NodeInventoryConfig
	log *slog.Logger

	host        inventory.Host
	collected   time.Time
	collectErr  string
	current     *nexusv1.NodeInventoryReportV1
	digest      codec.Hash
	fingerprint codec.Hash
	// floor is the lowest report_sequence the next report may use: above any a
	// Builder told this node it holds.
	floor  uint64
	resign bool

	builders map[string]*inventoryBuilder
}

type inventoryBuilder struct {
	delivered codec.Hash
	next      time.Time
	backoff   time.Duration
	lastWhy   string
}

func NewNodeInventoryReporter(cfg NodeInventoryConfig) (*NodeInventoryReporter, error) {
	switch {
	case cfg.Collector == nil || cfg.Client == nil || cfg.Endpoints == nil:
		return nil, errors.New("node inventory needs a collector, a Nexus client and a Builder endpoint resolver")
	case len(cfg.Builders) == 0:
		return nil, errors.New("node inventory needs at least one Builder")
	case cfg.Height == nil || cfg.ServiceNonce == nil || cfg.Sign == nil:
		return nil, errors.New("node inventory needs the chain height, the service nonce and the service key signer")
	case cfg.ChainID == "" || cfg.Operator == "":
		return nil, errors.New("node inventory needs the chain id and the operator address")
	}
	if cfg.ValidityBlocks == 0 {
		cfg.ValidityBlocks = DefaultInventoryValidityBlocks
	}
	if cfg.ValidityBlocks < 2 || cfg.ValidityBlocks > MaxInventoryValidityBlocks {
		return nil, fmt.Errorf("node inventory validity %d blocks is outside 2..%d", cfg.ValidityBlocks, MaxInventoryValidityBlocks)
	}
	if cfg.RefreshEvery <= 0 {
		cfg.RefreshEvery = DefaultInventoryRefresh
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInventoryInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	r := &NodeInventoryReporter{cfg: cfg, log: cfg.Logger.With("component", "node-inventory"), builders: map[string]*inventoryBuilder{}}
	for _, builder := range cfg.Builders {
		r.builders[builder] = &inventoryBuilder{}
	}
	return r, nil
}

// Run reports until ctx ends; a failed tick is logged and retried.
func (r *NodeInventoryReporter) Run(ctx context.Context) error {
	t := time.NewTicker(r.cfg.Interval)
	defer t.Stop()
	for {
		if err := r.Step(ctx); err != nil && ctx.Err() == nil {
			r.log.Debug("node inventory step", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Step collects when due, re-signs when needed and offers the current report
// to every Builder that does not hold it.
func (r *NodeInventoryReporter) Step(ctx context.Context) error {
	now := r.cfg.Now()
	if r.collected.IsZero() || now.Sub(r.collected) >= r.cfg.RefreshEvery {
		r.collect(ctx, now)
	}
	if len(r.host.GPUs) == 0 {
		return nil
	}
	if err := r.ensureReport(ctx, now); err != nil {
		return err
	}
	for _, builder := range r.cfg.Builders {
		r.offer(ctx, builder, now)
	}
	return nil
}

func (r *NodeInventoryReporter) collect(ctx context.Context, now time.Time) {
	r.collected = now
	host, err := r.cfg.Collector.Collect(ctx)
	if err != nil {
		if why := err.Error(); why != r.collectErr {
			r.collectErr = why
			r.log.Warn("cannot read this host's GPUs; the inventory report keeps the last reading", "error", err)
		}
		return
	}
	r.collectErr = ""
	for _, skipped := range host.Skipped {
		r.log.Warn("a GPU is left out of the inventory report", "why", skipped)
	}
	if len(host.GPUs) == 0 && len(r.host.GPUs) != 0 {
		r.log.Warn("no GPU found on this host; no inventory report is sent")
	}
	r.host = host
}

// ensureReport signs a new report when there is none, the GPUs changed, the
// service key rotated, a Builder asked for a higher sequence or a fresh
// height, or half the validity has passed.
func (r *NodeInventoryReporter) ensureReport(ctx context.Context, now time.Time) error {
	height, err := r.cfg.Height(ctx)
	if err != nil {
		return fmt.Errorf("read the chain height: %w", err)
	}
	nonce, err := r.cfg.ServiceNonce(ctx)
	if err != nil {
		return fmt.Errorf("read the service key nonce: %w", err)
	}
	facts := inventory.Facts{
		ChainID: r.cfg.ChainID, OperatorAddress: r.cfg.Operator, ServiceAuthorizationNonce: nonce,
		IssuedHeight: height, ExpiryHeight: height + r.cfg.ValidityBlocks,
		Region: r.cfg.Region, CortexVersion: r.cfg.CortexVersion,
	}
	draft, skipped, err := inventory.Unsigned(facts, r.host)
	if err != nil {
		return err
	}
	for _, why := range skipped {
		r.log.Warn("a GPU is left out of the inventory report", "why", why)
	}
	fingerprint := inventory.Fingerprint(draft)
	if r.current != nil && !r.resign && fingerprint == r.fingerprint && nonce == r.current.GetServiceAuthorizationNonce() &&
		height < r.current.GetIssuedHeight()+r.cfg.ValidityBlocks/2 {
		return nil
	}
	sequence := uint64(now.UnixMilli())
	if r.current != nil {
		sequence = max(sequence, r.current.GetReportSequence()+1)
	}
	draft.ReportSequence = max(sequence, r.floor)
	digest, err := inventory.SigningDigest(draft)
	if err != nil {
		return err
	}
	signature, err := r.cfg.Sign(ctx, digest)
	if err != nil {
		return fmt.Errorf("sign the inventory report: %w", err)
	}
	draft.ServiceSignature = signature
	if err := inventory.Validate(draft, r.cfg.ValidityBlocks); err != nil {
		return fmt.Errorf("the signed inventory report is outside wire's bounds: %w", err)
	}
	if r.current == nil || fingerprint != r.fingerprint {
		r.log.Info("node inventory report signed", "gpus", len(draft.GetGpus()), "issued_height", draft.GetIssuedHeight(),
			"expiry_height", draft.GetExpiryHeight(), "report_sequence", draft.GetReportSequence())
	}
	r.current, r.digest, r.fingerprint, r.resign = draft, digest, fingerprint, false
	return nil
}

func (r *NodeInventoryReporter) offer(ctx context.Context, builder string, now time.Time) {
	b := r.builders[builder]
	if b.delivered == r.digest || now.Before(b.next) {
		return
	}
	report, digest := r.current, r.digest
	var ack builderclient.NodeInventoryAck
	err := dialBuilder(ctx, r.cfg.Endpoints, builder, func(ctx context.Context, endpoint BuilderEndpoint) error {
		var sendErr error
		ack, sendErr = r.cfg.Client.ReportNodeInventory(ctx, endpoint.Endpoint, report, digest)
		return sendErr
	})
	if err == nil {
		if b.delivered == (codec.Hash{}) || b.lastWhy != "" {
			r.log.Info("node inventory report stored by a Builder", "builder", builder, "idempotent", ack.Idempotent,
				"report_sequence", report.GetReportSequence())
		}
		b.delivered, b.next, b.backoff, b.lastWhy = digest, time.Time{}, 0, ""
		return
	}
	var refusal *builderclient.NodeInventoryRefusal
	switch {
	case errors.Is(err, builderclient.ErrNodeInventoryUnsupported):
		r.hold(b, builder, now, inventoryUnsupportedRetry, "unsupported", slog.LevelInfo,
			"this Builder does not serve node inventory reports; asking again later", err)
	case errors.As(err, &refusal):
		r.refused(b, builder, now, refusal)
	default:
		b.backoff = min(max(2*b.backoff, inventoryResignRetry), inventoryMaxBackoff)
		r.hold(b, builder, now, b.backoff, "unreachable", slog.LevelWarn, "node inventory report not delivered; retrying", err)
	}
}

// refused acts on a Builder's named refusal (Nexus internal/nodeinventory).
func (r *NodeInventoryReporter) refused(b *inventoryBuilder, builder string, now time.Time, refusal *builderclient.NodeInventoryRefusal) {
	switch refusal.Reason {
	case builderclient.InventoryStale:
		// The Builder holds a higher sequence (a report signed before a restart
		// with a later clock): sign above it.
		r.floor = max(r.floor, refusal.StoredSequence+1)
		r.resign = true
		r.hold(b, builder, now, 0, refusal.Reason, slog.LevelInfo, "a Builder holds a newer report; re-signing above it", refusal)
	case builderclient.InventoryConflict:
		r.floor = max(r.floor, r.current.GetReportSequence()+1)
		r.resign = true
		r.hold(b, builder, now, 0, refusal.Reason, slog.LevelWarn, "a Builder holds another report with this sequence; re-signing", refusal)
	case builderclient.InventoryNonceMismatch, builderclient.InventoryExpired, builderclient.InventoryHeightAhead:
		// Key rotated, report aged out, or the Builder is behind the chain:
		// re-read the facts and sign again, after a pause.
		r.resign = true
		r.hold(b, builder, now, inventoryResignRetry, refusal.Reason, slog.LevelInfo, "a Builder refused the report's key or heights; re-signing", refusal)
	case builderclient.InventoryRateLimited:
		r.hold(b, builder, now, inventoryRateLimitedRetry, refusal.Reason, slog.LevelInfo, "a Builder rate-limited the inventory report", refusal)
	case builderclient.InventoryUnavailable:
		b.backoff = min(max(2*b.backoff, inventoryResignRetry), inventoryMaxBackoff)
		r.hold(b, builder, now, b.backoff, refusal.Reason, slog.LevelWarn, "a Builder cannot read the chain; retrying", refusal)
	default:
		// UNKNOWN_OPERATOR, BAD_SIGNATURE, MALFORMED, WRONG_CHAIN: the report
		// or this node's registration is wrong; sending it again will not help.
		r.hold(b, builder, now, inventoryRefusedRetry, refusal.Reason, slog.LevelError, "a Builder refused the inventory report", refusal)
	}
}

// hold delays the next offer to a Builder and logs a reason once per change.
func (r *NodeInventoryReporter) hold(b *inventoryBuilder, builder string, now time.Time, wait time.Duration, why string, level slog.Level, msg string, err error) {
	b.next = now.Add(wait)
	if b.lastWhy != why {
		b.lastWhy = why
		r.log.Log(context.Background(), level, msg, "builder", builder, "error", err)
	}
}
