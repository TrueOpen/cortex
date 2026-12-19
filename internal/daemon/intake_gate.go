package daemon

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
)

// The intake gate: a node-wide "take no new order" switch an operator-side
// program drives.
//
// A Worker whose engine also serves traffic that does not come through the
// network (a GPU shared with a direct API) must stop taking network orders
// while that traffic is there, and resume when it is gone. A local probe
// knows when, and says so in a small JSON file, in the format of the anchor
// admission signal:
//
//	{"accept": bool, "reason": string, "updated": unix seconds}
//
// While dispatch.intake_gate.file names that file and the signal says no,
// the node drains: the standing handraise is withdrawn and an offer that
// still arrives is refused NO_CAPACITY ("draining"), through the drain
// controls the dispatch plane already has (HandraiseLocal.Draining). A signal
// that is missing, unreadable, malformed or older than max_age_s drains as
// well: a probe that is not running cannot say the engine is free.
//
// As with the anchor admission gate, a read that fails or cannot be parsed is
// not a signal: a probe that replaces the file without a rename is caught
// mid-write now and then. While the last signal that was parsed is itself
// inside max_age_s, its verdict stands.
//
// The file is read on every question, so a change takes effect without a
// restart, at the next offer or handraise pass.
//
// What the gate does not touch: an order already accepted runs to its
// receipt; audit material is still sealed, uploaded and served; Verifier
// duty (panel handraises, checks, votes) is not gated. Without the setting
// there is no gate and Draining reports none, as before.

// intakeGateLogEvery spaces the log line of a gate that stays closed.
const intakeGateLogEvery = 5 * time.Minute

// IntakeGate reads the operator's intake signal. A nil *IntakeGate is the
// unconfigured gate and never drains.
type IntakeGate struct {
	path   string
	maxAge time.Duration
	now    func() time.Time
	log    *slog.Logger

	mu       sync.Mutex
	last     *parsedIntakeSignal // the last signal that was parsed
	reads    uint64              // orders the reads (see adopt)
	draining bool
	known    bool // a verdict was noted before
	loggedAt time.Time
	changes  uint64
}

// NewIntakeGate returns the gate cfg describes, or nil when cfg names no
// file. now and logger may be nil.
func NewIntakeGate(cfg config.IntakeGateConfig, now func() time.Time, logger *slog.Logger) *IntakeGate {
	if !cfg.Enabled() {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &IntakeGate{path: cfg.File, maxAge: cfg.MaxAge(), now: now, log: logger.With("component", "intake-gate")}
}

// intakeSignal is the probe's file. Fields it does not know are ignored, so
// the probe may publish its own diagnostics next to them.
type intakeSignal struct {
	Accept  *bool   `json:"accept"`
	Reason  string  `json:"reason"`
	Updated float64 `json:"updated"`
}

type parsedIntakeSignal struct {
	updated time.Time
	verdict error
	read    uint64
}

// Refusal is nil while new orders may be taken, and otherwise says why not:
// the signal says no, or it is missing, malformed or stale. It logs the gate
// closing and opening.
func (g *IntakeGate) Refusal() error {
	if g == nil {
		return nil
	}
	verdict := g.read()
	g.note(verdict)
	return verdict
}

// Draining is Refusal as the dispatch plane's node-wide drain flag.
func (g *IntakeGate) Draining() bool { return g.Refusal() != nil }

// IntakeGateStatus is the gate as /metrics reports it.
type IntakeGateStatus struct {
	Accepting bool   // the signal, read now, lets new orders in
	Changes   uint64 // times the gate closed or opened since this process started
}

// Status reads the signal and reports the gate; ok is false for the
// unconfigured gate. It does not log.
func (g *IntakeGate) Status() (status IntakeGateStatus, ok bool) {
	if g == nil {
		return IntakeGateStatus{}, false
	}
	verdict := g.read()
	g.mu.Lock()
	defer g.mu.Unlock()
	return IntakeGateStatus{Accepting: verdict == nil, Changes: g.changes}, true
}

// read returns the verdict of the signal, or of the last parsed one while the
// file cannot be read or parsed and that signal is inside max_age.
func (g *IntakeGate) read() error {
	g.mu.Lock()
	g.reads++
	seq := g.reads
	g.mu.Unlock()
	sig, err := g.parse()
	if err != nil {
		g.mu.Lock()
		last := g.last
		g.mu.Unlock()
		if last != nil && g.fresh(last.updated) == nil {
			return last.verdict
		}
		return err
	}
	parsed := &parsedIntakeSignal{updated: time.Unix(0, int64(sig.Updated*float64(time.Second))), read: seq}
	parsed.verdict = g.judge(sig, parsed.updated)
	return g.adopt(parsed)
}

// adopt makes parsed the last parsed signal and returns its verdict. read
// parses outside the lock, so two reads may finish out of order: one that
// started before the read that gave the last signal, and found an older
// signal, keeps the last one, which is judged instead.
func (g *IntakeGate) adopt(parsed *parsedIntakeSignal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if last := g.last; last != nil && parsed.read < last.read && parsed.updated.Before(last.updated) {
		if err := g.fresh(last.updated); err != nil {
			return err
		}
		return last.verdict
	}
	g.last = parsed
	return parsed.verdict
}

func (g *IntakeGate) parse() (intakeSignal, error) {
	var sig intakeSignal
	raw, err := os.ReadFile(g.path)
	if err != nil {
		return sig, fmt.Errorf("intake signal is unreadable (is the probe that writes it running?): %w", err)
	}
	if err := json.Unmarshal(raw, &sig); err != nil {
		return sig, fmt.Errorf("intake signal %s is malformed: %w", g.path, err)
	}
	if sig.Accept == nil {
		return sig, fmt.Errorf("intake signal %s is malformed: no \"accept\"", g.path)
	}
	return sig, nil
}

// fresh refuses a signal written at updated that is older than max_age, or
// as far in the future: either the clocks disagree or no live probe wrote it.
func (g *IntakeGate) fresh(updated time.Time) error {
	age := g.now().Sub(updated)
	if age > g.maxAge || age < -g.maxAge {
		return fmt.Errorf("intake signal is %.0fs old (limit %.0fs): the probe is not updating it", age.Seconds(), g.maxAge.Seconds())
	}
	return nil
}

func (g *IntakeGate) judge(sig intakeSignal, updated time.Time) error {
	if err := g.fresh(updated); err != nil {
		return err
	}
	if !*sig.Accept {
		if sig.Reason == "" {
			sig.Reason = "no reason given"
		}
		return fmt.Errorf("the intake signal says no: %s", sig.Reason)
	}
	return nil
}

// note logs the gate closing (again every intakeGateLogEvery while it stays
// closed) and opening.
func (g *IntakeGate) note(refusal error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	closed := refusal != nil
	switch {
	case closed && (!g.draining || now.Sub(g.loggedAt) >= intakeGateLogEvery):
		g.log.Warn("intake gate closed: the node drains and takes no new order; accepted orders, audit material and Verifier duty go on",
			"why", refusal.Error(), "signal", g.path)
		g.loggedAt = now
	case !closed && (g.draining || !g.known):
		g.log.Info("intake gate open: the node takes new orders", "signal", g.path)
	}
	if g.known && closed != g.draining {
		g.changes++
	}
	g.draining, g.known = closed, true
}
