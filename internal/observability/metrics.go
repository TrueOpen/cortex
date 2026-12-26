package observability

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// NodeState is what /metrics reports about the node. It is read from the
// authoritative local state -- the diagnostics snapshot, the readiness
// dependencies and the task queue in the store -- on every scrape, never cached,
// so a gauge cannot outlive the state it describes.
type NodeState struct {
	Version string
	// Both heights are reported, not just the lag: the lag is 0 whenever the
	// cursor is at or above the tip, so a store left behind by a chain reset
	// would otherwise read exactly like a caught-up node.
	ChainCursorHeight uint64
	ChainTipHeight    uint64
	ChainLagBlocks    uint64
	Ready             bool
	Dependencies      map[string]bool
	TaskQueue         []TaskQueueRow
	DispatchAnswers   []DispatchAnswerRow
	// AnchorAdmission is nil unless dispatch.anchor_admission.file is set.
	AnchorAdmission *AnchorAdmissionState
	// IntakeGate is nil unless dispatch.intake_gate.file is set.
	IntakeGate *IntakeGateState
	// ChainNodes is nil unless node.backups is set.
	ChainNodes *ChainNodesState
	// EngineGenerationsInFlight is the diffusion Worker's generation requests
	// out to its engine now; nil when no diffusion Worker runs here.
	EngineGenerationsInFlight *int64
	// PanelDuties is nil unless the audit capability is on.
	PanelDuties *PanelDutiesState
	// ProfileTokenizers is one row per configured text profile of a local
	// model service: whether its committed outputs are built from its
	// tokenizer vocabulary, and if not, why.
	ProfileTokenizers []ProfileTokenizerRow
	// VocabularyUnknownIDFallbacks counts outputs built from the engine's
	// per-token bytes because a committed id was not in the loaded
	// vocabulary; nil without a local model service.
	VocabularyUnknownIDFallbacks *uint64
	// TokenizerWarmupRefusals counts Worker handraises and acceptances held
	// back while a profile's first tokenizer load ran; nil without a local
	// model service.
	TokenizerWarmupRefusals *uint64
	// SequenceWaitsGivenUp counts the messages given up while they waited for an account
	// sequence; nil unless tx.shared_sequences is set.
	SequenceWaitsGivenUp *uint64
}

// ProfileTokenizerRow is one profile's tokenizer vocabulary state: State is
// one of States (modelservice.TokenizerState values), ok when committed
// outputs are built from the vocabulary.
type ProfileTokenizerRow struct {
	ModelID, ProfileVersion string
	State                   string
	States                  []string
	LoadSeconds             float64
}

// PanelDutiesState is the audit capability's open panel duties against
// verifier.audit.max_open_panel_duties, and how many panel hand-raises were
// held back at that limit since the process started.
type PanelDutiesState struct {
	Open, Max         int
	SkippedHandraises uint64
}

// AnchorAdmissionState is the ADR-0040 admission gate: whether the anchor
// sidecar's signal, read at scrape, admits new audit obligations, and how
// many offers the gate has refused since the process started.
type AnchorAdmissionState struct {
	Accepting     bool
	RefusedOffers uint64
	// Limited is set while the sidecar publishes audit slots; Slots,
	// Reserved and Free are then reported.
	Limited               bool
	Slots, Reserved, Free int
}

// IntakeGateState is the operator's intake gate: whether its signal, read at
// scrape, lets new orders in, and how often it closed or opened since the
// process started.
type IntakeGateState struct {
	Accepting bool
	Changes   uint64
}

// ChainNodesState is the configured chain nodes in order (the first is the
// preferred one) and how often the one in use changed since the process
// started.
type ChainNodesState struct {
	Nodes   []ChainNodeRow
	Changes uint64
	Failed  uint64 // changes tried and given up
}

// ChainNodeRow is one chain node as last polled.
type ChainNodeRow struct {
	InUse, Answered bool
	Height          uint64
}

// DispatchAnswerRow counts retained tickets one Builder sent this node by
// how they were answered (S4 Q16); side is "builder" for a CD §5.1 2a
// Builder-side reject, which does not count toward this node's reject rate.
type DispatchAnswerRow struct {
	Builder, Answer string
	BuilderSide     bool
	Count           uint64
}

// TaskQueueRow is one active task queue row, as cortexctl task list shows it.
type TaskQueueRow struct {
	Role, Status string
	AutoHalted   bool
}

// NodeStateSource reads the current NodeState.
type NodeStateSource func(context.Context) (NodeState, error)

// scrapeTimeout bounds one read of the node state. The task queue read takes
// the task runner lock, so a slow store must not hold a scrape open.
const scrapeTimeout = 5 * time.Second

var (
	buildInfoDesc       = prometheus.NewDesc("cortex_build_info", "Version of the running cortexd binary; always 1.", []string{"version"}, nil)
	chainCursorDesc     = prometheus.NewDesc("cortex_chain_cursor_height", "Last chain height whose Keeper events this node has consumed.", nil, nil)
	chainTipDesc        = prometheus.NewDesc("cortex_chain_tip_height", "Latest chain height this node has observed.", nil, nil)
	chainLagDesc        = prometheus.NewDesc("cortex_chain_sync_lag_blocks", "Blocks between the chain tip and the event cursor; 0 when the cursor is at or above the tip.", nil, nil)
	readyDesc           = prometheus.NewDesc("cortex_ready", "1 when /readyz answers ready, 0 otherwise.", nil, nil)
	dependencyReadyDesc = prometheus.NewDesc("cortex_dependency_ready", "Readiness of each dependency /readyz gates on.", []string{"dependency"}, nil)
	taskQueueRowsDesc   = prometheus.NewDesc("cortex_task_queue_rows", "Active task queue rows by role and status.", []string{"role", "status"}, nil)
	autoHaltedDesc      = prometheus.NewDesc("cortex_task_queue_auto_halted", "Active task queue rows the scheduler has deliberately halted, by role.", []string{"role"}, nil)
	dispatchAnswersDesc = prometheus.NewDesc("cortex_dispatch_answers", "Retained dispatch tickets by Builder and answer; side=builder rejects are the Builder's (CD §5.1 2a).", []string{"builder", "answer", "side"}, nil)
	anchorAcceptingDesc = prometheus.NewDesc("cortex_anchor_admission_accepting", "1 when the anchor sidecar's admission signal admits new audit obligations, 0 while the gate is closed; absent when no gate is configured.", nil, nil)
	anchorRefusedDesc   = prometheus.NewDesc("cortex_anchor_admission_refused_offers_total", "Dispatch offers refused NO_CAPACITY because the anchor admission gate was closed, since process start.", nil, nil)
	anchorSlotsDesc     = prometheus.NewDesc("cortex_anchor_admission_slots", "Audit slots the anchor sidecar grants this node beyond the tasks it already accounts for; absent while the sidecar publishes none.", nil, nil)
	anchorReservedDesc  = prometheus.NewDesc("cortex_anchor_admission_reserved_slots", "Audit slots held by accepted tickets the sidecar does not account for yet.", nil, nil)
	anchorFreeDesc      = prometheus.NewDesc("cortex_anchor_admission_free_slots", "Audit slots not held: what the node may still accept under a Profile requiring WORKER_ANCHOR_OPENING.", nil, nil)
	intakeAcceptingDesc = prometheus.NewDesc("cortex_intake_gate_accepting", "1 when the operator's intake signal lets this node take new orders, 0 while the node drains; absent when no gate is configured.", nil, nil)
	intakeChangesDesc   = prometheus.NewDesc("cortex_intake_gate_changes_total", "Times the intake gate closed or opened, since process start.", nil, nil)
	chainNodeInUseDesc  = prometheus.NewDesc("cortex_chain_node_in_use", "1 for the configured chain node this process reads from and submits to; node 0 is the preferred one. Absent without node.backups.", []string{"node"}, nil)
	chainNodeUpDesc     = prometheus.NewDesc("cortex_chain_node_up", "1 when the chain node answered the last poll.", []string{"node"}, nil)
	chainNodeHeightDesc = prometheus.NewDesc("cortex_chain_node_height", "Last height read from the chain node.", []string{"node"}, nil)
	chainNodeFailedDesc = prometheus.NewDesc("cortex_chain_node_failed_changes_total", "Changes of the chain node that were tried and given up, since process start.", nil, nil)
	chainNodeMovesDesc  = prometheus.NewDesc("cortex_chain_node_changes_total", "Times the chain node in use changed, since process start.", nil, nil)
	engineInFlightDesc  = prometheus.NewDesc("cortex_diffusion_engine_generations_in_flight", "Generation requests of network orders this node has out to its diffusion engine now; absent when no diffusion Worker runs here.", nil, nil)
	scrapeErrorDesc     = prometheus.NewDesc("cortex_node_state_scrape_error", "The node state could not be read.", nil, nil)
	panelOpenDesc       = prometheus.NewDesc("cortex_panel_open_duties", "Open panel duties: assigned rounds not committed yet plus hand-raised rounds not drawn yet; absent when the audit capability is off.", nil, nil)
	panelMaxDesc        = prometheus.NewDesc("cortex_panel_max_open_duties", "verifier.audit.max_open_panel_duties in effect.", nil, nil)
	sequenceGaveUpDesc  = prometheus.NewDesc("cortex_tx_sequence_waits_given_up_total", "Messages given up while they waited for an account sequence, since process start.", nil, nil)
	panelSkippedDesc    = prometheus.NewDesc("cortex_panel_handraises_held_back_total", "Panel rounds whose hand-raise was held back because the open panel duties were at capacity, since process start.", nil, nil)
	tokenizerStateDesc  = prometheus.NewDesc("cortex_profile_tokenizer_state", "1 for the current tokenizer vocabulary state of each configured text profile, 0 for the others; any state but ok means its committed outputs are built from the engine's per-token bytes.", []string{"model_id", "profile_version", "state"}, nil)
	tokenizerLoadDesc   = prometheus.NewDesc("cortex_profile_tokenizer_load_seconds", "Duration of the latest tokenizer vocabulary load of each configured text profile (fetch, hash, parse); absent before the first load ends.", []string{"model_id", "profile_version"}, nil)
	warmupRefusalsDesc  = prometheus.NewDesc("cortex_profile_tokenizer_warmup_refusals_total", "Worker handraises and order acceptances refused because the profile's tokenizer vocabulary was on its first load, since process start.", nil, nil)
	unknownIDDesc       = prometheus.NewDesc("cortex_vocabulary_unknown_id_fallbacks_total", "Chat outputs built from the engine's per-token bytes because a committed token id was not in the profile's loaded vocabulary, since process start.", nil, nil)
)

// NewMetricsHandler serves the node state together with the standard Go runtime
// and process collectors in the Prometheus exposition format. When the state
// cannot be read the scrape fails with 500 instead of reporting zeros, so a
// broken exporter cannot pass for an idle, caught-up node.
func NewMetricsHandler(source NodeStateSource) http.Handler {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		nodeCollector{source: source},
	)
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{ErrorHandling: promhttp.HTTPErrorOnError})
}

type nodeCollector struct {
	source NodeStateSource
}

func (c nodeCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{buildInfoDesc, chainCursorDesc, chainTipDesc, chainLagDesc, readyDesc, dependencyReadyDesc, taskQueueRowsDesc, autoHaltedDesc, dispatchAnswersDesc, anchorAcceptingDesc, anchorRefusedDesc, anchorSlotsDesc, anchorReservedDesc, anchorFreeDesc, intakeAcceptingDesc, intakeChangesDesc, chainNodeInUseDesc, chainNodeUpDesc, chainNodeHeightDesc, chainNodeMovesDesc, chainNodeFailedDesc, engineInFlightDesc, scrapeErrorDesc, panelOpenDesc, panelMaxDesc, panelSkippedDesc, sequenceGaveUpDesc, tokenizerStateDesc, tokenizerLoadDesc, unknownIDDesc, warmupRefusalsDesc} {
		ch <- desc
	}
}

func (c nodeCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
	defer cancel()
	state, err := c.source(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(scrapeErrorDesc, err)
		return
	}
	gauge := func(desc *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, labels...)
	}
	gauge(buildInfoDesc, 1, state.Version)
	gauge(chainCursorDesc, float64(state.ChainCursorHeight))
	gauge(chainTipDesc, float64(state.ChainTipHeight))
	gauge(chainLagDesc, float64(state.ChainLagBlocks))
	gauge(readyDesc, boolGauge(state.Ready))
	for name, ready := range state.Dependencies {
		gauge(dependencyReadyDesc, boolGauge(ready), name)
	}

	rows := map[[2]string]int{}
	halted := map[string]int{}
	for _, row := range state.TaskQueue {
		rows[[2]string{row.Role, row.Status}]++
		if row.AutoHalted {
			halted[row.Role]++
		}
	}
	for key, count := range rows {
		gauge(taskQueueRowsDesc, float64(count), key[0], key[1])
	}
	for role, count := range halted {
		gauge(autoHaltedDesc, float64(count), role)
	}
	for _, a := range state.DispatchAnswers {
		side := "node"
		if a.BuilderSide {
			side = "builder"
		}
		gauge(dispatchAnswersDesc, float64(a.Count), a.Builder, a.Answer, side)
	}
	if a := state.AnchorAdmission; a != nil {
		gauge(anchorAcceptingDesc, boolGauge(a.Accepting))
		ch <- prometheus.MustNewConstMetric(anchorRefusedDesc, prometheus.CounterValue, float64(a.RefusedOffers))
		if a.Limited {
			gauge(anchorSlotsDesc, float64(a.Slots))
			gauge(anchorReservedDesc, float64(a.Reserved))
			gauge(anchorFreeDesc, float64(a.Free))
		}
	}
	if c := state.ChainNodes; c != nil {
		for i, n := range c.Nodes {
			id := strconv.Itoa(i)
			gauge(chainNodeInUseDesc, boolGauge(n.InUse), id)
			gauge(chainNodeUpDesc, boolGauge(n.Answered), id)
			gauge(chainNodeHeightDesc, float64(n.Height), id)
		}
		ch <- prometheus.MustNewConstMetric(chainNodeMovesDesc, prometheus.CounterValue, float64(c.Changes))
		ch <- prometheus.MustNewConstMetric(chainNodeFailedDesc, prometheus.CounterValue, float64(c.Failed))
	}
	if g := state.IntakeGate; g != nil {
		gauge(intakeAcceptingDesc, boolGauge(g.Accepting))
		ch <- prometheus.MustNewConstMetric(intakeChangesDesc, prometheus.CounterValue, float64(g.Changes))
	}
	if n := state.EngineGenerationsInFlight; n != nil {
		gauge(engineInFlightDesc, float64(*n))
	}
	if n := state.SequenceWaitsGivenUp; n != nil {
		ch <- prometheus.MustNewConstMetric(sequenceGaveUpDesc, prometheus.CounterValue, float64(*n))
	}
	if p := state.PanelDuties; p != nil {
		gauge(panelOpenDesc, float64(p.Open))
		gauge(panelMaxDesc, float64(p.Max))
		ch <- prometheus.MustNewConstMetric(panelSkippedDesc, prometheus.CounterValue, float64(p.SkippedHandraises))
	}
	for _, row := range state.ProfileTokenizers {
		for _, s := range row.States {
			gauge(tokenizerStateDesc, boolGauge(s == row.State), row.ModelID, row.ProfileVersion, s)
		}
		if row.LoadSeconds > 0 {
			gauge(tokenizerLoadDesc, row.LoadSeconds, row.ModelID, row.ProfileVersion)
		}
	}
	if n := state.VocabularyUnknownIDFallbacks; n != nil {
		ch <- prometheus.MustNewConstMetric(unknownIDDesc, prometheus.CounterValue, float64(*n))
	}
	if n := state.TokenizerWarmupRefusals; n != nil {
		ch <- prometheus.MustNewConstMetric(warmupRefusalsDesc, prometheus.CounterValue, float64(*n))
	}
}

func boolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}
