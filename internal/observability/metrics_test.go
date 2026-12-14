package observability

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrape(t *testing.T, source NodeStateSource) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	NewMetricsHandler(source).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Code, rec.Body.String()
}

func TestMetricsReportNodeStateReadAtScrape(t *testing.T) {
	state := NodeState{
		Version:           "v1.2.3",
		ChainCursorHeight: 90,
		ChainTipHeight:    100,
		ChainLagBlocks:    10,
		Ready:             false,
		Dependencies:      map[string]bool{"chain": true, DependencyWorkload: false},
		TaskQueue: []TaskQueueRow{
			{Role: "WORKER", Status: "PENDING"},
			{Role: "WORKER", Status: "PENDING"},
			{Role: "VERIFIER", Status: "FAILED", AutoHalted: true},
		},
	}
	code, body := scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	if code != http.StatusOK {
		t.Fatalf("/metrics code = %d, want 200; body:\n%s", code, body)
	}
	for _, want := range []string{
		`cortex_build_info{version="v1.2.3"} 1`,
		"cortex_chain_cursor_height 90",
		"cortex_chain_tip_height 100",
		"cortex_chain_sync_lag_blocks 10",
		"cortex_ready 0",
		`cortex_dependency_ready{dependency="chain"} 1`,
		`cortex_dependency_ready{dependency="workload"} 0`,
		`cortex_task_queue_rows{role="WORKER",status="PENDING"} 2`,
		`cortex_task_queue_rows{role="VERIFIER",status="FAILED"} 1`,
		`cortex_task_queue_auto_halted{role="VERIFIER"} 1`,
		// The standard runtime collectors come with the library.
		"go_goroutines ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q; body:\n%s", want, body)
		}
	}
}

// Every scrape reads the source again: a gauge must never be a value cached
// from an earlier pass.
func TestMetricsReadTheSourceOnEveryScrape(t *testing.T) {
	height := uint64(1)
	source := func(context.Context) (NodeState, error) {
		return NodeState{ChainTipHeight: height}, nil
	}
	handler := NewMetricsHandler(source)
	for _, want := range []string{"cortex_chain_tip_height 1", "cortex_chain_tip_height 2"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("/metrics missing %q; body:\n%s", want, rec.Body.String())
		}
		height++
	}
}

// A state that cannot be read fails the scrape instead of reporting zeros, so a
// broken exporter cannot pass for an idle, caught-up node.
func TestMetricsFailTheScrapeWhenStateIsUnreadable(t *testing.T) {
	code, body := scrape(t, func(context.Context) (NodeState, error) {
		return NodeState{}, errors.New("store closed")
	})
	if code != http.StatusInternalServerError {
		t.Fatalf("/metrics code = %d, want 500; body:\n%s", code, body)
	}
	if strings.Contains(body, "cortex_chain_tip_height 0") {
		t.Fatalf("/metrics reported a zero height for an unreadable state:\n%s", body)
	}
}

func TestMetricsReportDispatchAnswers(t *testing.T) {
	state := NodeState{DispatchAnswers: []DispatchAnswerRow{
		{Builder: "b1", Answer: "accept", Count: 3},
		{Builder: "b1", Answer: "reject", BuilderSide: true, Count: 1},
	}}
	_, body := scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	for _, want := range []string{
		`cortex_dispatch_answers{answer="accept",builder="b1",side="node"} 3`,
		`cortex_dispatch_answers{answer="reject",builder="b1",side="builder"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
}

func TestMetricsReportAnchorAdmissionOnlyWhenConfigured(t *testing.T) {
	_, body := scrape(t, func(context.Context) (NodeState, error) { return NodeState{}, nil })
	if strings.Contains(body, "cortex_anchor_admission") {
		t.Fatalf("an unconfigured gate is reported:\n%s", body)
	}
	state := NodeState{AnchorAdmission: &AnchorAdmissionState{Accepting: false, RefusedOffers: 7}}
	_, body = scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	for _, want := range []string{
		"cortex_anchor_admission_accepting 0",
		"cortex_anchor_admission_refused_offers_total 7",
		"# TYPE cortex_anchor_admission_refused_offers_total counter",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
}

func TestMetricsReportAnchorAdmissionSlotsOnlyUnderASlotSignal(t *testing.T) {
	state := NodeState{AnchorAdmission: &AnchorAdmissionState{Accepting: true}}
	_, body := scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	if strings.Contains(body, "cortex_anchor_admission_slots") || strings.Contains(body, "cortex_anchor_admission_reserved_slots") {
		t.Fatalf("slot series under a boolean signal:\n%s", body)
	}
	state.AnchorAdmission = &AnchorAdmissionState{Accepting: true, Limited: true, Slots: 4, Reserved: 3, Free: 1}
	_, body = scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	for _, want := range []string{
		"cortex_anchor_admission_slots 4",
		"cortex_anchor_admission_reserved_slots 3",
		"cortex_anchor_admission_free_slots 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
}

// Each configured text profile's tokenizer state is one series per state,
// 1 on the current one, with the load time and the unknown-id fallback count.
func TestMetricsReportProfileTokenizers(t *testing.T) {
	states := []string{"pending", "loading", "ok", "missing", "hash_mismatch"}
	fallbacks := uint64(3)
	state := NodeState{
		ProfileTokenizers: []ProfileTokenizerRow{
			{ModelID: "aa", ProfileVersion: "1", State: "ok", States: states, LoadSeconds: 0.25},
			{ModelID: "bb", ProfileVersion: "2", State: "missing", States: states},
		},
		VocabularyUnknownIDFallbacks: &fallbacks,
	}
	code, body := scrape(t, func(context.Context) (NodeState, error) { return state, nil })
	if code != http.StatusOK {
		t.Fatalf("/metrics code = %d; body:\n%s", code, body)
	}
	for _, want := range []string{
		`cortex_profile_tokenizer_state{model_id="aa",profile_version="1",state="ok"} 1`,
		`cortex_profile_tokenizer_state{model_id="aa",profile_version="1",state="missing"} 0`,
		`cortex_profile_tokenizer_state{model_id="bb",profile_version="2",state="missing"} 1`,
		`cortex_profile_tokenizer_state{model_id="bb",profile_version="2",state="ok"} 0`,
		`cortex_profile_tokenizer_load_seconds{model_id="aa",profile_version="1"} 0.25`,
		"cortex_vocabulary_unknown_id_fallbacks_total 3",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q; body:\n%s", want, body)
		}
	}
	if strings.Contains(body, `cortex_profile_tokenizer_load_seconds{model_id="bb"`) {
		t.Errorf("a profile with no finished load reported a load time; body:\n%s", body)
	}
}
