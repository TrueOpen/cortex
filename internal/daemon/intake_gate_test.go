package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
)

// intakeAt is the instant every intake gate test reads the signal at.
var intakeAt = time.Unix(1_800_000_000, 0)

func newTestIntakeGate(t *testing.T, body string, now *time.Time) (*IntakeGate, string, *bytes.Buffer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "intake.json")
	if body != admissionAbsent {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logs := &bytes.Buffer{}
	clock := func() time.Time {
		if now != nil {
			return *now
		}
		return intakeAt
	}
	g := NewIntakeGate(config.IntakeGateConfig{File: path}, clock, slog.New(slog.NewTextHandler(logs, nil)))
	if g == nil {
		t.Fatal("a configured file must build a gate")
	}
	return g, path, logs
}

func TestIntakeGateReadsTheSignal(t *testing.T) {
	for _, c := range []struct {
		name, body, refuse string // refuse "" admits
	}{
		{"accept", fmt.Sprintf(`{"accept":true,"reason":"idle 120s","updated":%d}`, intakeAt.Unix()-2), ""},
		{"accept with fields the gate does not know", fmt.Sprintf(`{"accept":true,"updated":%d.5,"signals":{"vllm":{"running":0}}}`, intakeAt.Unix()-2), ""},
		{"no", fmt.Sprintf(`{"accept":false,"reason":"image: busy","updated":%d}`, intakeAt.Unix()-2), "image: busy"},
		{"no without a reason", fmt.Sprintf(`{"accept":false,"updated":%d}`, intakeAt.Unix()-2), "no reason given"},
		{"missing", admissionAbsent, "unreadable"},
		{"stale", fmt.Sprintf(`{"accept":true,"updated":%d}`, intakeAt.Unix()-16), "16s old"},
		{"at the age limit", fmt.Sprintf(`{"accept":true,"updated":%d}`, intakeAt.Unix()-15), ""},
		{"from the future", fmt.Sprintf(`{"accept":true,"updated":%d}`, intakeAt.Unix()+600), "old"},
		{"no timestamp", `{"accept":true}`, "old"},
		{"malformed", `{"accept":tru`, "malformed"},
		{"empty file", ``, "malformed"},
		{"no accept field", fmt.Sprintf(`{"updated":%d}`, intakeAt.Unix()), "malformed"},
		{"accept of the wrong type", fmt.Sprintf(`{"accept":"yes","updated":%d}`, intakeAt.Unix()), "malformed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, _, _ := newTestIntakeGate(t, c.body, nil)
			err := g.Refusal()
			switch {
			case c.refuse == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.refuse != "" && (err == nil || !strings.Contains(err.Error(), c.refuse)):
				t.Fatalf("err = %v, want a refusal naming %q", err, c.refuse)
			}
			if g.Draining() != (c.refuse != "") {
				t.Fatalf("Draining() = %v, want %v", g.Draining(), c.refuse != "")
			}
			status, ok := g.Status()
			if !ok || status.Accepting != (c.refuse == "") {
				t.Fatalf("Status() = %+v, %v", status, ok)
			}
		})
	}
}

// The unconfigured gate is nil, and a nil gate never drains: a node without
// the setting behaves as it did before the setting existed.
func TestIntakeGateUnconfiguredNeverDrains(t *testing.T) {
	for _, file := range []string{"", "   "} {
		if g := NewIntakeGate(config.IntakeGateConfig{File: file}, nil, nil); g != nil {
			t.Fatalf("file %q built a gate", file)
		}
	}
	var g *IntakeGate
	if g.Draining() || g.Refusal() != nil {
		t.Fatal("the nil gate drains")
	}
	if _, ok := g.Status(); ok {
		t.Fatal("the nil gate reports a status")
	}
	rt := &Runtime{}
	if rt.IntakeGate() != nil {
		t.Fatal("a Runtime without dispatch.intake_gate.file has a gate")
	}
	if node, profiles := rt.HandraiseLocal().Draining(); node || len(profiles) != 0 {
		t.Fatalf("Draining() = %v, %v without a gate", node, profiles)
	}
}

// The Runtime's drain flag is the gate, read at every call: the signal
// changing takes effect without a restart, in both directions.
func TestRuntimeDrainsByTheIntakeGateWithoutRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intake.json")
	write := func(accept bool) {
		t.Helper()
		body := fmt.Sprintf(`{"accept":%v,"reason":"test","updated":%d}`, accept, time.Now().Unix())
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rt := &Runtime{}
	rt.cfg.Dispatch.IntakeGate.File = path
	local := rt.HandraiseLocal()
	drains := func() bool { node, profiles := local.Draining(); return node && len(profiles) == 0 }

	if !drains() {
		t.Fatal("a missing signal must drain: a probe that is not running cannot say the engine is free")
	}
	write(true)
	if node, _ := local.Draining(); node {
		t.Fatal("accept: the node still drains")
	}
	write(false)
	if !drains() {
		t.Fatal("no: the node does not drain")
	}
	write(true)
	if node, _ := local.Draining(); node {
		t.Fatal("accept again: the node still drains")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// The last parsed signal is fresh, so one unreadable read is ridden out.
	if node, _ := local.Draining(); node {
		t.Fatal("one unreadable read inside max_age closed the gate")
	}
	// The drain flag is not the workload's readiness: that is untouched.
	if local.WorkloadReady(context.Background()) {
		t.Fatal("test Runtime reports ready")
	}
	status, ok := rt.IntakeGate().Status()
	if !ok || !status.Accepting || status.Changes != 3 {
		t.Fatalf("Status() = %+v, %v; want accepting after 3 changes", status, ok)
	}
}

// A torn or missing read keeps the last parsed verdict only while that signal
// is itself inside max_age; then the gate closes, whatever it said.
func TestIntakeGateRidesOutUnreadableReadsOnlyInsideMaxAge(t *testing.T) {
	now := intakeAt
	g, path, logs := newTestIntakeGate(t, fmt.Sprintf(`{"accept":true,"updated":%d}`, intakeAt.Unix()), &now)
	if err := g.Refusal(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"acc`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = intakeAt.Add(10 * time.Second)
	if err := g.Refusal(); err != nil {
		t.Fatalf("a torn read 10s after a good accept refused: %v", err)
	}
	now = intakeAt.Add(16 * time.Second)
	if err := g.Refusal(); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("err = %v, want the gate closed once the last good signal is stale", err)
	}
	// The same for a last signal that said no: it must not turn into a yes.
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"accept":false,"reason":"busy","updated":%d}`, now.Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.Refusal(); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("err = %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := g.Refusal(); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("err = %v, want the last verdict kept", err)
	}
	now = now.Add(time.Hour)
	if err := g.Refusal(); err == nil {
		t.Fatal("an hour-old no with the file gone admitted")
	}
	if n := strings.Count(logs.String(), "intake gate closed"); n < 1 {
		t.Fatalf("the closing was not logged:\n%s", logs.String())
	}
}

// Closing and opening are each logged once, and a gate that stays closed
// repeats its line only every intakeGateLogEvery.
func TestIntakeGateLogsTransitions(t *testing.T) {
	now := intakeAt
	g, path, logs := newTestIntakeGate(t, admissionAbsent, &now)
	write := func(accept bool) {
		t.Helper()
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"accept":%v,"reason":"r","updated":%d}`, accept, now.Unix())), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	count := func(s string) int { return strings.Count(logs.String(), s) }
	for range 5 {
		g.Refusal()
	}
	if count("intake gate closed") != 1 {
		t.Fatalf("closed logged %d times, want 1:\n%s", count("intake gate closed"), logs.String())
	}
	write(true)
	g.Refusal()
	g.Refusal()
	if count("intake gate open") != 1 {
		t.Fatalf("open logged %d times, want 1", count("intake gate open"))
	}
	write(false)
	g.Refusal()
	now = now.Add(intakeGateLogEvery + time.Second)
	write(false)
	g.Refusal()
	if count("intake gate closed") != 3 {
		t.Fatalf("closed logged %d times, want 3 (first, again, and the reminder)", count("intake gate closed"))
	}
	// Status does not log.
	before := logs.Len()
	g.Status()
	if logs.Len() != before {
		t.Fatal("Status logged")
	}
}

// A draining node withdraws with a handraise a Builder accepts: its Profiles
// and no free slot. (A handraise without Profiles is refused as malformed,
// and the Builder would go on offering against the last one until its TTL,
// every offer a NO_CAPACITY reject counted against the node.) It is followed
// once by its short-lived copy and not re-signed at the heartbeat, and the
// node reopens at once when the drain ends.
func TestStandingHandraiseDrainWithdrawalKeepsProfilesWithNoFreeSlot(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	offered := x.a.handraises()[0]
	if len(offered.GetProfiles()) != 3 || offered.GetFreeSlotCount() == 0 {
		t.Fatalf("the open handraise: %v", offered)
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	x.step(1100*time.Millisecond, 102) // past the Builder gap
	hs := x.a.handraises()
	if len(hs) != 2 {
		t.Fatalf("handraises to A = %d, want the open one and the withdrawal", len(hs))
	}
	w := hs[1]
	if w.GetFreeSlotCount() != 0 || len(w.GetProfiles()) != 3 || w.GetIssuedHeight() != 102 || w.GetServiceAuthorizationNonce() != 7 {
		t.Fatalf("drain withdrawal: %v", w)
	}
	for i, p := range w.GetProfiles() {
		if !bytes.Equal(p.GetModelId(), offered.GetProfiles()[i].GetModelId()) || p.GetProfileVersion() != offered.GetProfiles()[i].GetProfileVersion() {
			t.Fatalf("profile %d of the withdrawal differs from the offer", i)
		}
	}
	if cur, ok := x.h.Current(hrBuilderA); !ok || !cur.Withdrawn {
		t.Fatalf("the node's record of the handraise must say withdrawn: %+v", cur)
	}
	if len(x.b.handraises()) != 2 {
		t.Fatal("every Builder is withdrawn from")
	}
	x.step(10*time.Second, 106)
	x.step(10*time.Second, 110)
	x.step(10*time.Second, 114)
	if len(x.a.handraises()) != 3 {
		t.Fatalf("handraises to A = %d: while draining only the short-lived copy follows the withdrawal, nothing is re-signed at the heartbeat", len(x.a.handraises()))
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = false })
	x.step(100*time.Millisecond, 115)
	if r := x.a.handraises()[3]; len(r.GetProfiles()) != 3 || r.GetFreeSlotCount() == 0 || r.GetIssuedHeight() != 115 {
		t.Fatalf("reopen: %v", r)
	}
}

// The drain withdrawal keeps the full TTL, so a Builder takes it whatever its
// chain view. Its copy follows min_change_interval later with an
// expiry_height drainLapse ahead: a Builder drops a handraise past its
// expiry_height at its next root, and with it stops counting the node as one
// an order can reach, instead of a whole TTL later. The copy is the same
// offer, it is sent once to every Builder, and the node still reopens at once.
func TestStandingHandraiseDrainWithdrawalIsFollowedByAShortLivedCopy(t *testing.T) {
	x := newHRHarness(t, nil) // 2 s blocks, min_change_interval 2 s, TTL 30 s
	x.warm()
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	x.step(1100*time.Millisecond, 102) // past the Builder gap
	w := x.a.handraises()[1]
	if life := w.GetExpiryHeight() - w.GetIssuedHeight(); life < 10 {
		t.Fatalf("the withdrawal lives %d blocks, want the full TTL", life)
	}
	x.step(time.Second, 102)
	if len(x.a.handraises()) != 2 {
		t.Fatal("the copy went out inside min_change_interval: a Builder refuses a handraise re-signed that fast")
	}
	if cur, _ := x.h.Current(hrBuilderA); cur.LapseOf != 0 {
		t.Fatalf("the withdrawal is not the copy: %+v", cur)
	}
	x.step(time.Second, 103)
	hs := x.a.handraises()
	if len(hs) != 3 || len(x.b.handraises()) != 3 {
		t.Fatalf("handraises = %d to A, %d to B; want the copy to both", len(hs), len(x.b.handraises()))
	}
	c := hs[2]
	if c.GetFreeSlotCount() != 0 || len(c.GetProfiles()) != len(w.GetProfiles()) || c.GetIssuedHeight() != 103 {
		t.Fatalf("the copy offers something else than the withdrawal: %v", c)
	}
	if life := c.GetExpiryHeight() - c.GetIssuedHeight(); life < 1 || life > 2 {
		t.Fatalf("the copy lives %d blocks, want drainLapse (%v) in blocks of about 2 s", life, drainLapse)
	}
	cur, ok := x.h.Current(hrBuilderA)
	if !ok || !cur.Withdrawn || cur.LapseOf != w.GetExpiryHeight() || cur.ExpiryHeight != c.GetExpiryHeight() {
		t.Fatalf("the node's record of the copy: %+v", cur)
	}
	if cur.validUntil() != w.GetExpiryHeight() {
		t.Fatalf("offers are judged against height %d, want the withdrawal's expiry %d: a Builder that refused the copy still holds the withdrawal", cur.validUntil(), w.GetExpiryHeight())
	}
	x.step(2*time.Second, 104)
	x.step(2*time.Second, 105)
	x.step(10*time.Second, 110)
	if len(x.a.handraises()) != 3 {
		t.Fatal("the copy is sent once")
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = false })
	x.step(100*time.Millisecond, 110)
	if r := x.a.handraises()[3]; r.GetFreeSlotCount() == 0 || len(r.GetProfiles()) != 3 || r.GetExpiryHeight()-r.GetIssuedHeight() < 10 {
		t.Fatalf("reopen after the copy: %v", r)
	}
	if cur, _ := x.h.Current(hrBuilderA); cur.Withdrawn || cur.LapseOf != 0 || cur.validUntil() != cur.ExpiryHeight {
		t.Fatalf("the node's record after reopening: %+v", cur)
	}
}

// A drain that ends before the copy is due sends none: the node reopens with
// a full handraise. A withdrawal that may not have reached the Builder's
// outbox is sent again with the full TTL first, and its copy only after it.
func TestStandingHandraiseDrainCopyWaitsForTheWithdrawal(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	x.step(1100*time.Millisecond, 102) // past the Builder gap
	x.local.with(func(l *fakeHandraiseLocal) { l.drain = false })
	x.step(time.Second, 102)
	hs := x.a.handraises()
	if len(hs) != 3 || hs[2].GetFreeSlotCount() == 0 || hs[2].GetExpiryHeight()-hs[2].GetIssuedHeight() < 10 {
		t.Fatalf("a drain that ended at once must reopen with a full handraise: %v", hs)
	}

	y := newHRHarness(t, nil)
	y.warm()
	y.local.with(func(l *fakeHandraiseLocal) { l.drain = true })
	y.a.setFail(errors.New("outbox full"))
	if err := y.try(1100*time.Millisecond, 102); err == nil { // past the Builder gap
		t.Fatal("the failed enqueue must be reported")
	}
	y.a.setFail(nil)
	y.step(3*time.Second, 103)
	hs = y.a.handraises()
	if len(hs) != 2 || hs[1].GetFreeSlotCount() != 0 || hs[1].GetExpiryHeight()-hs[1].GetIssuedHeight() < 10 {
		t.Fatalf("the withdrawal that was not enqueued must go out again with the full TTL before any copy: %v", hs)
	}
	y.step(2*time.Second, 104)
	hs = y.a.handraises()
	if len(hs) != 3 || hs[2].GetExpiryHeight()-hs[2].GetIssuedHeight() > 2 {
		t.Fatalf("the copy follows the withdrawal that was enqueued: %v", hs)
	}
}

// A stop that is not the drain still withdraws with the plain handraise, and
// a drain on a node none of whose offered Profiles is still eligible does too.
func TestDrainWithdrawalOnlyForTheDrain(t *testing.T) {
	a := HandraiseProfile{ModelID: [32]byte{1}, Version: 1}
	b := HandraiseProfile{ModelID: [32]byte{2}, Version: 1}
	last := handraiseState{Member: memberRef{Operator: "op", Slot: 3}, AuthNonce: 7, Profiles: []HandraiseProfile{a, b}, FreeSlots: 4}
	if _, ok := (gateResult{why: "service key rotation pending", factual: true}).drainWithdrawal(last); ok {
		t.Fatal("a stop other than the drain got the drain withdrawal")
	}
	st, ok := (gateResult{drainProfiles: []HandraiseProfile{b}}).drainWithdrawal(last)
	if !ok || st.FreeSlots != 0 || st.Member != last.Member || st.AuthNonce != 7 || len(st.Profiles) != 1 || st.Profiles[0] != b {
		t.Fatalf("drain withdrawal = %+v, %v; want only the Profile still eligible, no free slot", st, ok)
	}
	if _, ok := (gateResult{drainProfiles: []HandraiseProfile{{ModelID: [32]byte{9}, Version: 1}}}).drainWithdrawal(last); ok {
		t.Fatal("no offered Profile is eligible: the plain withdrawal must be sent")
	}
}
