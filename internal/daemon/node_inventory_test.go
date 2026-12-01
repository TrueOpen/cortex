package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/inventory"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

const inventoryOperator = "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"

type fakeCollector struct {
	host  inventory.Host
	err   error
	calls int
}

func (c *fakeCollector) Collect(context.Context) (inventory.Host, error) {
	c.calls++
	return c.host, c.err
}

type inventoryCall struct {
	endpoint string
	report   *nexusv1.NodeInventoryReportV1
}

type fakeInventoryClient struct {
	calls  []inventoryCall
	answer func(endpoint string, report *nexusv1.NodeInventoryReportV1) error
}

func (c *fakeInventoryClient) ReportNodeInventory(_ context.Context, endpoint string, report *nexusv1.NodeInventoryReportV1, _ codec.Hash) (builderclient.NodeInventoryAck, error) {
	c.calls = append(c.calls, inventoryCall{endpoint: endpoint, report: report})
	if c.answer != nil {
		if err := c.answer(endpoint, report); err != nil {
			return builderclient.NodeInventoryAck{}, err
		}
	}
	return builderclient.NodeInventoryAck{StoredSequence: report.GetReportSequence()}, nil
}

type inventoryRig struct {
	collector *fakeCollector
	client    *fakeInventoryClient
	height    uint64
	nonce     uint64
	clock     time.Time
	signed    int
	reporter  *NodeInventoryReporter
}

func oneGPU(memory uint64) inventory.Host {
	return inventory.Host{DriverVersion: "615.71.10", CUDAVersion: "13.4", GPUs: []inventory.GPU{{
		Index: 0, ProductName: "NVIDIA RTX PRO 6000 Blackwell Server Edition", MemoryTotalMiB: memory,
		UUID: "GPU-11111111-2222-3333-4444-555555555555",
	}}}
}

func newInventoryRig(t *testing.T) *inventoryRig {
	t.Helper()
	g := &inventoryRig{collector: &fakeCollector{host: oneGPU(97887)}, client: &fakeInventoryClient{}, height: 1000, nonce: 3,
		clock: time.UnixMilli(1_764_547_200_000)}
	r, err := NewNodeInventoryReporter(NodeInventoryConfig{
		ChainID: "trueopen-test-1", Operator: inventoryOperator, Region: "SG", CortexVersion: "v0.7.0",
		Collector: g.collector, Client: g.client, Endpoints: echoingEndpoints{}, Builders: []string{"builder-a", "builder-b"},
		Height:       func(context.Context) (uint64, error) { return g.height, nil },
		ServiceNonce: func(context.Context) (uint64, error) { return g.nonce, nil },
		Sign: func(context.Context, [32]byte) ([]byte, error) {
			g.signed++
			return make([]byte, 64), nil
		},
		Now: func() time.Time { return g.clock },
	})
	if err != nil {
		t.Fatal(err)
	}
	g.reporter = r
	return g
}

func (g *inventoryRig) step(t *testing.T) {
	t.Helper()
	if err := g.reporter.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestInventoryIsSignedOnceAndOfferedToEveryBuilder(t *testing.T) {
	g := newInventoryRig(t)
	g.step(t)
	if g.signed != 1 || len(g.client.calls) != 2 {
		t.Fatalf("signed %d, offered %d", g.signed, len(g.client.calls))
	}
	report := g.client.calls[0].report
	if report.GetIssuedHeight() != 1000 || report.GetExpiryHeight() != 1000+DefaultInventoryValidityBlocks ||
		report.GetServiceAuthorizationNonce() != 3 || report.GetReportSequence() != uint64(g.clock.UnixMilli()) ||
		report.GetRegion() != "SG" || report.GetCortexVersion() != "v0.7.0" || len(report.GetGpus()) != 1 ||
		report.GetGpus()[0].GetMemoryTotalMib() != 97887 || len(report.GetServiceSignature()) != 64 {
		t.Fatalf("report %+v", report)
	}
	if !strings.Contains(g.client.calls[0].endpoint, "builder-a") || !strings.Contains(g.client.calls[1].endpoint, "builder-b") {
		t.Fatalf("endpoints %+v", g.client.calls)
	}
	// Nothing changed: no new signature and nothing sent again.
	g.height = 1100
	g.clock = g.clock.Add(time.Minute)
	g.step(t)
	if g.signed != 1 || len(g.client.calls) != 2 {
		t.Fatalf("resent: signed %d, offered %d", g.signed, len(g.client.calls))
	}
}

func TestInventoryIsResignedWhenItsFactsChange(t *testing.T) {
	for name, change := range map[string]func(*inventoryRig){
		"half the validity passed": func(g *inventoryRig) { g.height = 1000 + DefaultInventoryValidityBlocks/2 },
		"service key rotated":      func(g *inventoryRig) { g.nonce = 4 },
		"GPUs changed": func(g *inventoryRig) {
			g.collector.host = oneGPU(48000)
			g.clock = g.clock.Add(DefaultInventoryRefresh)
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newInventoryRig(t)
			g.step(t)
			first := g.client.calls[0].report
			g.clock = g.clock.Add(time.Second)
			change(g)
			g.step(t)
			if g.signed != 2 || len(g.client.calls) != 4 {
				t.Fatalf("signed %d, offered %d", g.signed, len(g.client.calls))
			}
			if next := g.client.calls[2].report; next.GetReportSequence() <= first.GetReportSequence() {
				t.Fatalf("sequence %d after %d", next.GetReportSequence(), first.GetReportSequence())
			}
		})
	}
}

// STALE names the sequence a Builder holds; the next report is signed above it.
func TestAStaleRefusalRaisesTheNextSequence(t *testing.T) {
	g := newInventoryRig(t)
	// Signed by this operator an hour "later" (a node restarted with a clock
	// that was ahead), so only the Builder's answer can lift the sequence.
	held := uint64(g.clock.UnixMilli()) + uint64(time.Hour.Milliseconds())
	g.client.answer = func(endpoint string, report *nexusv1.NodeInventoryReportV1) error {
		if strings.Contains(endpoint, "builder-a") && report.GetReportSequence() <= held {
			return &builderclient.NodeInventoryRefusal{Code: connect.CodeFailedPrecondition, Reason: builderclient.InventoryStale, StoredSequence: held}
		}
		return nil
	}
	g.step(t)
	g.clock = g.clock.Add(g.reporter.cfg.Interval)
	g.step(t)
	last := g.client.calls[len(g.client.calls)-1]
	if g.signed != 2 || last.report.GetReportSequence() != held+1 {
		t.Fatalf("signed %d, last sequence %d, want %d", g.signed, last.report.GetReportSequence(), held+1)
	}
}

// A Builder without the feature is asked again only after an hour; the other
// Builder is unaffected.
func TestAnUnsupportedBuilderIsAskedAgainLater(t *testing.T) {
	g := newInventoryRig(t)
	g.client.answer = func(endpoint string, _ *nexusv1.NodeInventoryReportV1) error {
		if strings.Contains(endpoint, "builder-a") {
			return builderclient.ErrNodeInventoryUnsupported
		}
		return nil
	}
	g.step(t)
	g.clock = g.clock.Add(10 * time.Minute)
	g.step(t)
	if len(g.client.calls) != 2 {
		t.Fatalf("offered %d times within the hour", len(g.client.calls))
	}
	g.clock = g.clock.Add(time.Hour)
	g.step(t)
	if len(g.client.calls) != 3 || !strings.Contains(g.client.calls[2].endpoint, "builder-a") {
		t.Fatalf("calls %+v", g.client.calls)
	}
}

// A failed send backs off; a refusal that sending again cannot fix waits long.
func TestFailedSendsBackOff(t *testing.T) {
	g := newInventoryRig(t)
	g.client.answer = func(endpoint string, _ *nexusv1.NodeInventoryReportV1) error {
		if strings.Contains(endpoint, "builder-a") {
			return errors.New("connection refused")
		}
		return &builderclient.NodeInventoryRefusal{Code: connect.CodeFailedPrecondition, Reason: builderclient.InventoryUnknownOperator}
	}
	g.step(t)
	g.clock = g.clock.Add(inventoryResignRetry)
	g.step(t)
	if len(g.client.calls) != 3 || !strings.Contains(g.client.calls[2].endpoint, "builder-a") {
		t.Fatalf("calls %+v", g.client.calls)
	}
	g.clock = g.clock.Add(inventoryRefusedRetry)
	g.step(t)
	var toB int
	for _, call := range g.client.calls {
		if strings.Contains(call.endpoint, "builder-b") {
			toB++
		}
	}
	if toB != 2 {
		t.Fatalf("builder-b offered %d times", toB)
	}
}

// No GPU, or nvidia-smi failing before anything was read: nothing is signed
// or sent.
func TestNoGPUNoReport(t *testing.T) {
	g := newInventoryRig(t)
	g.collector.host = inventory.Host{}
	g.step(t)
	g.collector.err = errors.New("nvidia-smi: not found")
	g.clock = g.clock.Add(DefaultInventoryRefresh)
	g.step(t)
	if g.signed != 0 || len(g.client.calls) != 0 || g.collector.calls != 2 {
		t.Fatalf("signed %d, offered %d, collected %d", g.signed, len(g.client.calls), g.collector.calls)
	}
}

// A signer that cannot sign yet (no confirmed service key) leaves nothing
// half-done; the next step signs.
func TestASignerNotReadyIsRetried(t *testing.T) {
	g := newInventoryRig(t)
	ready := false
	g.reporter.cfg.Sign = func(context.Context, [32]byte) ([]byte, error) {
		if !ready {
			return nil, errors.New("workload is not active")
		}
		return make([]byte, 64), nil
	}
	if err := g.reporter.Step(context.Background()); err == nil {
		t.Fatal("no error without a signer")
	}
	if len(g.client.calls) != 0 {
		t.Fatal("an unsigned report was sent")
	}
	ready = true
	g.step(t)
	if len(g.client.calls) != 2 {
		t.Fatalf("offered %d", len(g.client.calls))
	}
}

func TestInventoryValidityIsBounded(t *testing.T) {
	g := newInventoryRig(t)
	cfg := g.reporter.cfg
	cfg.ValidityBlocks = MaxInventoryValidityBlocks + 1
	if _, err := NewNodeInventoryReporter(cfg); err == nil {
		t.Fatal("a validity above the Builders' cap was accepted")
	}
}
