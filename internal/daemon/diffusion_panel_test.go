package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

type staticOrderChain struct {
	facts chainclient.DiffusionOrderFacts
	err   error
}

func (c staticOrderChain) DiffusionOrderFacts(context.Context, string) (chainclient.DiffusionOrderFacts, error) {
	return c.facts, c.err
}

type staticTaskBuilders []string

func (b staticTaskBuilders) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	return b, nil
}

func panelFacts(input, delivered []byte) chainclient.DiffusionOrderFacts {
	return chainclient.DiffusionOrderFacts{
		TaskID: strings.Repeat("11", 32), SessionID: strings.Repeat("22", 32), ModelID: strings.Repeat("33", 32), ProfileVersion: 1,
		TaskType: 5, AcceptedTaskHash: sha256.Sum256([]byte("task")), InputHash: sha256.Sum256(input),
		WorkUnits: 420, OutputHash: sha256.Sum256(delivered), OutputSizeBytes: uint64(len(delivered)), AnchorRoot: sha256.Sum256([]byte("root")),
	}
}

// Every member of the order the judge needs is the chain's: task type and
// input hash from the core, W, output hash and root from the receipt, and the
// commitment schema version from the task's locked profile.
func TestDiffusionPanelOrders(t *testing.T) {
	f := loadDiffusionFixture(t)
	facts := panelFacts([]byte("in"), []byte("out"))
	orders := DiffusionPanelOrders{Chain: staticOrderChain{facts: facts}, Profiles: staticDiffusionProfile{profile: f.profile(f.registration)}}
	order, err := orders.DiffusionOrder(context.Background(), facts.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if order.CommitmentSchemaVersion != 3 || order.TaskType != imgvid.ImageGeneration || order.WorkUnits != 420 ||
		order.InputHash != facts.InputHash || order.OutputHash != facts.OutputHash || order.AnchorRoot != facts.AnchorRoot {
		t.Fatalf("order = %+v", order)
	}
	// A text profile's task is left to whatever program judges it.
	text := DiffusionPanelOrders{Chain: staticOrderChain{facts: facts}, Profiles: staticDiffusionProfile{profile: chainclient.CurrentProfileSnapshot{RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs}}}
	if order, err := text.DiffusionOrder(context.Background(), facts.TaskID); err != nil || order.CommitmentSchemaVersion == 3 {
		t.Fatalf("a text profile: %+v, %v", order, err)
	}
	failing := DiffusionPanelOrders{Chain: staticOrderChain{err: errors.New("no receipt")}, Profiles: orders.Profiles}
	if _, err := failing.DiffusionOrder(context.Background(), facts.TaskID); err == nil {
		t.Fatal("a failed chain read became an order")
	}
}

// The input and the delivered file come from the Task Builders in the chain's
// order, authenticated, and only bytes matching the chain's hash count; the
// Worker's anchor_commit_uri still serves the input when no Builder does.
func TestDiffusionPanelMaterial(t *testing.T) {
	input, delivered := []byte(`{"prompt":"x"}`), []byte("\x89PNG delivered")
	facts := panelFacts(input, delivered)
	auth, _ := evidenceAuth(t)
	good := builderclient.NewFakeClient()
	put := func(client *builderclient.FakeClient, kind builderclient.DataKind, content []byte, hash [32]byte) {
		key := builderclient.TaskDataKey{TaskHash: codec.Hash(facts.AcceptedTaskHash).String(), SessionID: facts.SessionID, TaskID: facts.TaskID,
			Kind: kind, ContentHash: codec.Hash(hash).String()}
		client.TaskData[key] = content
		client.TaskDataMetadata[key] = builderclient.TaskDataMetadata{Key: key, SizeBytes: uint64(len(content)), Readiness: builderclient.TaskDataReady}
	}
	put(good, builderclient.DataKindInput, input, facts.InputHash)
	put(good, builderclient.DataKindOutput, delivered, facts.OutputHash)
	material := DiffusionPanelMaterial{Chain: staticOrderChain{facts: facts}, Builders: staticTaskBuilders{hrBuilderA},
		Endpoints: echoingEndpoints{}, TaskData: good, Auth: auth}.Material(facts.TaskID, "", "", "")
	ctx := context.Background()
	if got, err := material.Input(ctx); err != nil || !bytes.Equal(got, input) {
		t.Fatalf("input: %q %v", got, err)
	}
	if got, err := material.Delivered(ctx); err != nil || !bytes.Equal(got, delivered) {
		t.Fatalf("delivered: %q %v", got, err)
	}

	// A Builder that holds nothing is skipped for the input, which the
	// Worker's address then serves; the delivered file is simply missing.
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(input) }))
	defer worker.Close()
	empty := DiffusionPanelMaterial{Chain: staticOrderChain{facts: facts}, Builders: staticTaskBuilders{hrBuilderA, hrBuilderB},
		Endpoints: echoingEndpoints{}, TaskData: builderclient.NewFakeClient(), Auth: auth}.Material(facts.TaskID, "", "", worker.URL+"/input/"+facts.TaskID)
	if got, err := empty.Input(ctx); err != nil || !bytes.Equal(got, input) {
		t.Fatalf("input from the Worker: %q %v", got, err)
	}
	if _, err := empty.Delivered(ctx); err == nil {
		t.Fatal("a delivered file came from nowhere")
	}
	// Bytes that are not the chain's hash do not count.
	wrong := builderclient.NewFakeClient()
	put(wrong, builderclient.DataKindOutput, []byte("other"), facts.OutputHash)
	bad := DiffusionPanelMaterial{Chain: staticOrderChain{facts: facts}, Builders: staticTaskBuilders{hrBuilderA},
		Endpoints: echoingEndpoints{}, TaskData: wrong, Auth: auth}.Material(facts.TaskID, "", "", "")
	if _, err := bad.Delivered(ctx); err == nil {
		t.Fatal("a delivered file of other bytes was returned")
	}

	// The checker's copies stay inside the store directory.
	store := DiffusionPanelStore{Dir: t.TempDir()}
	if _, err := store.Put("../escape", []byte("x")); err == nil {
		t.Error("a path outside the store was written")
	}
	if path, err := store.Put(facts.TaskID+".bin", delivered); err != nil || !strings.HasPrefix(path, store.Dir) {
		t.Errorf("put: %q %v", path, err)
	}
}
