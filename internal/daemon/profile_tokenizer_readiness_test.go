package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

type failingProfileResolver struct{ err error }

func (r failingProfileResolver) ResolveLocalProfile(context.Context, string, string) (chainclient.CurrentProfileSnapshot, error) {
	return chainclient.CurrentProfileSnapshot{}, r.err
}

type noTokenizerSource struct{}

func (noTokenizerSource) TokenizerFiles(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
	return modelmanifest.TokenizerFiles{}, modelmanifest.ErrTokenizerNotObtained
}

// The model_service readiness pass starts each configured text profile's
// tokenizer load, and the outcome is a readiness row per profile: reported
// with its state and reason, optional, and never holding the workload down.
func TestProfileTokenizerRowsAreReportedNotGating(t *testing.T) {
	cfg := config.Config{
		ModelManagement: config.ModelManagementConfig{Transport: "local"},
		LocalIdentity: config.LocalIdentityConfig{ModelServiceID: "local", SupportedModelProfiles: []string{
			bindTestModelID + "@1=llm_text_v1", bindTestModelID + "@2=image_generation_v1",
		}},
	}
	if refs := ConfiguredTextProfiles(cfg); len(refs) != 1 || refs[0].ModelID != bindTestModelID || refs[0].ProfileVersion != "1" {
		t.Fatalf("ConfiguredTextProfiles = %+v, want the one llm_text_v1 profile", refs)
	}
	local := modelservice.NewLocalService(vllmServing(t, "org/model").URL, "local", 1, 0, 0)
	local.SetTokenizerSource(noTokenizerSource{})
	local.SetProfileResolver(failingProfileResolver{err: errors.New("keeper unreachable")})
	rt := &Runtime{cfg: cfg, Dependencies: Dependencies{Keeper: bindTestKeeper{model: bindTestModel("HUGGINGFACE", "org/model")}, Model: local}}

	if rows := rt.ProfileTokenizerRows(); len(rows) != 1 || rows[0].Ready || !strings.Contains(rows[0].Error, "pending") {
		t.Fatalf("rows before any pass = %+v, want one pending row", rows)
	}
	rt.checkModelServiceReadiness(context.Background())
	deadline := time.Now().Add(10 * time.Second)
	var rows []string
	for {
		statuses := rt.ProfileTokenizerRows()
		if len(statuses) == 1 && strings.Contains(statuses[0].Error, "resolve profile") {
			row := statuses[0]
			if row.Name != ProfileTokenizerDependencyName(bindTestModelID, "1") || row.Name != "profile_tokenizer:"+bindTestModelID+"@1" ||
				!row.Optional || row.Ready || !strings.HasPrefix(row.Error, "error: resolve profile: ") ||
				!strings.Contains(row.Error, "keeper unreachable") || !strings.Contains(row.Error, "per-token bytes") {
				t.Fatalf("row = %+v", row)
			}
			w := WorkloadReadiness{DependenciesReady: true, Identity: readyStatus(), ModelSupport: readyStatus(), ChainSync: readyStatus(), ServiceAddress: "svc", Tokenizers: statuses}
			if !w.Ready() {
				t.Fatal("a profile without its vocabulary held the workload down")
			}
			for _, s := range w.DependencyStatuses() {
				rows = append(rows, s.Name)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the readiness pass did not start the tokenizer load: %+v", statuses)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(strings.Join(rows, " "), "profile_tokenizer:"+bindTestModelID+"@1") {
		t.Fatalf("DependencyStatuses() = %v, want the tokenizer row reported", rows)
	}
}
