package auditduty

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

type stallingWorker struct {
	input      []byte
	openingURI string
}

func (s stallingWorker) Material(_, _, _, _ string) imgvid.Material {
	return imgvid.HTTPMaterial{OpeningURI: s.openingURI,
		BuilderInput: func(context.Context) ([]byte, error) { return s.input, nil }}
}

// A Worker that stalls its opening cannot make a member silent: the judge
// gives the fetch only what its deadline leaves after the checker's estimate,
// and votes UNAVAILABLE when the Worker has not served by then, in time for
// the commit (audit 3 finding 2).
func TestDiffusionJudgeVotesUnavailableWhenTheWorkerStalls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the step checker is run as a POSIX child process")
	}
	const taskID = "2222222222222222222222222222222222222222222222222222222222222222"
	operator := testOperator(t)
	registry, input, registrationHash := diffusionFixture(t)
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer stall.Close()
	opening := []byte("IVO1 never served")
	openingHash := sha256.Sum256(opening)
	raw, err := proto.Marshal(&taskv1.AnchorAuditState{
		TaskId: mustHex(t, taskID), Positions: []uint64{3, 12},
		OpeningHash: openingHash[:], OpeningSizeBytes: uint64(len(opening)), OpeningUri: stall.URL + "/opening/" + taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	assignment := AssignmentFile{
		Version: ProtocolVersion, ChainID: "trueopen-test-1", VerifierOperator: operator,
		TaskID: taskID, PanelRound: 2, RegistrationHash: registrationHash, AuditB64: EncodeAudit(raw),
	}
	checkerDir := t.TempDir()
	checker := imgvid.NewChecker(fakeIVC(t, `echo 'the checker must not run'; exit 3`), nil,
		filepath.Join(checkerDir, "reg"), filepath.Join(checkerDir, "work"))
	// The estimate leaves the fetch half of the judge's 6 s (the floor).
	checker.Estimate = imgvid.CheckEstimate{Base: 4 * time.Second, WorkFactor: 1e-9}
	judge := &DiffusionJudge{
		Order: staticOrder{order: DiffusionOrder{
			CommitmentSchemaVersion: DiffusionCommitmentSchemaVersion, TaskType: imgvid.ImageGeneration, WorkUnits: 420,
			InputHash: sha256.Sum256(input), AnchorRoot: sha256.Sum256([]byte("root")),
		}},
		Registry: registry, Material: stallingWorker{input: input, openingURI: stall.URL + "/opening/" + taskID},
		Store: dirStore{t.TempDir()}, Checker: checker,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	started := time.Now()
	verdict, ok, err := judge.Judge(ctx, assignment)
	if err != nil || !ok || verdict.Vote != VoteUnavailable {
		t.Fatalf("Judge = %+v, %v, %v; want an UNAVAILABLE verdict", verdict, ok, err)
	}
	if took := time.Since(started); took > 4*time.Second {
		t.Fatalf("the UNAVAILABLE vote came after %v, past the fetch budget", took)
	}
	if ctx.Err() != nil {
		t.Fatal("the vote was not ready before the judge's deadline")
	}
	if est, held := judge.CheckTime(registrationHash, imgvid.ImageGeneration, 420); !held || est < 4*time.Second {
		t.Fatalf("CheckTime = %v, %v", est, held)
	}
	if _, held := judge.CheckTime("00", imgvid.ImageGeneration, 420); held {
		t.Fatal("a registration no checker holds was reported held")
	}
}

// A first panel round proceeds to the reveal phase at its commit deadline
// with a single commit (node v0.6.10): a member that committed reveals then,
// although no other member committed and no reveal-phase event arrived.
func TestALoneCommitIsRevealedAfterTheCommitDeadline(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VotePass)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	// Nobody else committed: the commit rows list only this node.
	g.chain.commitAt(taskA, 2, g.operator, 121)
	g.chain.height = 151
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatalf("a lone committed member did not reveal after the commit deadline: %d results", len(g.exits.results))
	}
	g.checkResult(g.exits.results[0], v, commit, 160)

	// The same with the chain's reveal-phase event (trigger COMMIT_DEADLINE).
	h := newRig(t)
	h.round(taskA, 2)
	w := h.verdict(taskA, 2, VoteUnavailable)
	h.write(w)
	h.step()
	c := h.checkCommit(h.exits.commits[0], w, 150)
	h.chain.height = 151
	h.event(chainclient.KeeperEventRevealPhaseStarted, taskA, 2, map[string]string{"reveal_deadline_height": "160"})
	h.step()
	if len(h.exits.results) != 1 {
		t.Fatalf("no reveal after the reveal-phase event: %d results", len(h.exits.results))
	}
	h.checkResult(h.exits.results[0], w, c, 160)
}
