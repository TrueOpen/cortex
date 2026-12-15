package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type cf1Keeper struct {
	v1Keeper
	tasks     []*taskv1.V1VerifierTaskEntryV1
	vote      *taskv1.V1PanelVoteState
	found     bool
	inputs    *taskv1.QueryV1TaskBillingInputsResponse
	truncated bool
}

func (k cf1Keeper) V1VerifierTasks(context.Context, string) ([]*taskv1.V1VerifierTaskEntryV1, bool, error) {
	return k.tasks, k.truncated, nil
}
func (k cf1Keeper) V1PanelVote(context.Context, []byte, string) (*taskv1.V1PanelVoteState, bool, error) {
	return k.vote, k.found, nil
}
func (k cf1Keeper) V1TaskBillingInputs(context.Context, []byte) (*taskv1.QueryV1TaskBillingInputsResponse, error) {
	return k.inputs, nil
}

// Package C round 5: the CHAINFIX1 queries reach the engine (G2 in-flight
// tasks, G3 vote row, G5 billed input tokens, G6 W).
func TestV1VerifyChainServesTheCF1Queries(t *testing.T) {
	ctx := context.Background()
	seat, ref := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	commit := bytes.Repeat([]byte{3}, 32)
	k := cf1Keeper{tasks: []*taskv1.V1VerifierTaskEntryV1{{TaskId: seat, Seated: true}, {TaskId: ref, IsReference: true}, {TaskId: []byte{1}}},
		vote: &taskv1.V1PanelVoteState{CommitHash: commit}, found: true,
		inputs: &taskv1.QueryV1TaskBillingInputsResponse{InputTokenCountKnown: true, InputTokenCount: 41, WorkUnits: 7000}, truncated: true}
	c := V1VerifyChain{Keeper: k}
	seats, truncated, err := c.InFlightSeats(ctx, "v")
	if err != nil || !truncated || len(seats) != 2 || seats[0].TaskID != hex.EncodeToString(seat) || seats[0].Reference || seats[0].Standing || !seats[1].Reference {
		t.Fatalf("in-flight seats %+v %v", seats, err)
	}
	got, found, err := c.SeatCommit(ctx, [32]byte{1}, "v")
	if err != nil || !found || !bytes.Equal(got, commit) {
		t.Fatalf("seat commit %x %v %v", got, found, err)
	}
	if n, known, err := c.BilledInputTokens(ctx, [32]byte{1}); err != nil || !known || n != 41 {
		t.Fatalf("billed input tokens %d %v %v", n, known, err)
	}
	if w, err := c.WorkUnits(ctx, [32]byte{1}); err != nil || w != 7000 || !c.ServesWorkUnits() {
		t.Fatalf("W %d %v", w, err)
	}
	// A Keeper client without the queries degrades: no seats, no commit, no W.
	plain := V1VerifyChain{Keeper: v1Keeper{}}
	if s, truncated, err := plain.InFlightSeats(ctx, "v"); err != nil || truncated || len(s) != 0 {
		t.Fatal("no lister: nothing listed")
	}
	if _, found, _ := plain.SeatCommit(ctx, [32]byte{1}, "v"); found || plain.ServesWorkUnits() {
		t.Fatal("no vote reader, no W reader")
	}
}

// CHAINFIX1 K: the withdrawal is MsgWithdrawModelSupport under the service
// address, for the operator.
func TestV1WithdrawSupportSendsTheCF1Message(t *testing.T) {
	svc, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	op, _ := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{9}, 20))
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1000, FeeDenom: "uusdc"}}}
	capture := &captureTx{}
	rt.WorkloadTx, rt.ServiceAddress = capture, svc
	model := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	if err := V1WithdrawSupport(rt, op)(context.Background(), model); err != nil {
		t.Fatal(err)
	}
	if len(capture.reqs) != 1 || capture.reqs[0].Kind != txclient.MsgWithdrawModelSupport || capture.reqs[0].FeeCap.Amount != 1000 {
		t.Fatalf("requests %+v", capture.reqs)
	}
	var msg hubv1.MsgWithdrawModelSupport
	if err := protojson.Unmarshal(capture.reqs[0].Payload, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.GetSubmitterAddress() != svc || msg.GetOperatorAddress() != op || hex.EncodeToString(msg.GetModelId()) != model {
		t.Fatalf("message %+v", &msg)
	}
}
