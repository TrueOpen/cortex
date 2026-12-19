package chainclient

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type fakeEnvClassReader struct {
	resp *taskv1.QueryOperatorEnvClassResponse
	err  error
}

func (f fakeEnvClassReader) OperatorEnvClass(context.Context, string, []byte) (*taskv1.QueryOperatorEnvClassResponse, error) {
	return f.resp, f.err
}

func TestVerifyOperatorEnvClassOnChainMismatchCarriesBothValues(t *testing.T) {
	ctx := context.Background()
	model := bytes.Repeat([]byte{0x99}, 32)
	state := func(id string) *taskv1.OperatorEnvClassState { return &taskv1.OperatorEnvClassState{EnvClassId: id} }
	check := func(resp *taskv1.QueryOperatorEnvClassResponse) error {
		return VerifyOperatorEnvClassOnChain(ctx, fakeEnvClassReader{resp: resp}, "trueopen1op", model, "0xAA11")
	}

	if err := check(&taskv1.QueryOperatorEnvClassResponse{Declared: true, State: state("aa11"), AllowedForModel: true}); err != nil {
		t.Fatalf("matching class: %v", err)
	}

	var m *EnvClassMismatchError
	err := check(&taskv1.QueryOperatorEnvClassResponse{Declared: true, State: state("0xBB22"), AllowedForModel: true})
	if !errors.As(err, &m) || !m.Declared || m.Local != "aa11" || m.OnChain != "bb22" {
		t.Fatalf("different class: %v (%+v)", err, m)
	}
	if !strings.Contains(err.Error(), `on-chain env_class_id "bb22" != local registry env_class_id "aa11"`) {
		t.Fatalf("message %q", err)
	}

	m = nil
	err = check(&taskv1.QueryOperatorEnvClassResponse{})
	if !errors.As(err, &m) || m.Declared || m.Local != "aa11" || m.OnChain != "" {
		t.Fatalf("none declared: %v (%+v)", err, m)
	}
	if !strings.Contains(err.Error(), "has not declared an env_class_id on chain") || !strings.Contains(err.Error(), `"aa11"`) {
		t.Fatalf("message %q", err)
	}

	m = nil
	err = check(&taskv1.QueryOperatorEnvClassResponse{Declared: true, State: state("aa11")})
	if !errors.As(err, &m) || m.OnChain != "aa11" || m.AllowedForModel {
		t.Fatalf("not allowed for the model: %v (%+v)", err, m)
	}
	if !strings.Contains(err.Error(), "is not allowed_for_model") {
		t.Fatalf("message %q", err)
	}

	// A failed query is not a mismatch.
	err = VerifyOperatorEnvClassOnChain(ctx, fakeEnvClassReader{err: errors.New("rpc down")}, "trueopen1op", model, "aa11")
	if err == nil || !strings.Contains(err.Error(), "rpc down") || errors.As(err, new(*EnvClassMismatchError)) {
		t.Fatalf("failed query: %v, want a plain error", err)
	}
}
