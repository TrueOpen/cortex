package txclient

import (
	"context"
	"testing"
)

type recordingClient struct{ got []Request }

func (r *recordingClient) Submit(_ context.Context, req Request) (Observation, error) {
	r.got = append(r.got, req)
	return Observation{Accepted: true}, nil
}

// Round 1 问题 14: a request without a fee cap gets the configured one; a
// caller's own cap is kept.
func TestDefaultFeeCapFillsOnlyMissingCaps(t *testing.T) {
	rec := &recordingClient{}
	c := DefaultFeeCap(rec, Coin{Amount: 500, Denom: "uusdc"})
	if _, err := c.Submit(context.Background(), Request{Kind: MsgSubmitInferReceipt}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(context.Background(), Request{Kind: MsgSubmitInferReceipt, FeeCap: Coin{Amount: 7, Denom: "uusdc"}}); err != nil {
		t.Fatal(err)
	}
	if rec.got[0].FeeCap != (Coin{Amount: 500, Denom: "uusdc"}) || rec.got[1].FeeCap.Amount != 7 {
		t.Fatalf("fee caps %+v", rec.got)
	}
	if DefaultFeeCap(rec, Coin{}) != Client(rec) {
		t.Fatal("no configured cap: the client is returned unchanged")
	}
}
