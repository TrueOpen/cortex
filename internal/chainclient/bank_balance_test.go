package chainclient

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The hand-encoded bank balance query (package C round 1, 问题 21).
func TestBankBalanceCodec(t *testing.T) {
	req := EncodeBankBalanceRequest("trueopen1abc", "uusdc")
	want := []byte{0x0a, 12}
	want = append(want, "trueopen1abc"...)
	want = append(want, 0x12, 5)
	want = append(want, "uusdc"...)
	if string(req) != string(want) {
		t.Fatalf("request % x", req)
	}
	var coin []byte
	coin = protowire.AppendTag(coin, 1, protowire.BytesType)
	coin = protowire.AppendString(coin, "uusdc")
	coin = protowire.AppendTag(coin, 2, protowire.BytesType)
	coin = protowire.AppendString(coin, "123456789012345678901")
	var resp []byte
	resp = protowire.AppendTag(resp, 1, protowire.BytesType)
	resp = protowire.AppendBytes(resp, coin)
	resp = protowire.AppendTag(resp, 9, protowire.VarintType) // an unknown field is skipped
	resp = protowire.AppendVarint(resp, 3)
	n, err := DecodeBankBalanceResponse(resp, "uusdc")
	if err != nil || n.String() != "123456789012345678901" {
		t.Fatalf("balance %v %v", n, err)
	}
	if n, err := DecodeBankBalanceResponse(nil, "uusdc"); err != nil || n.Sign() != 0 {
		t.Fatal("no coin is zero")
	}
	if _, err := DecodeBankBalanceResponse(resp, "uatom"); err == nil {
		t.Fatal("another denom must be refused")
	}
}

// Round 1 问题 13: the flag is read by name; bindings without it are "not
// declared".
func TestBillingCheckFlagUnknownInTodaysBindings(t *testing.T) {
	if _, declared := BillingCheckFlag(&taskv1.TaskParamsV1{}); declared {
		t.Fatal("today's task params carry no billing_check_enabled")
	}
	if _, declared := BillingCheckFlag(nil); declared {
		t.Fatal("nil params declare nothing")
	}
}
