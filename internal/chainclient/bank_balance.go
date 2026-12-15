package chainclient

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

const bankBalanceQuery = "/cosmos.bank.v1beta1.Query/Balance"

// Balance reads address's balance of denom (cosmos.bank.v1beta1
// Query/Balance, encoded by hand: Cortex carries no bank bindings). A missing
// coin is zero.
func (c *KeeperABCIClient) Balance(ctx context.Context, address, denom string) (*big.Int, error) {
	address, denom = strings.TrimSpace(address), strings.TrimSpace(denom)
	if address == "" || denom == "" {
		return nil, fmt.Errorf("bank balance needs an address and a denom")
	}
	payload, _, err := c.queryBytes(ctx, bankBalanceQuery, 0, EncodeBankBalanceRequest(address, denom))
	if err != nil {
		return nil, err
	}
	return DecodeBankBalanceResponse(payload, denom)
}

// EncodeBankBalanceRequest is QueryBalanceRequest{address = 1, denom = 2}.
func EncodeBankBalanceRequest(address, denom string) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, address)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, denom)
	return b
}

// DecodeBankBalanceResponse reads QueryBalanceResponse{balance = 1:
// Coin{denom = 1, amount = 2}}; unknown fields are skipped.
func DecodeBankBalanceResponse(payload []byte, denom string) (*big.Int, error) {
	var coin []byte
	if err := walkBankFields(payload, func(num protowire.Number, typ protowire.Type, v []byte) {
		if num == 1 && typ == protowire.BytesType {
			coin = v
		}
	}); err != nil {
		return nil, fmt.Errorf("decode bank balance: %w", err)
	}
	if coin == nil {
		return new(big.Int), nil
	}
	var gotDenom, amount string
	if err := walkBankFields(coin, func(num protowire.Number, typ protowire.Type, v []byte) {
		if typ != protowire.BytesType {
			return
		}
		switch num {
		case 1:
			gotDenom = string(v)
		case 2:
			amount = string(v)
		}
	}); err != nil {
		return nil, fmt.Errorf("decode bank balance coin: %w", err)
	}
	if gotDenom != "" && gotDenom != denom {
		return nil, fmt.Errorf("bank balance answered denom %q, asked %q", gotDenom, denom)
	}
	if amount == "" {
		return new(big.Int), nil
	}
	n, ok := new(big.Int).SetString(amount, 10)
	if !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("bank balance amount %q is not a non-negative integer", amount)
	}
	return n, nil
}

func walkBankFields(b []byte, f func(protowire.Number, protowire.Type, []byte)) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		if typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			f(num, typ, v)
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return protowire.ParseError(m)
		}
		f(num, typ, nil)
		b = b[m:]
	}
	return nil
}
