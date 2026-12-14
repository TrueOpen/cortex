package txclient

import (
	"context"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// ChainGasPricer is an RPC that knows the chain's minimum gas price (the node's
// minimum-gas-prices, CosmosHTTPClient). A transaction pays its gas limit × that price, never a
// fixed fee: with a price of 0 it pays nothing (I3 item 2: every V1 transaction paid
// tx.max_fee_amount, 1,000,000 uusdc, on a chain whose price is 0). known is false while the
// price has never been read; the fee is then the configured tx.gas_price, or 0, and a node that
// asks for more refuses with "insufficient fee" and the amount it wants (Broadcaster.raiseFee).
type ChainGasPricer interface {
	ChainGasPrice(ctx context.Context, denom string) (price *big.Rat, known bool)
}

// How often the node's minimum-gas-prices is read again, how soon after a failed read, and how
// long one read may take. The price is the node's own setting (app.toml): it changes on a node
// restart, not from block to block.
const (
	minGasPriceTTL     = time.Minute
	minGasPriceRetry   = 10 * time.Second
	minGasPriceTimeout = 2 * time.Second
)

// minGasPriceCache keeps the last price read for each denom.
type minGasPriceCache struct {
	mu      sync.Mutex
	prices  map[string]*big.Rat
	readAt  time.Time
	triedAt time.Time
	known   bool
}

// ChainGasPrice implements ChainGasPricer: the node's minimum gas price in denom, read at most
// once a minute (every 10 s while reads fail); the last price read while the node cannot answer.
func (c *CosmosHTTPClient) ChainGasPrice(ctx context.Context, denom string) (*big.Rat, bool) {
	cache := &c.gasPrice
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	stale := !cache.known || now.Sub(cache.readAt) >= minGasPriceTTL
	if stale && now.Sub(cache.triedAt) >= minGasPriceRetry {
		cache.triedAt = now
		readCtx, cancel := context.WithTimeout(ctx, minGasPriceTimeout)
		raw, err := c.MinGasPrices(readCtx)
		cancel()
		if err == nil {
			if prices, perr := ParseMinGasPrices(raw); perr == nil {
				cache.prices, cache.readAt, cache.known = prices, now, true
			}
		}
	}
	if !cache.known {
		return nil, false
	}
	if price, ok := cache.prices[denom]; ok {
		return new(big.Rat).Set(price), true
	}
	return new(big.Rat), true
}

// ParseMinGasPrices parses a minimum-gas-prices string ("0.005uusdc,0.1stake", "" for none) into
// a price per denom. A zero price is kept as zero.
func ParseMinGasPrices(raw string) (map[string]*big.Rat, error) {
	prices := map[string]*big.Rat{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		split := strings.IndexFunc(part, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if split <= 0 {
			return nil, fmt.Errorf("minimum gas price %q has no amount or no denom", part)
		}
		amount, denom := part[:split], part[split:]
		if !txGasPriceDecimal(amount) {
			return nil, fmt.Errorf("minimum gas price %q is not a plain decimal", part)
		}
		price, ok := new(big.Rat).SetString(amount)
		if !ok {
			return nil, fmt.Errorf("minimum gas price %q is not a plain decimal", part)
		}
		prices[denom] = price
	}
	return prices, nil
}

func txGasPriceDecimal(s string) bool {
	dot := false
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' && !dot && i > 0 && i < len(s)-1:
			dot = true
		default:
			return false
		}
	}
	return s != ""
}
