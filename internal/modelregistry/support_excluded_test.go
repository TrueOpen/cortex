package modelregistry

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Package C round 3 R1: a daily confirmation leaves out the models a V1
// Verifier cannot judge, so renewing one model never keeps another fresh.
func TestDailySupportLeavesOutExcludedModels(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	c := txSupportConfirmer{options: TxSupportConfirmerOptions{SupportedModels: []string{a, b},
		Excluded: func(context.Context) (map[string]bool, error) { return map[string]bool{b: true}, nil }}}
	models, err := c.dailySupportModels(context.Background(), a)
	if err != nil || len(models) != 1 || models[0] != a {
		t.Fatalf("models %v %v", models, err)
	}
	if _, err := c.dailySupportModels(context.Background(), b); err == nil {
		t.Fatal("an excluded model is never confirmed")
	}
	c.options.Excluded = func(context.Context) (map[string]bool, error) { return nil, errors.New("keeper unreachable") }
	if _, err := c.dailySupportModels(context.Background(), a); err == nil {
		t.Fatal("an undecided exclusion refuses the confirmation")
	}
}
