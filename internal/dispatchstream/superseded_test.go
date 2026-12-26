package dispatchstream

import (
	"maps"
	"slices"
	"testing"
)

func TestSupersededHandraises(t *testing.T) {
	hr := func(seq, expiry uint64) pending {
		return pending{Seq: seq, Variant: variantHandraise, ExpiryHeight: expiry}
	}
	other := func(seq uint64, v variant, expiry uint64) pending {
		return pending{Seq: seq, Variant: v, ExpiryHeight: expiry}
	}
	for _, c := range []struct {
		name string
		ps   []pending
		want []uint64
	}{
		{"nothing", nil, nil},
		{"one handraise", []pending{hr(1, 100)}, nil},
		{"heartbeats queued while unbound: only the newest goes", []pending{hr(1, 100), hr(2, 105), hr(3, 110)}, []uint64{1, 2}},
		{"a shrink keeps the expiry it replaces and still replaces it", []pending{hr(1, 100), hr(2, 100)}, []uint64{1}},
		{"the short-lived copy of a drain withdrawal replaces nothing", []pending{hr(1, 120), hr(2, 105)}, nil},
		{"a later long one replaces both before it", []pending{hr(1, 120), hr(2, 105), hr(3, 125)}, []uint64{1, 2}},
		{"other messages are never dropped", []pending{
			other(1, variantAccept, 90), hr(2, 100), other(3, variantVerifierHandraise, 100),
			other(4, variantReject, 95), hr(5, 101), other(6, variantVerifierHandraise, 200),
		}, []uint64{2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := slices.Sorted(maps.Keys(supersededHandraises(c.ps)))
			if !slices.Equal(got, c.want) {
				t.Fatalf("superseded %v, want %v", got, c.want)
			}
		})
	}
}
