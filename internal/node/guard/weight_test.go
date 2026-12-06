package guard

import (
	"context"
	"testing"
)

// Inbound multipliers: bytes on a weighted inbound are charged w times; the
// difference from Xray's raw count comes out of TakeExtra, and a quota is
// met at the weighted count.
func TestInboundWeights(t *testing.T) {
	g := New()
	q := int64(3000)
	g.SetLimits(map[string]Limit{"u": {Quota: &q}})
	g.SetWeights(map[string]float64{"double": 2, "half": 0.5, "plain": 1})

	if _, ok := g.weights["plain"]; ok {
		t.Fatal("a multiplier of 1 must not be weighted")
	}

	plain, err := g.admit("u", "1.1.1.1", "plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain.extra != nil {
		t.Fatal("plain inbound got a weight")
	}

	dbl, err := g.admit("u", "1.1.1.1", "double", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !dbl.noSplice || dbl.extra == nil {
		t.Fatal("a weighted inbound must be counted in the guard")
	}
	ctx := context.Background()
	if err := pass(ctx, dbl, nil, 500, true); err != nil { // 500 down -> 1000
		t.Fatal(err)
	}
	if err := pass(ctx, dbl, nil, 100, false); err != nil { // 100 up -> 200
		t.Fatal(err)
	}

	half, err := g.admit("u", "1.1.1.1", "half", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pass(ctx, half, nil, 1000, true); err != nil { // 1000 down -> 500
		t.Fatal(err)
	}

	x := g.TakeExtra()["u"]
	if x[0] != 100 || x[1] != 500-500 {
		t.Fatalf("extra up/down = %v, want [100 0]", x)
	}
	if again := g.TakeExtra()["u"]; again != [2]int64{} {
		t.Fatalf("TakeExtra did not clear: %v", again)
	}

	// Charged so far: 1000 + 200 + 500 = 1700 of 3000. 700 more down on the
	// double inbound is 1400, which crosses the quota.
	if err := pass(ctx, dbl, nil, 700, true); err != ErrBlocked {
		t.Fatalf("quota at the weighted count: %v", err)
	}
}

// A user with no limits on a weighted inbound is still counted.
func TestInboundWeightWithoutLimits(t *testing.T) {
	g := New()
	g.SetWeights(map[string]float64{"x": 3})
	tk, err := g.admit("free", "", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !tk.noSplice {
		t.Fatal("splice would hide the bytes of a weighted inbound")
	}
	if err := pass(context.Background(), tk, nil, 10, false); err != nil {
		t.Fatal(err)
	}
	if x := g.TakeExtra()["free"]; x != [2]int64{20, 0} {
		t.Fatalf("extra = %v, want [20 0]", x)
	}
}
