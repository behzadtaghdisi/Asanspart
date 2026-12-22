package guard

import (
	"testing"
	"time"
)

func TestAdmit(t *testing.T) {
	g := New()
	now := time.Unix(1_700_000_000, 0)
	g.now = func() time.Time { return now }
	q := int64(1000)
	g.SetLimits(map[string]Limit{
		"a": {IPs: 2, RemoteIPs: []string{"10.0.0.9"}},
		"b": {Expire: now.Add(time.Minute)},
		"c": {Quota: &q, SpeedDown: 1 << 20},
	})

	// a: one address elsewhere, one here; a third is refused.
	t1, err := g.admit("a", "10.0.0.1", "in", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admit("a", "10.0.0.1", "in", nil); err != nil {
		t.Fatalf("a second connection from the same address: %v", err)
	}
	if _, err := g.admit("a", "10.0.0.2", "in", nil); err != ErrIPLimit {
		t.Fatalf("a third address: %v", err)
	}
	if r, _ := g.Report(); r["a"] != 1 {
		t.Fatalf("refusals %v", r)
	}
	// The address still counts for a while after its connections close.
	t1.release()
	for c := range g.users["a"].conns {
		(&ticket{g: g, email: "a", ip: "10.0.0.1", c: c}).release()
	}
	if _, err := g.admit("a", "10.0.0.2", "in", nil); err != ErrIPLimit {
		t.Fatalf("a new address right after: %v", err)
	}
	now = now.Add(DefaultIPWindow + time.Second)
	if _, err := g.admit("a", "10.0.0.2", "in", nil); err != nil {
		t.Fatalf("a new address after the window: %v", err)
	}

	// b: refused once the time is over, allowed again with more time.
	if _, err := g.admit("b", "10.0.0.3", "in", nil); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, err := g.admit("b", "10.0.0.3", "in", nil); err != ErrBlocked {
		t.Fatalf("after the end date: %v", err)
	}
	g.UpdateLimits(map[string]Limit{"b": {Expire: now.Add(time.Hour)}}, nil)
	if _, err := g.admit("b", "10.0.0.3", "in", nil); err != nil {
		t.Fatalf("after renewal: %v", err)
	}

	// c: counted as it moves and limited in speed, so no splice.
	tc, err := g.admit("c", "10.0.0.4", "in", nil)
	if err != nil || !tc.counted || !tc.noSplice || tc.down == nil {
		t.Fatalf("ticket %+v %v", tc, err)
	}
	g.Enforce(func(string) int64 { return 900 })
	if tc.u.add(50) {
		t.Fatal("cut before the quota")
	}
	if !tc.u.add(50) {
		t.Fatal("not cut at the quota")
	}
	g.Enforce(func(string) int64 { return 1000 })
	if _, err := g.admit("c", "10.0.0.4", "in", nil); err != ErrBlocked {
		t.Fatalf("out of quota: %v", err)
	}
	if _, cut := g.Report(); len(cut) != 2 {
		t.Fatalf("cut %v", cut)
	}
	// Without exact accounting, a quota alone keeps splice.
	g.SetExact(false)
	g.UpdateLimits(map[string]Limit{"c": {Quota: &q}}, nil)
	g.Enforce(func(string) int64 { return 0 })
	if tc, err := g.admit("c", "10.0.0.4", "in", nil); err != nil || tc.noSplice {
		t.Fatalf("ticket %+v %v", tc, err)
	}
}

// TestSpeedBySource checks the speed limit of OpenVPN users, whose traffic
// reaches Xray from their tunnel address without a user.
func TestSpeedBySource(t *testing.T) {
	g := New()
	g.SetLimits(map[string]Limit{"slow": {SpeedDown: 1 << 20}, "free": {}})
	g.SetSources("ovpn", map[string]string{"10.8.0.2": "slow", "10.8.0.3": "free"})
	tk := g.speedTicket("ovpn", "10.8.0.2")
	if tk == nil || tk.down == nil || tk.counted || !tk.noSplice {
		t.Fatalf("ticket %+v", tk)
	}
	tk.release()
	if g.speedTicket("ovpn", "10.8.0.3") != nil || g.speedTicket("ovpn", "10.8.0.9") != nil || g.speedTicket("other", "10.8.0.2") != nil {
		t.Fatal("a ticket without a speed limit")
	}
	g.SetSources("ovpn", nil)
	if g.speedTicket("ovpn", "10.8.0.2") != nil {
		t.Fatal("sources not forgotten")
	}
}
