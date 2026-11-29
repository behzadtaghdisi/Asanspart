package core

import (
	"testing"
	"time"
)

func TestBulkUsers(t *testing.T) {
	e := setup(t)
	g, err := e.s.CreateGroup(e.ctx, e.owner, GroupInput{Name: "vip", AllInbounds: true})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, name := range []string{"bulk1", "bulk2", "bulk3"} {
		u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: name, TrafficLimitBytes: 10 << 30, Days: 10})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	unlimited, _ := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "bulk-unlimited"})
	ids = append(ids, unlimited.ID)
	before, _ := e.s.GetUser(e.ctx, e.owner, ids[0])

	run := func(in BulkAction) *BulkResult {
		t.Helper()
		in.IDs = ids
		r, err := e.s.BulkUsers(e.ctx, e.owner, in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(BulkAction{Action: "add_days", Days: 5}); r.Done != 3 || r.Skipped != 1 || len(r.Failed) != 0 {
		t.Fatalf("add days %+v", r)
	}
	after, _ := e.s.GetUser(e.ctx, e.owner, ids[0])
	if d := after.ExpireAt.Sub(*before.ExpireAt); d < 5*24*time.Hour-time.Minute || d > 5*24*time.Hour+time.Minute {
		t.Fatalf("expiry moved by %s", d)
	}
	run(BulkAction{Action: "add_days", Days: -2})
	run(BulkAction{Action: "add_traffic", TrafficBytes: -(4 << 30)})
	after, _ = e.s.GetUser(e.ctx, e.owner, ids[1])
	if after.TrafficLimitBytes != 6<<30 {
		t.Fatalf("traffic %d", after.TrafficLimitBytes)
	}
	if r := run(BulkAction{Action: "add_group", GroupID: g.ID}); r.Done != 4 {
		t.Fatalf("add group %+v", r)
	}
	if r := run(BulkAction{Action: "add_group", GroupID: g.ID}); r.Skipped != 4 {
		t.Fatalf("add group again %+v", r)
	}
	run(BulkAction{Action: "ip_limit", Value: 2})
	run(BulkAction{Action: "disable"})
	after, _ = e.s.GetUser(e.ctx, e.owner, ids[2])
	if after.Enabled || after.IPLimit != 2 || after.GroupIDs[len(after.GroupIDs)-1] != g.ID {
		t.Fatalf("after bulk %+v", after)
	}
	// By filter: everyone whose name has "b".
	r, err := e.s.BulkUsers(e.ctx, e.owner, BulkAction{Filter: &UserFilter{Search: "bulk"}, Action: "enable"})
	if err != nil || r.Done != 4 {
		t.Fatalf("by filter %+v %v", r, err)
	}
	if _, err := e.s.BulkUsers(e.ctx, e.owner, BulkAction{IDs: ids, Action: "explode"}); err == nil {
		t.Fatal("unknown action accepted")
	}
	if r := run(BulkAction{Action: "delete"}); r.Done != 4 {
		t.Fatalf("delete %+v", r)
	}
}
