package core

import (
	"github.com/behzadtaghdisi/asanspart/internal/policy"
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

func TestSearchByLinkAndTags(t *testing.T) {
	e := setup(t)
	u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "linkuser", Tags: []string{"vip", "tehran"}})
	if err != nil {
		t.Fatal(err)
	}
	e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "other", Tags: []string{"tehran"}}) //nolint:errcheck
	for _, q := range []string{
		"https://sub.example.com:2096/sub/" + u.SubToken,
		"https://sub.example.com/" + u.SubToken + "?x=1",
		"vless://" + u.VlessUUID + "@1.2.3.4:443?type=tcp#a",
		"trojan://" + u.TrojanPassword + "@1.2.3.4:443#b",
		"vip",
	} {
		list, total, err := e.s.ListUsers(e.ctx, e.owner, UserFilter{Search: q})
		if err != nil || total != 1 || list[0].ID != u.ID {
			t.Fatalf("search %q found %d %v", q, total, err)
		}
	}
	if _, total, _ := e.s.ListUsers(e.ctx, e.owner, UserFilter{Tag: "tehran"}); total != 2 {
		t.Fatalf("tag filter %d", total)
	}
	tags, err := e.s.UserTags(e.ctx, e.owner)
	if err != nil || len(tags) != 2 || tags[0] != "tehran" {
		t.Fatalf("tags %v %v", tags, err)
	}
}

func TestBranding(t *testing.T) {
	e := setup(t)
	logo := "data:image/png;base64,iVBORw0KGgo="
	if _, err := e.s.SetBranding(e.ctx, e.owner, "Main VPN", ""); err != nil {
		t.Fatal(err)
	}
	five := 5
	r := e.reseller(e.owner, "shop", nil, policy.Limits{MaxSubAccounts: &five})
	b, err := e.s.SetBranding(e.ctx, r, "", logo)
	if err != nil || b.Logo != logo || b.Name != "Main VPN" || !b.Own || !b.Reseller {
		t.Fatalf("reseller branding %+v %v", b, err)
	}
	sub := e.reseller(r, "shop-sub", nil, policy.Limits{})
	if b, _ := e.s.BrandingOf(e.ctx, sub.ID); b.Logo != logo || b.Own || !b.Reseller {
		t.Fatalf("a sub-account does not inherit: %+v", b)
	}
	if b, _ := e.s.BrandingOf(e.ctx, e.owner.ID); b.Name != "Main VPN" || b.Reseller {
		t.Fatalf("owner %+v", b)
	}
	for _, bad := range []string{"https://x/logo.png", "data:image/svg+xml;base64,PHNjcmlwdD4=", "data:text/html;base64,AAAA"} {
		if _, err := e.s.SetBranding(e.ctx, r, "", bad); err == nil {
			t.Fatalf("accepted logo %q", bad)
		}
	}
}
