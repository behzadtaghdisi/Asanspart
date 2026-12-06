package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/outbound"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// A REALITY key pair: Xray's private key and the public key clients use.
const (
	realityPriv = "aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks"
)

func profileConfig(clients string) string {
	return `{
	"log": {"loglevel": "warning"},
	"inbounds": [
		{"tag": "vless-reality", "port": 443, "protocol": "vless",
		 "settings": {"decryption": "none", "clients": ` + clients + `},
		 "streamSettings": {"network": "tcp", "security": "reality",
		   "realitySettings": {"target": "www.microsoft.com:443", "serverNames": ["www.microsoft.com"],
		     "privateKey": "` + realityPriv + `", "shortIds": ["", "6ba85179e30d4fc2"]}}},
		{"tag": "trojan-ws", "port": 8443, "protocol": "trojan", "settings": {},
		 "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": "/tj"},
		   "tlsSettings": {"serverName": "tj.example.com", "certificates": []}}},
		{"tag": "ss", "port": 8388, "protocol": "shadowsocks",
		 "settings": {"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "network": "tcp,udp"}},
		{"tag": "local-socks", "listen": "127.0.0.1", "port": 1080, "protocol": "socks"}
	],
	"outbounds": [{"protocol": "freedom", "tag": "direct"}]
}`
}

func (e *env) nodeKey() string {
	e.t.Helper()
	key, err := agent.Init(e.t.TempDir(), 62050)
	if err != nil {
		e.t.Fatal(err)
	}
	return key.Encode()
}

func TestProfilesNodesAndDesiredState(t *testing.T) {
	e := setup(t)

	_, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "bad", Config: json.RawMessage(`{"inbounds": [{"protocol": "socks", "port": 1}]}`)})
	wantCode(t, err, "no_user_inbounds")
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "main", Config: json.RawMessage(profileConfig(`[{"id": "x"}]`))})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Inbounds) != 3 || strings.Contains(string(p.Config), `"id":"x"`) {
		t.Fatalf("profile %+v", p)
	}
	byTag := map[string]InboundInfo{}
	for _, in := range p.Inbounds {
		byTag[in.Tag] = in
	}
	if byTag["vless-reality"].Flow != "xtls-rprx-vision" || byTag["trojan-ws"].Network != "ws" {
		t.Fatalf("inbounds %+v", p.Inbounds)
	}

	// Renaming one inbound keeps the others' ids.
	renamed := strings.Replace(profileConfig(`[]`), `"tag": "trojan-ws"`, `"tag": "trojan-ws2"`, 1)
	p2, err := e.s.UpdateProfile(e.ctx, e.owner, p.ID, ProfileInput{Name: "main", Config: json.RawMessage(renamed)})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range p2.Inbounds {
		if in.Tag == "vless-reality" && in.ID != byTag["vless-reality"].ID {
			t.Fatal("an unchanged inbound got a new id")
		}
		if in.Tag == "trojan-ws" {
			t.Fatal("the renamed inbound is still there")
		}
		byTag[in.Tag] = in
	}
	vlessID, trojanID := byTag["vless-reality"].ID, byTag["trojan-ws2"].ID

	n, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "de-1", Address: "203.0.113.10", Key: e.nodeKey(), ProfileID: &p.ID,
		TrafficMultiplier: ptr(2.0)})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.InboundIDs) != 3 {
		t.Fatalf("a node runs all its profile's inbounds by default: %v", n.InboundIDs)
	}
	_, err = e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "x", Address: "1.2.3.4", Key: "asnode1.broken"})
	wantCode(t, err, "key:invalid")

	// Access: the vless group gives only the VLESS inbound.
	vg, err := e.s.CreateGroup(e.ctx, e.owner, GroupInput{Name: "vless-only", InboundIDs: []int64{vlessID}})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string, groups ...int64) *User {
		u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: name, TrafficLimitBytes: 10 * gib, Days: 30, GroupIDs: groups})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	all := mk("everything")          // default group: all inbounds
	onlyVless := mk("vonly", vg.ID)  // one inbound
	off := mk("switched-off", vg.ID) // disabled below
	hold, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "waiting", Days: 30, OnHold: true, TrafficLimitBytes: gib, GroupIDs: []int64{vg.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UpdateUser(e.ctx, e.owner, off.ID, UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}

	st, hash, err := e.s.DesiredState(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(tag string) []int64 {
		var out []int64
		for _, c := range st.Clients[tag] {
			out = append(out, c.ID)
		}
		return out
	}
	if got := fmt.Sprint(ids("vless-reality")); got != fmt.Sprint([]int64{all.ID, onlyVless.ID, hold.ID}) {
		t.Fatalf("vless clients %s", got)
	}
	if got := fmt.Sprint(ids("trojan-ws2")); got != fmt.Sprint([]int64{all.ID}) {
		t.Fatalf("trojan clients %s", got)
	}
	if !strings.Contains(string(st.Config), "local-socks") {
		t.Fatal("inbounds without users must stay in the config")
	}

	// Running fewer inbounds drops the others from the config.
	if _, err := e.s.UpdateNode(e.ctx, e.owner, n.ID, NodeInput{Name: "de-1", Address: "203.0.113.10", ProfileID: &p.ID, InboundIDs: []int64{trojanID}}); err != nil {
		t.Fatal(err)
	}
	st2, hash2, _ := e.s.DesiredState(e.ctx, n.ID)
	if hash2 == hash || strings.Contains(string(st2.Config), "vless-reality") {
		t.Fatalf("node config still has the VLESS inbound")
	}
	if _, err := e.s.UpdateNode(e.ctx, e.owner, n.ID, NodeInput{Name: "de-1", Address: "203.0.113.10", ProfileID: &p.ID}); err != nil {
		t.Fatal(err)
	}

	// A suspended reseller's users leave the node.
	usage := policy.PoolUsage
	suspend := policy.ExhaustSuspendUsers
	r := e.reseller(e.owner, "susp", ptr(gib), policy.Limits{PoolMode: &usage, OnExhaustion: &suspend, Groups: &policy.IDSet{vg.ID}})
	ru, err := e.s.CreateUser(e.ctx, r, UserInput{Username: "resold", TrafficLimitBytes: gib, Days: 30, GroupIDs: []int64{vg.ID}})
	if err != nil {
		t.Fatal(err)
	}
	has := func(id int64) bool {
		st, _, _ := e.s.DesiredState(e.ctx, n.ID)
		for _, c := range st.Clients["vless-reality"] {
			if c.ID == id {
				return true
			}
		}
		return false
	}
	if !has(ru.ID) {
		t.Fatal("reseller user missing")
	}
	e.s.DB.Exec(e.ctx, "UPDATE admins SET pool_used_bytes = pool_bytes WHERE id = $1", r.ID) //nolint:errcheck
	if has(ru.ID) {
		t.Fatal("an exhausted reseller that suspends users still has them on the node")
	}
}

func TestTrafficAccountingAndMaintenance(t *testing.T) {
	e := setup(t)
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "main", Config: json.RawMessage(profileConfig(`[]`))})
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "n1", Address: "203.0.113.10", Key: e.nodeKey(), ProfileID: &p.ID, TrafficMultiplier: ptr(2.0)})
	if err != nil {
		t.Fatal(err)
	}
	usage := policy.PoolUsage
	r := e.reseller(e.owner, "usage", ptr(100*gib), policy.Limits{PoolMode: &usage, Groups: &policy.IDSet{1}})
	u, err := e.s.CreateUser(e.ctx, r, UserInput{Username: "heavy", TrafficLimitBytes: 3 * gib, Days: 10, OnHold: true, GroupIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}

	report := TrafficReport{Batch: 1, Users: map[int64]engine.Traffic{u.ID: {Up: gib / 2, Down: gib}}, Online: map[int64][]string{u.ID: {"198.51.100.1"}}}
	if err := e.s.ApplyTraffic(e.ctx, n.ID, report); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ApplyTraffic(e.ctx, n.ID, report); err != nil { // the same batch again
		t.Fatal(err)
	}
	got, _ := e.s.GetUser(e.ctx, e.owner, u.ID)
	if got.TrafficUsedBytes != 3*gib || got.LifetimeUsedBytes != 3*gib {
		t.Fatalf("used %d lifetime %d (want 3 GiB once, with the 2x multiplier)", got.TrafficUsedBytes, got.LifetimeUsedBytes)
	}
	if got.FirstUsedAt == nil || got.ExpireAt == nil || got.ExpireAt.Sub(*got.FirstUsedAt) != 10*24*time.Hour {
		t.Fatalf("the first connection must start the 10 days: %+v", got)
	}
	if got.Status != policy.StatusLimited || got.LastOnlineAt == nil {
		t.Fatalf("status %s", got.Status)
	}
	if pool := e.pool(r.ID); pool.Used != 3*gib {
		t.Fatalf("usage pool charged %d", pool.Used)
	}
	node, _ := e.s.GetNode(e.ctx, e.owner, n.ID)
	if node.TrafficUpBytes != gib/2 || node.TrafficDownBytes != gib || node.OnlineUsers != 1 {
		t.Fatalf("node totals are the real traffic: %+v", node)
	}
	var hours int
	e.s.DB.QueryRow(e.ctx, "SELECT count(*) FROM user_usage WHERE user_id = $1", u.ID).Scan(&hours) //nolint:errcheck
	if hours != 1 {
		t.Fatalf("hourly usage rows %d", hours)
	}

	// Maintenance: an expired user, a due reset and a next plan.
	plan, _ := e.s.CreatePlan(e.ctx, e.owner, PlanInput{Name: "renewal", TrafficLimitBytes: 20 * gib, DurationDays: 30})
	exp, _ := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "old", TrafficLimitBytes: gib, Days: 1})
	resetMe, _ := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "daily", TrafficLimitBytes: gib, Days: 30, ResetStrategy: policy.ResetDay})
	next, _ := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "renews", TrafficLimitBytes: gib, Days: 30, NextPlanID: &plan.ID})
	e.s.DB.Exec(e.ctx, "UPDATE users SET expire_at = now() - interval '1 minute' WHERE id = $1", exp.ID)                                                      //nolint:errcheck
	e.s.DB.Exec(e.ctx, "UPDATE users SET traffic_used_bytes = $2, status = 'limited', created_at = now() - interval '3 days' WHERE id = $1", resetMe.ID, gib) //nolint:errcheck
	e.s.DB.Exec(e.ctx, "UPDATE users SET traffic_used_bytes = $2, status = 'limited' WHERE id = $1", next.ID, gib)                                            //nolint:errcheck
	if err := e.s.Maintenance(e.ctx); err != nil {
		t.Fatal(err)
	}
	if x, _ := e.s.GetUser(e.ctx, e.owner, exp.ID); x.Status != policy.StatusExpired {
		t.Fatalf("expired user is %s", x.Status)
	}
	if x, _ := e.s.GetUser(e.ctx, e.owner, resetMe.ID); x.Status != policy.StatusActive || x.TrafficUsedBytes != 0 || x.LastResetAt == nil {
		t.Fatalf("daily reset %+v", x)
	}
	if x, _ := e.s.GetUser(e.ctx, e.owner, next.ID); x.Status != policy.StatusActive || x.TrafficLimitBytes != 20*gib ||
		x.NextPlanID != nil || x.PlanID == nil || *x.PlanID != plan.ID {
		t.Fatalf("next plan %+v", x)
	}
	// A next plan set by hand: traffic and days only, other settings kept.
	custom, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "custom", TrafficLimitBytes: gib, Days: 30, DeviceLimit: 3,
		NextPlan: &CustomPlan{TrafficLimitBytes: 7 * gib, DurationDays: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if custom.NextPlan == nil || custom.NextPlan.TrafficLimitBytes != 7*gib {
		t.Fatalf("custom next plan not saved: %+v", custom.NextPlan)
	}
	if _, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "both", TrafficLimitBytes: gib, Days: 30, NextPlanID: &plan.ID,
		NextPlan: &CustomPlan{TrafficLimitBytes: gib}}); KindOf(err) != KindInvalid {
		t.Fatalf("a ready and a custom next plan together: %v", err)
	}
	e.s.DB.Exec(e.ctx, "UPDATE users SET traffic_used_bytes = $2, status = 'limited' WHERE id = $1", custom.ID, gib) //nolint:errcheck
	if err := e.s.Maintenance(e.ctx); err != nil {
		t.Fatal(err)
	}
	if x, _ := e.s.GetUser(e.ctx, e.owner, custom.ID); x.Status != policy.StatusActive || x.TrafficLimitBytes != 7*gib ||
		x.TrafficUsedBytes != 0 || x.NextPlan != nil || x.DeviceLimit != 3 || x.ExpireAt == nil {
		t.Fatalf("custom next plan applied %+v", x)
	}

	// A second run changes nothing more.
	if err := e.s.Maintenance(e.ctx); err != nil {
		t.Fatal(err)
	}
	if x, _ := e.s.GetUser(e.ctx, e.owner, resetMe.ID); x.ResetCount != 0 {
		t.Fatalf("automatic resets do not count against the manual limit: %d", x.ResetCount)
	}
}

func TestSubscriptionLinks(t *testing.T) {
	e := setup(t)
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "main", Config: json.RawMessage(profileConfig(`[]`))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "Frankfurt", Address: "203.0.113.10", Key: e.nodeKey(), ProfileID: &p.ID}); err != nil {
		t.Fatal(err)
	}
	var trojanID int64
	for _, in := range p.Inbounds {
		if in.Tag == "trojan-ws" {
			trojanID = in.ID
		}
	}
	if _, err := e.s.SaveHost(e.ctx, e.owner, Host{InboundID: trojanID, Remark: "CDN", Address: "cdn.example.com", SNI: "cdn.example.com",
		HostHeader: "cdn.example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "subscriber", TrafficLimitBytes: gib, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := e.s.Subscription(e.ctx, u.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	if sub.Blocked != "" || len(sub.Links) != 3 {
		t.Fatalf("links %v blocked %q", sub.Links, sub.Blocked)
	}
	specs := map[outbound.Protocol]*outbound.Spec{}
	for _, l := range sub.Links {
		s, err := outbound.ParseLink(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		specs[s.Protocol] = s
	}
	v := specs[outbound.VLESS]
	pub, _ := xrayconf.RealityPublicKey(realityPriv)
	if v == nil || v.Server != "203.0.113.10" || v.Port != 443 || v.UUID != u.VlessUUID || v.Flow != "xtls-rprx-vision" ||
		!v.TLS.Reality || v.TLS.PublicKey != pub || v.TLS.ServerName != "www.microsoft.com" || v.TLS.ShortID != "6ba85179e30d4fc2" ||
		v.Remark != "Frankfurt vless-reality" {
		t.Fatalf("vless link %+v %+v", v, v.TLS)
	}
	tj := specs[outbound.Trojan]
	if tj == nil || tj.Server != "cdn.example.com" || tj.Port != 8443 || tj.Password != u.TrojanPassword ||
		tj.Transport.Path != "/tj" || tj.Transport.Host != "cdn.example.com" || tj.Remark != "CDN" {
		t.Fatalf("trojan link %+v", tj)
	}
	ss := specs[outbound.Shadowsocks]
	if ss == nil || !strings.HasPrefix(ss.Password, "AAAAAAAAAAAAAAAAAAAAAA==:") {
		t.Fatalf("shadowsocks 2022 link must carry the server key: %+v", ss)
	}
	if issues := ss.Validate(); HasErrors(issues) {
		t.Fatalf("shadowsocks link invalid: %v", issues)
	}
	userKey, _ := base64.StdEncoding.DecodeString(strings.SplitN(ss.Password, ":", 2)[1])
	if len(userKey) != 16 {
		t.Fatalf("aes-128 user key is %d bytes", len(userKey))
	}

	if _, err := e.s.UpdateUser(e.ctx, e.owner, u.ID, UserPatch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	sub, _ = e.s.Subscription(e.ctx, u.SubToken)
	if sub.Blocked == "" || len(sub.Links) != 1 || !strings.Contains(sub.Links[0], "127.0.0.1:1") {
		t.Fatalf("disabled user gets %v", sub.Links)
	}
	if _, err := e.s.Subscription(e.ctx, "nope-nope"); KindOf(err) != KindNotFound {
		t.Fatalf("unknown token: %v", err)
	}
}

// HasErrors is re-exported for the test above.
var HasErrors = outbound.HasErrors

// TestTrafficBatchesCountOnce covers the node's traffic log: every batch is
// charged once however often it comes, a later batch alone is charged when
// an earlier one was already saved (two syncs overlapping), a reinstalled
// node's new log is counted from its start, and the limits a node enforces
// show what is left in the node's real bytes.
func TestTrafficBatchesCountOnce(t *testing.T) {
	e := setup(t)
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "p", Config: json.RawMessage(profileConfig(`[]`))})
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "n", Address: "203.0.113.11", Key: e.nodeKey(), ProfileID: &p.ID, TrafficMultiplier: ptr(2.0)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "batches", TrafficLimitBytes: 100 << 20, Days: 10, IPLimit: 2, SpeedDownMbps: 8})
	if err != nil {
		t.Fatal(err)
	}
	used := func() int64 {
		got, _ := e.s.GetUser(e.ctx, e.owner, u.ID)
		return got.TrafficUsedBytes
	}
	b := func(n uint64, bytes int64) nodeapi.TrafficBatch {
		return nodeapi.TrafficBatch{N: n, Users: map[int64]engine.Traffic{u.ID: {Down: bytes}}}
	}
	apply := func(r TrafficReport) {
		t.Helper()
		if err := e.s.ApplyTraffic(e.ctx, n.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	apply(TrafficReport{Epoch: "a", Batches: []nodeapi.TrafficBatch{b(10, 1000)}})
	apply(TrafficReport{Epoch: "a", Batches: []nodeapi.TrafficBatch{b(10, 1000), b(11, 500)}}) // 10 again with 11
	apply(TrafficReport{Epoch: "a", Batches: []nodeapi.TrafficBatch{b(10, 1000), b(11, 500)}}) // the whole report again
	if got := used(); got != 2*1500 {
		t.Fatalf("used %d, want each batch once with the 2x multiplier (3000)", got)
	}
	apply(TrafficReport{Epoch: "b", Batches: []nodeapi.TrafficBatch{b(3, 100)}}) // a new log starts low
	if got := used(); got != 3000+200 {
		t.Fatalf("a reinstalled node's traffic: used %d", got)
	}
	var batch int64
	var epoch string
	e.s.DB.QueryRow(e.ctx, "SELECT traffic_batch, traffic_epoch FROM nodes WHERE id = $1", n.ID).Scan(&batch, &epoch) //nolint:errcheck
	if batch != 3 || epoch != "b" {
		t.Fatalf("stored batch %d epoch %q", batch, epoch)
	}
	// A node before batches: the sum since its last saved report.
	apply(TrafficReport{Batch: 7, Users: map[int64]engine.Traffic{u.ID: {Up: 50}}})
	apply(TrafficReport{Batch: 7, Users: map[int64]engine.Traffic{u.ID: {Up: 50}}})
	if got := used(); got != 3200+100 {
		t.Fatalf("legacy report: used %d", got)
	}

	limits, err := e.s.NodeLimits(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	l, ok := limits[u.ID]
	if !ok || l.Quota == nil || l.IPs != 2 || l.SpeedDown != 1_000_000 || l.Expire == 0 {
		t.Fatalf("limits %+v", l)
	}
	if want := int64((100<<20)-3300) / 2; *l.Quota != want {
		t.Fatalf("quota %d, want what is left halved by the 2x multiplier: %d", *l.Quota, want)
	}
}
