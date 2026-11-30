package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/behzadtaghdisi/asanspart/internal/warp"
)

// TestTunnelHostsReachVPNFiles checks that a host's address (for a tunnel,
// an Iran server's IP) and port are what users' WireGuard and OpenVPN files
// connect to, and that the node gets OpenVPN's certificates.
func TestTunnelHostsReachVPNFiles(t *testing.T) {
	e := setup(t)
	wgKey, _, _ := warp.NewKey()
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "vpn", Config: json.RawMessage(`{
		"inbounds": [
			{"tag": "wg", "port": 51820, "protocol": "wireguard", "settings": {"secretKey": "` + wgKey + `", "mtu": 1420}},
			{"tag": "ovpn", "port": 1194, "protocol": "openvpn", "settings": {"proto": "udp", "subnet": "10.8.0.0/16"}}],
		"outbounds": [{"protocol": "freedom"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	nd, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "DE", Address: "203.0.113.10", Key: e.nodeKey(), ProfileID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range p.Inbounds {
		if _, err := e.s.SaveHost(e.ctx, e.owner, Host{InboundID: in.ID, Remark: "Iran " + in.Tag, Address: "185.1.2.3", Port: 4000, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	u, err := e.s.CreateUser(e.ctx, e.owner, UserInput{Username: "tunnel-user", TrafficLimitBytes: gib, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := e.s.Subscription(e.ctx, u.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	var wg, ovpn *ConfigFile
	for i := range sub.Files {
		switch sub.Files[i].Kind {
		case "wireguard":
			wg = &sub.Files[i]
		case "openvpn":
			ovpn = &sub.Files[i]
		}
	}
	if wg == nil || !strings.Contains(wg.Content, "Endpoint = 185.1.2.3:4000") || !strings.HasSuffix(wg.Name, ".conf") {
		t.Fatalf("WireGuard file: %+v", wg)
	}
	if ovpn == nil || !strings.Contains(ovpn.Content, "remote 185.1.2.3 4000") || ovpn.Username != "tunnel-user" || ovpn.Password == "" ||
		strings.Contains(ovpn.Content, ovpn.Password) || !strings.HasSuffix(ovpn.Name, ".ovpn") {
		t.Fatalf("OpenVPN file: %+v", ovpn)
	}
	var wgLink bool
	for _, l := range sub.Links {
		if strings.HasPrefix(l, "wireguard://") && strings.Contains(l, "@185.1.2.3:4000") {
			wgLink = true
		}
	}
	if !wgLink {
		t.Fatalf("no WireGuard link to the host: %v", sub.Links)
	}

	// The node gets the OpenVPN server certificate, never the CA's key.
	st, _, err := e.s.DesiredState(e.ctx, nd.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(st.Config)
	if !strings.Contains(cfg, `"tlsCrypt"`) || !strings.Contains(cfg, "BEGIN CERTIFICATE") || strings.Count(cfg, "PRIVATE KEY-----") != 2 {
		t.Fatalf("OpenVPN certificates in the node config: %.300s", cfg)
	}
}

// TestNewInboundReachesNodes: an inbound added to a profile later runs on
// the nodes that run all of the profile, not on a node given a chosen few.
func TestNewInboundReachesNodes(t *testing.T) {
	e := setup(t)
	cfg := func(extra string) json.RawMessage {
		return json.RawMessage(`{"inbounds": [
			{"tag": "a", "port": 1001, "protocol": "vless", "settings": {"decryption": "none"}},
			{"tag": "b", "port": 1002, "protocol": "trojan", "settings": {}}` + extra + `],
			"outbounds": [{"protocol": "freedom"}]}`)
	}
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "p", Config: cfg("")})
	if err != nil {
		t.Fatal(err)
	}
	all, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "all", Address: "203.0.113.1", Key: e.nodeKey(), ProfileID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	few, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "few", Address: "203.0.113.2", Key: e.nodeKey(), ProfileID: &p.ID,
		InboundIDs: []int64{p.Inbounds[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UpdateProfile(e.ctx, e.owner, p.ID, ProfileInput{Name: "p", Config: cfg(`,
			{"tag": "wg", "port": 51820, "protocol": "wireguard", "settings": {"secretKey": "` + mustKey(t) + `"}}`)}); err != nil {
		t.Fatal(err)
	}
	a, _ := e.s.GetNode(e.ctx, e.owner, all.ID)
	f, _ := e.s.GetNode(e.ctx, e.owner, few.ID)
	if len(a.InboundIDs) != 3 {
		t.Fatalf("the node with every inbound did not get the new one: %v", a.InboundIDs)
	}
	if len(f.InboundIDs) != 1 {
		t.Fatalf("the node with a chosen inbound got more: %v", f.InboundIDs)
	}
}

func mustKey(t *testing.T) string {
	k, _, err := warp.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
