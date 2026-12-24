package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDNSHijackOnlyWithNoUDPOutbound(t *testing.T) {
	withPsiphon := []byte(`{
		"inbounds": [
			{"tag": "ovpn", "port": 1194, "protocol": "openvpn", "settings": {"proto": "udp"}},
			{"tag": "vless-in", "port": 443, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [
			{"tag": "psiphon-us", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 41031}]}},
			{"tag": "direct", "protocol": "freedom"}],
		"routing": {"rules": [{"type": "field", "inboundTag": ["ovpn"], "outboundTag": "psiphon-us"}]}}`)
	base, _, err := prepare(withPsiphon)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
		DNS json.RawMessage `json:"dns"`
	}
	if err := json.Unmarshal(base, &root); err != nil {
		t.Fatal(err)
	}
	if root.Outbounds[0].Tag != "psiphon-us" {
		t.Fatal("the first outbound (Xray's default) must stay first")
	}
	last := root.Outbounds[len(root.Outbounds)-1]
	if last.Tag != dnsOutTag || last.Protocol != "dns" {
		t.Fatalf("no DNS outbound: %+v", root.Outbounds)
	}
	first := root.Routing.Rules[0]
	if first["outboundTag"] != dnsOutTag || first["port"] != "53" || first["network"] != "udp" {
		t.Fatalf("the DNS rule must come first: %v", first)
	}
	// Psiphon is the default outbound here, so every inbound may meet it.
	if tags, _ := first["inboundTag"].([]any); len(tags) != 2 {
		t.Fatalf("the DNS rule must cover the user inbounds: %v", first["inboundTag"])
	}
	// Xray's own queries follow the users to Psiphon.
	if tags, _ := root.Routing.Rules[1]["inboundTag"].([]any); len(tags) != 2 || tags[1] != dnsInTag {
		t.Fatalf("the rule to Psiphon must take the DNS queries: %v", root.Routing.Rules[1])
	}
	if !strings.Contains(string(root.DNS), "dns-query") {
		t.Fatalf("no DNS servers: %s", root.DNS)
	}

	plain := []byte(`{"inbounds": [{"tag": "vless-in", "port": 443, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]}`)
	base, _, err = prepare(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(base), dnsOutTag) {
		t.Fatal("a config whose outbounds all carry UDP is left as it is")
	}
}

// Only inbounds whose DNS would reach Psiphon are hijacked: the others keep
// working when Psiphon is down.
func TestDNSHijackLeavesOtherInboundsAlone(t *testing.T) {
	config := func(routing string) []byte {
		return []byte(`{
		"inbounds": [
			{"tag": "ovpn", "port": 1194, "protocol": "openvpn", "settings": {"proto": "udp"}},
			{"tag": "vless-in", "port": 443, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "psiphon-us", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 41031}]}}],
		"routing": ` + routing + `}`)
	}
	hijacked := func(routing string) string {
		base, _, err := prepare(config(routing))
		if err != nil {
			t.Fatal(err)
		}
		again, _, _ := prepare(config(routing))
		if string(base) != string(again) {
			t.Fatal("the same config must give the same text")
		}
		var root struct {
			Routing struct {
				Rules []struct {
					RuleTag    string   `json:"ruleTag"`
					InboundTag []string `json:"inboundTag"`
				} `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(base, &root); err != nil {
			t.Fatal(err)
		}
		for _, r := range root.Routing.Rules {
			if r.RuleTag == "asp-dns" {
				return strings.Join(r.InboundTag, ",")
			}
		}
		return ""
	}
	for routing, want := range map[string]string{
		`{"rules": [{"type": "field", "inboundTag": ["ovpn"], "outboundTag": "psiphon-us"}]}`: "ovpn",
		`{"rules": [{"type": "field", "inboundTag": ["ovpn"], "balancerTag": "b"}],
			"balancers": [{"tag": "b", "selector": ["psiphon"]}]}`: "ovpn",
		`{"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "psiphon-us"}]}`:       "ovpn,vless-in",
		`{"rules": [{"type": "field", "domain": ["domain:x.com"], "outboundTag": "psiphon-us"}]}`: "",
		`{"rules": [{"type": "field", "inboundTag": ["ovpn"], "outboundTag": "direct"}]}`:         "",
	} {
		if got := hijacked(routing); got != want {
			t.Errorf("%s: hijacked %q, want %q", routing, got, want)
		}
	}
}
