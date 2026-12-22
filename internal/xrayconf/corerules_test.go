package xrayconf

import (
	"encoding/json"
	"testing"
)

func TestExpandCoreRules(t *testing.T) {
	cfg := []byte(`{
		"inbounds": [
			{"tag": "vl", "protocol": "vless", "port": 443},
			{"tag": "ov", "protocol": "openvpn", "port": 1194},
			{"tag": "wg", "protocol": "wireguard", "port": 51820},
			{"tag": "awg", "protocol": "wireguard", "port": 51821, "_asp": {"obfs": {"enabled": true}}},
			{"tag": "hy", "protocol": "singbox", "port": 8443},
			{"tag": "local", "protocol": "socks", "port": 1080}],
		"routing": {"rules": [
			{"outboundTag": "psiphon", "_asp": {"cores": ["openvpn", "amnezia"]}},
			{"outboundTag": "warp", "inboundTag": ["vl"], "_asp": {"cores": ["singbox"]}},
			{"outboundTag": "direct", "_asp": {"cores": ["wireguard"]}, "domain": ["geosite:ir"]},
			{"outboundTag": "block", "_asp": {"cores": ["nothing-here"]}},
			{"outboundTag": "direct", "ip": ["geoip:ir"]}]}}`)
	out, err := ExpandCoreRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Routing struct {
			Rules []struct {
				InboundTag []string `json:"inboundTag"`
				Disabled   bool     `json:"_aspDisabled"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	r := root.Routing.Rules
	want := [][]string{{"awg", "ov"}, {"hy", "vl"}, {"wg"}}
	for i, w := range want {
		if len(r[i].InboundTag) != len(w) {
			t.Fatalf("rule %d: %v, want %v", i, r[i].InboundTag, w)
		}
		for j := range w {
			if r[i].InboundTag[j] != w[j] {
				t.Fatalf("rule %d: %v, want %v", i, r[i].InboundTag, w)
			}
		}
	}
	if !r[3].Disabled {
		t.Fatal("a rule for a core the node does not run must be switched off")
	}
	if r[4].InboundTag != nil || r[4].Disabled {
		t.Fatal("a rule without cores stays as it is")
	}
}
