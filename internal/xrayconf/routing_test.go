package xrayconf

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// TestPanelRoutingRunsInXray checks that what the routing page writes runs
// in Xray: a Psiphon outbound, a rule by user ids, the automatic group with
// its health checks, and the default rule at the end.
func TestPanelRoutingRunsInXray(t *testing.T) {
	cfg := `{
	"inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 31999, "protocol": "vless", "settings": {"decryption": "none", "clients": []}}],
	"outbounds": [
		{"tag": "direct", "protocol": "freedom"},
		{"tag": "block", "protocol": "blackhole"},
		{"tag": "psiphon-us", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 41031}]}, "_asp": {"kind": "psiphon", "country": "US"}},
		{"tag": "de", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}},
		{"tag": "off", "protocol": "socks", "_aspDisabled": true, "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}}
	],
	"routing": {
		"domainStrategy": "IPIfNonMatch",
		"rules": [
			{"type": "field", "ruleTag": "vip", "user": ["12", "40"], "outboundTag": "de", "_asp": {"users": {"12": "ali", "40": "sara"}}},
			{"type": "field", "ruleTag": "block-private", "ip": ["10.0.0.0/8"], "outboundTag": "block"},
			{"type": "field", "ruleTag": "default-route", "network": "tcp,udp", "balancerTag": "auto-fastest", "_asp": {"default": true}}
		],
		"balancers": [{"tag": "auto-fastest", "selector": ["psiphon-us", "de"], "strategy": {"type": "leastPing"}, "fallbackTag": "direct"}]
	},
	"observatory": {"subjectSelector": ["psiphon-us", "de"], "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "1m", "enableConcurrency": true}
	}`
	clean, _, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(clean, []byte("_asp")) || bytes.Contains(clean, []byte(`"off"`)) {
		t.Fatalf("panel keys or switched-off outbounds reach Xray: %s", clean)
	}
	xc, err := serial.LoadJSONConfig(bytes.NewReader(clean))
	if err != nil {
		t.Fatalf("xray refuses the config: %v", err)
	}
	inst, err := core.New(xc)
	if err != nil {
		t.Fatalf("xray cannot build it: %v", err)
	}
	if err := inst.Start(); err != nil && !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("start: %v", err)
	}
	inst.Close()
}
