package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHintsReachLinksNotXray(t *testing.T) {
	priv, _, _ := NewRealityKeys()
	cfg := `{"inbounds": [{"tag": "r", "port": 443, "protocol": "vless", "settings": {"decryption": "none"},
	  "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"target": "a.com:443", "serverNames": ["a.com"],
	   "privateKey": "` + priv + `", "shortIds": ["ab12"]}},
	  "_asp": {"fingerprint": "safari", "spiderX": "/s", "mldsa65Verify": "VERIFYKEY"}},
	 {"tag": "t", "port": 8443, "protocol": "trojan", "settings": {}, "streamSettings": {"network": "ws", "security": "tls",
	  "tlsSettings": {"serverName": "b.com", "certificates": [{"certificateFile": "/c", "keyFile": "/k"}]}, "wsSettings": {"path": "/w"}},
	  "_asp": {"echConfigList": "ECHLIST", "pinnedPeerCertSha256": "PIN", "sni": "cdn.b.com"}}],
	 "outbounds": [{"protocol": "freedom"}, {"protocol": "blackhole", "tag": "off", "_aspDisabled": true}],
	 "routing": {"rules": [{"type": "field", "ip": ["1.1.1.1"], "outboundTag": "off", "_aspDisabled": true}, {"type": "field", "port": "53", "outboundTag": "direct", "_aspComment": "x"}]}}`
	stripped, inbounds, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stripped), "_asp") || strings.Contains(string(stripped), "1.1.1.1") || strings.Contains(string(stripped), `"off"`) {
		t.Fatalf("panel keys or switched-off items reached Xray: %s", stripped)
	}
	var root map[string]json.RawMessage
	json.Unmarshal(stripped, &root) //nolint:errcheck
	if !strings.Contains(string(root["routing"]), `"53"`) {
		t.Fatal("an enabled rule was dropped")
	}
	c := Client{ID: 1, UUID: "d342d11e-d424-4583-b36e-524ab1f0afa4", Password: "pw"}
	s, err := ClientSpec(&inbounds[0], c, "1.2.3.4", 443)
	if err != nil {
		t.Fatal(err)
	}
	link, _ := s.ToLink()
	for _, want := range []string{"fp=safari", "spx=%2Fs", "pqv=VERIFYKEY", "sid=ab12"} {
		if !strings.Contains(link, want) {
			t.Fatalf("%s missing in %s", want, link)
		}
	}
	s, err = ClientSpec(&inbounds[1], c, "1.2.3.4", 8443)
	if err != nil {
		t.Fatal(err)
	}
	link, _ = s.ToLink()
	for _, want := range []string{"sni=cdn.b.com", "ech=ECHLIST", "pcs=PIN"} {
		if !strings.Contains(link, want) {
			t.Fatalf("%s missing in %s", want, link)
		}
	}
	// VLESS Encryption needs the client half in the hints.
	enc := `{"inbounds": [{"tag": "e", "port": 1, "protocol": "vless", "settings": {"decryption": "mlkem768x25519plus.native.600s.KEY"}}]}`
	_, ins, _ := Parse([]byte(enc))
	if _, err := ClientSpec(&ins[0], c, "h", 1); err == nil {
		t.Fatal("encryption without the client key must fail")
	}
}

func TestPanelKeepsItsKeys(t *testing.T) {
	cfg := `{"inbounds": [{"tag": "e", "port": 1, "protocol": "vless", "settings": {"decryption": "none", "clients": [{"id": "x"}]}, "_asp": {"encryption": "K"}}],
	 "routing": {"rules": [{"outboundTag": "b", "_aspDisabled": true}]}}`
	kept, _, err := ParseForPanel([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	s := string(kept)
	if !strings.Contains(s, `"_asp":{"encryption":"K"}`) || !strings.Contains(s, "_aspDisabled") || strings.Contains(s, "clients") {
		t.Fatalf("stored config: %s", s)
	}
}

func TestTrafficMultiplierHint(t *testing.T) {
	for raw, want := range map[string]float64{
		`{"tag":"a"}`: 1,
		`{"tag":"a","_asp":{"trafficMultiplier":2.5}}`: 2.5,
		`{"tag":"a","_asp":{"trafficMultiplier":0}}`:   0,
		`{"tag":"a","_asp":{"trafficMultiplier":-1}}`:  1,
		`{"tag":"a","_asp":{"trafficMultiplier":500}}`: 1,
	} {
		in := Inbound{Raw: []byte(raw)}
		if got := in.TrafficMultiplier(); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestCheckWGSubnet(t *testing.T) {
	for s, ok := range map[string]bool{
		"10.112.0.0/12": true, "10.8.0.0/16": true, "100.64.0.0/10": true, "172.16.0.0/12": true,
		"10.0.0.0/24": false, "10.0.0.5/16": false, "8.8.0.0/16": false, "fd00::/64": false, "x": false,
	} {
		if _, err := checkWGSubnet(s); (err == nil) != ok {
			t.Errorf("%s: err %v, want ok=%v", s, err, ok)
		}
	}
}

func TestWGObfsHint(t *testing.T) {
	in := Inbound{Protocol: WireGuard, Raw: []byte(`{"_asp":{"obfs":{"enabled":true,"jc":4,"jmin":40,"jmax":70,"s1":20,"s2":30,
		"h1":1001,"h2":1002,"h3":1003,"h4":1004,"i":["<r 64>"]}}}`)}
	o := in.WGObfs()
	if o == nil || o.H4 != 1004 || o.I[0] != "<r 64>" || o.check() != nil {
		t.Fatalf("obfs %+v", o)
	}
	if lines := o.ClientLines(); !strings.Contains(lines, "S1 = 20\n") || !strings.Contains(lines, "I1 = <r 64>\n") {
		t.Fatalf("client lines %q", lines)
	}
	off := Inbound{Protocol: WireGuard, Raw: []byte(`{"_asp":{"obfs":{"enabled":false,"h1":5}}}`)}
	if off.WGObfs() != nil {
		t.Fatal("disabled obfs returned")
	}
	bad := &WGObfs{Enabled: true, S1: 10, S2: 66, H1: 5, H2: 6, H3: 7, H4: 8}
	if bad.check() == nil {
		t.Fatal("same handshake sizes accepted")
	}
	conf := WireGuardConf("priv", "10.0.0.2/32", "pub", "1.2.3.4:51820", 0, nil, o)
	if !strings.Contains(conf, "MTU = 1280\nJc = 4\n") || !strings.Contains(conf, "\n\n[Peer]") {
		t.Fatalf("conf:\n%s", conf)
	}
}

// AmneziaWG apps refuse a file with more than 1000 bytes in one tag.
func TestSplitRandomTags(t *testing.T) {
	for _, c := range [][2]string{
		{"<b 0xc3><r 8><b 0x00><r 1232>", "<b 0xc3><r 8><b 0x00><r 1000><r 232>"},
		{"<r 1000>", "<r 1000>"},
		{"<rc 2500>", "<rc 1000><rc 1000><rc 500>"},
		{"<b 0x1232>", "<b 0x1232>"},
	} {
		if got := splitRandomTags(c[0]); got != c[1] {
			t.Errorf("%s: got %s, want %s", c[0], got, c[1])
		}
	}
	o := &WGObfs{Enabled: true, I: [5]string{"<r 1232>"}}
	if s := o.ClientLines(); !strings.Contains(s, "I1 = <r 1000><r 232>\n") {
		t.Errorf("client lines %q", s)
	}
}

// The panel refuses settings a node could not run; the node itself still
// accepts what an older panel sent.
func TestPanelHintsChecked(t *testing.T) {
	cfg := `{"inbounds":[{"tag":"wg","port":51820,"protocol":"wireguard","settings":{"secretKey":"` + testWGKey + `"},
		"_asp":{"subnet":"10.0.0.0/24"}}]}`
	if _, _, err := ParseForPanel([]byte(cfg)); err == nil || !strings.Contains(err.Error(), "/16") {
		t.Fatalf("small range accepted by the panel: %v", err)
	}
	if _, _, err := Parse([]byte(cfg)); err != nil {
		t.Fatalf("the node refused a range it ran before: %v", err)
	}
	mult := `{"inbounds":[{"tag":"v","port":443,"protocol":"vless","settings":{},"_asp":{"trafficMultiplier":101}}]}`
	if _, _, err := ParseForPanel([]byte(mult)); err == nil {
		t.Fatal("multiplier 101 accepted")
	}
}

// testWGKey is a WireGuard private key for tests.
const testWGKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
