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
