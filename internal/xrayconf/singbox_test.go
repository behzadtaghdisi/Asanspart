package xrayconf

import (
	"strings"
	"testing"
)

func TestSingBoxInbounds(t *testing.T) {
	cfg := []byte(`{"inbounds": [
		{"tag": "hy2", "port": 8443, "protocol": "singbox", "settings": {"type": "Hysteria2", "users": [{"name": "x"}],
		 "tls": {"enabled": true, "server_name": "hy.example.com", "_aspCertId": 3}, "obfs": {"type": "salamander", "password": "ob"}, "up_mbps": 200}},
		{"tag": "tuic", "port": 8444, "protocol": "singbox", "settings": {"type": "tuic", "congestion_control": "bbr", "tls": {"enabled": true, "server_name": "t.example.com"}}},
		{"tag": "any", "port": 8445, "protocol": "singbox", "settings": {"type": "anytls", "tls": {"enabled": true}}, "_asp": {"sni": "a.example.com"}},
		{"tag": "nv", "port": 8446, "protocol": "singbox", "settings": {"type": "naive", "tls": {"enabled": true, "server_name": "n.example.com"}}}
	]}`)
	_, ins, err := ParseForPanel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := Client{ID: 7, UUID: "d342d11e-d424-4583-b36e-524ab1f0afa4", Password: "secret"}
	want := map[string][]string{
		"hy2":  {"hysteria2://secret@1.2.3.4:8443/?", "sni=hy.example.com", "obfs=salamander", "obfs-password=ob", "downmbps=200"},
		"tuic": {"tuic://d342d11e-d424-4583-b36e-524ab1f0afa4:secret@1.2.3.4:8444?", "congestion_control=bbr", "alpn=h3", "sni=t.example.com"},
		"any":  {"anytls://secret@1.2.3.4:8445/?", "sni=a.example.com"},
		"nv":   {"naive+https://7:secret@1.2.3.4:8446", "sni=n.example.com"},
	}
	for _, in := range ins {
		if !in.Managed() || in.Protocol != SingBox || !in.WantsSingBox() {
			t.Fatalf("%s not a managed sing-box inbound", in.Tag)
		}
		if strings.Contains(string(in.Raw), `"users"`) {
			t.Fatalf("%s kept its users", in.Tag)
		}
		if in.Security != "tls" || in.Network != in.SingBoxType() {
			t.Fatalf("%s: %s/%s", in.Tag, in.Network, in.Security)
		}
		spec, err := ClientSpec(&in, c, "1.2.3.4", in.Port)
		if err != nil {
			t.Fatalf("%s: %v", in.Tag, err)
		}
		link, err := spec.ToLink()
		if err != nil {
			t.Fatalf("%s: %v", in.Tag, err)
		}
		for _, w := range want[in.Tag] {
			if !strings.Contains(link, w) {
				t.Errorf("%s link %q lacks %q", in.Tag, link, w)
			}
		}
	}
	if u := string(ClientJSON(&ins[1], c)); !strings.Contains(u, `"uuid":"d342d11e`) || !strings.Contains(u, `"name":"7"`) {
		t.Fatalf("tuic user %s", u)
	}
	if u := string(ClientJSON(&ins[3], c)); !strings.Contains(u, `"username":"7"`) {
		t.Fatalf("naive user %s", u)
	}
	for _, bad := range []string{
		`{"inbounds":[{"tag":"a","port":1,"protocol":"singbox","settings":{"type":"vmess"}}]}`,
		`{"inbounds":[{"tag":"a","port":1,"protocol":"singbox","settings":{"type":"hysteria2"}}]}`,
		`{"inbounds":[{"tag":"a","port":1,"protocol":"singbox","settings":{"type":"anytls","tls":{"enabled":true,"reality":{"enabled":true}}}}]}`,
	} {
		if _, _, err := ParseForPanel([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestWireGuardOnSingBox(t *testing.T) {
	cfg := []byte(`{"inbounds": [{"tag": "wg", "port": 51820, "protocol": "wireguard",
		"settings": {"secretKey": "SDzbn0X2rzLj40nYfEPSHPKY82ARdvhgdEznEPzOPks="}, "_asp": {"engine": "singbox", "subnet": "10.66.0.0/16"}}]}`)
	_, ins, err := ParseForPanel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !ins[0].WantsSingBox() {
		t.Fatal("engine not read")
	}
	peer := string(SingBoxPeer(&ins[0], Client{ID: 7, SSKey: "k"}))
	if !strings.Contains(peer, `"public_key"`) || !strings.Contains(peer, `"allowed_ips":["10.66.`) {
		t.Fatalf("peer %s", peer)
	}
	k, err := WGPrivateStd("SDzbn0X2rzLj40nYfEPSHPKY82ARdvhgdEznEPzOPks")
	if err != nil || k != "SDzbn0X2rzLj40nYfEPSHPKY82ARdvhgdEznEPzOPks=" {
		t.Fatalf("key %q %v", k, err)
	}
	obfs := []byte(`{"inbounds": [{"tag": "wg", "port": 51820, "protocol": "wireguard",
		"settings": {"secretKey": "SDzbn0X2rzLj40nYfEPSHPKY82ARdvhgdEznEPzOPks="}, "_asp": {"engine": "singbox", "subnet": "10.66.0.0/16",
		"obfs": {"enabled": true, "jc": 3, "jmin": 40, "jmax": 70, "s1": 10, "s2": 20, "h1": 5, "h2": 6, "h3": 7, "h4": 8}}}]}`)
	if _, _, err := ParseForPanel(obfs); err == nil {
		t.Fatal("AmneziaWG on sing-box accepted")
	}
}
