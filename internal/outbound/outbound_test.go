package outbound

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	testUUID  = "8a6f3c1e-1111-4222-8333-944455556666"
	wgPriv    = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	wgPub     = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	warpPub   = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	realityPK = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"
	ss2022Key = "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI="
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type linkCase struct {
	name string
	link string
	want *Spec
}

func linkCases() []linkCase {
	return []linkCase{
		{
			name: "vless reality vision",
			link: "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + realityPK + "&sid=6ba85179e30d4fc2&spx=%2F&type=tcp&headerType=none#Reality%20Vision",
			want: &Spec{Protocol: VLESS, Remark: "Reality Vision", Server: "1.2.3.4", Port: 443,
				UUID: "d342d11e-d424-4583-b36e-524ab1f0afa4", Flow: "xtls-rprx-vision",
				Transport: &Transport{Type: "tcp"},
				TLS: &TLS{Reality: true, ServerName: "www.microsoft.com", Fingerprint: "chrome",
					PublicKey: realityPK, ShortID: "6ba85179e30d4fc2", SpiderX: "/"}},
		},
		{
			name: "vless ws tls with separate ed parameter",
			link: "vless://" + testUUID + "@example.com:443?type=ws&security=tls&path=%2Fws&ed=2048&host=cdn.example.com&sni=cdn.example.com&alpn=h2%2Chttp%2F1.1&fp=firefox&allowInsecure=1#WS%20TLS",
			want: &Spec{Protocol: VLESS, Remark: "WS TLS", Server: "example.com", Port: 443, UUID: testUUID,
				Transport: &Transport{Type: "ws", Path: "/ws?ed=2048", Host: "cdn.example.com"},
				TLS:       &TLS{ServerName: "cdn.example.com", ALPN: []string{"h2", "http/1.1"}, Fingerprint: "firefox", Insecure: true}},
		},
		{
			name: "vless xhttp with extra",
			link: "vless://" + testUUID + "@example.com:443?type=xhttp&mode=packet-up&path=%2Fxh&host=example.com&security=tls&sni=example.com&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D#XHTTP",
			want: &Spec{Protocol: VLESS, Remark: "XHTTP", Server: "example.com", Port: 443, UUID: testUUID,
				Transport: &Transport{Type: "xhttp", Path: "/xh", Host: "example.com", Mode: "packet-up",
					Extra: json.RawMessage(`{"xmux":{"maxConcurrency":"16-32"}}`)},
				TLS: &TLS{ServerName: "example.com"}},
		},
		{
			name: "vless grpc on ipv6",
			link: "vless://" + testUUID + "@[2001:db8::1]:8443?type=grpc&serviceName=grpc-svc&mode=multi&security=tls&sni=example.com#gRPC",
			want: &Spec{Protocol: VLESS, Remark: "gRPC", Server: "2001:db8::1", Port: 8443, UUID: testUUID,
				Transport: &Transport{Type: "grpc", ServiceName: "grpc-svc", Mode: "multi"},
				TLS:       &TLS{ServerName: "example.com"}},
		},
		{
			name: "vmess v2rayN json",
			link: "vmess://" + b64(`{"v":"2","ps":"VMess WS","add":"vm.example.com","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/vmws","tls":"tls","sni":"vm.example.com","alpn":"","fp":"chrome"}`),
			want: &Spec{Protocol: VMess, Remark: "VMess WS", Server: "vm.example.com", Port: 443,
				UUID:      "b831381d-6324-4d53-ad4f-8cda48b30811",
				Transport: &Transport{Type: "ws", Path: "/vmws", Host: "vm.example.com"},
				TLS:       &TLS{ServerName: "vm.example.com", Fingerprint: "chrome"}},
		},
		{
			name: "vmess json with numbers and legacy alterId",
			link: "vmess://" + b64(`{"v":2,"ps":"old","add":"1.1.1.1","port":8080,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":64,"net":"tcp","type":"none","host":"","path":"","tls":""}`),
			want: &Spec{Protocol: VMess, Remark: "old", Server: "1.1.1.1", Port: 8080,
				UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", AlterID: 64, Transport: &Transport{Type: "tcp"}},
		},
		{
			name: "vmess url form",
			link: "vmess://b831381d-6324-4d53-ad4f-8cda48b30811@vm.example.com:8443?encryption=aes-128-gcm&type=grpc&serviceName=svc&security=tls&sni=vm.example.com#VMess%20URL",
			want: &Spec{Protocol: VMess, Remark: "VMess URL", Server: "vm.example.com", Port: 8443,
				UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", Method: "aes-128-gcm",
				Transport: &Transport{Type: "grpc", ServiceName: "svc"},
				TLS:       &TLS{ServerName: "vm.example.com"}},
		},
		{
			name: "trojan with escaped password defaults to tls",
			link: "trojan://p%40ss%23word@example.com:443?sni=example.com#Trojan",
			want: &Spec{Protocol: Trojan, Remark: "Trojan", Server: "example.com", Port: 443, Password: "p@ss#word",
				Transport: &Transport{Type: "tcp"}, TLS: &TLS{ServerName: "example.com"}},
		},
		{
			name: "trojan with unescaped base64 password and persian remark",
			link: "trojan://ab/c+d=@example.com:443?security=tls&sni=example.com#%D8%B3%D8%B1%D9%88%D8%B1%20%D8%A2%D9%84%D9%85%D8%A7%D9%86",
			want: &Spec{Protocol: Trojan, Remark: "سرور آلمان", Server: "example.com", Port: 443, Password: "ab/c+d=",
				Transport: &Transport{Type: "tcp"}, TLS: &TLS{ServerName: "example.com"}},
		},
		{
			name: "shadowsocks sip002 base64",
			link: "ss://YWVzLTI1Ni1nY206dGVzdA@192.168.100.1:8888#Example1",
			want: &Spec{Protocol: Shadowsocks, Remark: "Example1", Server: "192.168.100.1", Port: 8888, Method: "aes-256-gcm", Password: "test"},
		},
		{
			name: "shadowsocks 2022 plain userinfo",
			link: "ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example3",
			want: &Spec{Protocol: Shadowsocks, Remark: "Example3", Server: "192.168.100.1", Port: 8888, Method: "2022-blake3-aes-256-gcm", Password: ss2022Key},
		},
		{
			name: "shadowsocks legacy form",
			link: "ss://" + b64("aes-256-cfb:test@192.168.100.1:8888") + "#Legacy",
			want: &Spec{Protocol: Shadowsocks, Remark: "Legacy", Server: "192.168.100.1", Port: 8888, Method: "aes-256-cfb", Password: "test"},
		},
		{
			name: "shadowsocks with obfs plugin",
			link: "ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Example2",
			want: &Spec{Protocol: Shadowsocks, Remark: "Example2", Server: "192.168.100.1", Port: 8888, Method: "aes-128-gcm", Password: "test",
				Plugin: "obfs-local", PluginOpts: "obfs=http;obfs-host=example.com"},
		},
		{
			name: "hysteria2 with port hopping and obfs",
			link: "hysteria2://letmein@example.com:443,20000-30000/?insecure=1&obfs=salamander&obfs-password=gawrgura&pinSHA256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08&sni=real.example.com#Hy2",
			want: &Spec{Protocol: Hysteria2, Remark: "Hy2", Server: "example.com", Port: 443, Ports: "443,20000-30000", Password: "letmein",
				TLS:      &TLS{ServerName: "real.example.com", Insecure: true, PinnedPeerCertSHA256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
				Hysteria: &HysteriaOptions{Obfs: "salamander", ObfsPassword: "gawrgura"}},
		},
		{
			name: "hy2 short scheme without port",
			link: "hy2://secret@example.com?sni=example.com#short",
			want: &Spec{Protocol: Hysteria2, Remark: "short", Server: "example.com", Port: 443, Password: "secret",
				TLS: &TLS{ServerName: "example.com"}},
		},
		{
			name: "hysteria v1",
			link: "hysteria://hy.example.com:36712?protocol=udp&auth=pass123&peer=hy.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=secretobfs#HY1",
			want: &Spec{Protocol: Hysteria, Remark: "HY1", Server: "hy.example.com", Port: 36712, Password: "pass123",
				TLS:      &TLS{ServerName: "hy.example.com", ALPN: []string{"hysteria"}, Insecure: true},
				Hysteria: &HysteriaOptions{Protocol: "udp", Obfs: "xplus", ObfsPassword: "secretobfs", UpMbps: 100, DownMbps: 200}},
		},
		{
			name: "tuic",
			link: "tuic://" + testUUID + ":tuicpass@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=0#TUIC",
			want: &Spec{Protocol: TUIC, Remark: "TUIC", Server: "tuic.example.com", Port: 443, UUID: testUUID, Password: "tuicpass",
				TLS:  &TLS{ServerName: "tuic.example.com", ALPN: []string{"h3"}},
				TUIC: &TUICOptions{CongestionControl: "bbr", UDPRelayMode: "native"}},
		},
		{
			name: "anytls",
			link: "anytls://letmein@example.com/?sni=real.example.com&insecure=1#AnyTLS",
			want: &Spec{Protocol: AnyTLS, Remark: "AnyTLS", Server: "example.com", Port: 443, Password: "letmein",
				TLS: &TLS{ServerName: "real.example.com", Insecure: true}},
		},
		{
			name: "wireguard link escaped",
			link: "wireguard://yAnz5TF%2BlXXJte14tji3zlMNq%2Bhd2rYUIgJBgB3fBmk%3D@162.159.192.1:2408?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=172.16.0.2%2F32%2C2606%3A4700%3A110%3A8f81%3A%3A1%2F128&reserved=1%2C2%2C3&mtu=1280#WARP",
			want: &Spec{Protocol: WireGuard, Remark: "WARP", Server: "162.159.192.1", Port: 2408,
				WireGuard: &WireGuardOptions{PrivateKey: wgPriv, PeerPublicKey: warpPub,
					LocalAddress: []string{"172.16.0.2/32", "2606:4700:110:8f81::1/128"}, MTU: 1280, Reserved: []int{1, 2, 3}}},
		},
		{
			name: "wireguard link unescaped keys",
			link: "wg://" + wgPriv + "@1.2.3.4:51820?publickey=" + warpPub + "&address=10.0.0.2/32",
			want: &Spec{Protocol: WireGuard, Server: "1.2.3.4", Port: 51820,
				WireGuard: &WireGuardOptions{PrivateKey: wgPriv, PeerPublicKey: warpPub, LocalAddress: []string{"10.0.0.2/32"}}},
		},
		{
			name: "socks5 with credentials",
			link: "socks5://user:p%40ss@10.0.0.1:1080#Socks",
			want: &Spec{Protocol: SOCKS, Remark: "Socks", Server: "10.0.0.1", Port: 1080, Username: "user", Password: "p@ss"},
		},
		{
			name: "socks v2rayN base64 credentials",
			link: "socks://dXNlcjpwYXNz@10.0.0.1:1080#S",
			want: &Spec{Protocol: SOCKS, Remark: "S", Server: "10.0.0.1", Port: 1080, Username: "user", Password: "pass"},
		},
		{
			name: "socks4",
			link: "socks4://10.0.0.1:1080",
			want: &Spec{Protocol: SOCKS, Server: "10.0.0.1", Port: 1080, SocksVersion: "4"},
		},
		{
			name: "http proxy",
			link: "http://user:pass@10.0.0.1:8080#H",
			want: &Spec{Protocol: HTTP, Remark: "H", Server: "10.0.0.1", Port: 8080, Username: "user", Password: "pass"},
		},
		{
			name: "https proxy",
			link: "https://user:pass@proxy.example.com:8443?sni=proxy.example.com#HS",
			want: &Spec{Protocol: HTTP, Remark: "HS", Server: "proxy.example.com", Port: 8443, Username: "user", Password: "pass",
				TLS: &TLS{ServerName: "proxy.example.com"}},
		},
		{
			name: "naive",
			link: "naive+https://user:pass@naive.example.com:443#N",
			want: &Spec{Protocol: Naive, Remark: "N", Server: "naive.example.com", Port: 443, Username: "user", Password: "pass", TLS: &TLS{}},
		},
		{
			name: "ssh",
			link: "ssh://root:pw@1.2.3.4:2222#SSH",
			want: &Spec{Protocol: SSH, Remark: "SSH", Server: "1.2.3.4", Port: 2222, Username: "root", Password: "pw"},
		},
	}
}

func TestParseLink(t *testing.T) {
	for _, tc := range linkCases() {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("spec mismatch\n got: %s\nwant: %s", dump(got), dump(tc.want))
			}
		})
	}
}

// TestLinkRoundTrip checks that a parsed link written back with ToLink parses
// to the same Spec.
func TestLinkRoundTrip(t *testing.T) {
	for _, tc := range linkCases() {
		t.Run(tc.name, func(t *testing.T) {
			first, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			link, err := first.ToLink()
			if err != nil {
				t.Fatalf("ToLink: %v", err)
			}
			second, err := ParseLink(link)
			if err != nil {
				t.Fatalf("ParseLink(%s): %v", link, err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("round trip changed the spec\nlink: %s\nfirst:  %s\nsecond: %s", link, dump(first), dump(second))
			}
		})
	}
}

func TestParseLinkErrors(t *testing.T) {
	cases := map[string]string{
		"unknown scheme":         "foo://bar:1",
		"shadowsocksr":           "ssr://abc",
		"missing port":           "vless://" + testUUID + "@example.com?security=none",
		"port out of range":      "vless://" + testUUID + "@example.com:99999",
		"missing uuid":           "vless://@example.com:443",
		"unknown transport":      "vless://" + testUUID + "@example.com:443?type=carrier-pigeon",
		"bad extra json":         "vless://" + testUUID + "@example.com:443?type=xhttp&extra=%7Bbroken",
		"bare ipv6":              "vless://" + testUUID + "@2001:db8::1:443",
		"bad wireguard reserved": "wireguard://" + wgPriv + "@1.2.3.4:51820?publickey=" + wgPub + "&reserved=1,2,300",
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			if s, err := ParseLink(link); err == nil {
				t.Fatalf("expected an error, got %s", dump(s))
			}
		})
	}
	if _, err := ParseLink("foo://bar:1"); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected ErrUnsupportedScheme, got %v", err)
	}
}

func TestWireGuardConf(t *testing.T) {
	conf := `[Interface]
PrivateKey = ` + wgPriv + `
Address = 10.8.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = ` + wgPub + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`
	got, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	want := &Spec{Protocol: WireGuard, Server: "vpn.example.com", Port: 51820, WireGuard: &WireGuardOptions{
		PrivateKey: wgPriv, PeerPublicKey: wgPub, LocalAddress: []string{"10.8.0.2/32", "fd00::2/128"},
		AllowedIPs: []string{"0.0.0.0/0", "::/0"}, MTU: 1420, KeepAlive: 25,
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s\nwant %s", dump(got), dump(want))
	}
	if issues := got.Validate(); HasErrors(issues) {
		t.Fatalf("unexpected issues: %v", issues)
	}

	// The same file as an AmneziaWG config is recognized but not runnable yet.
	amnezia := strings.Replace(conf, "MTU = 1420", "MTU = 1420\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1", 1)
	got, err = Parse(amnezia)
	if err != nil {
		t.Fatal(err)
	}
	if got.WireGuard.Amnezia["jc"] != "4" || got.WireGuard.Amnezia["h1"] != "1" {
		t.Fatalf("amnezia parameters not read: %v", got.WireGuard.Amnezia)
	}
	if !hasCode(got.Validate(), "amnezia_unsupported") {
		t.Fatal("expected amnezia_unsupported")
	}
	if _, err := got.SelectEngine(); err == nil {
		t.Fatal("expected no engine for AmneziaWG")
	}
}

func TestParseAll(t *testing.T) {
	links := []string{linkCases()[0].link, linkCases()[7].link, linkCases()[9].link}

	t.Run("base64 subscription", func(t *testing.T) {
		blob := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
		// Subscriptions are often wrapped at 76 columns.
		var wrapped strings.Builder
		for i := 0; i < len(blob); i += 76 {
			wrapped.WriteString(blob[i:min(i+76, len(blob))] + "\n")
		}
		items := ParseAll(wrapped.String())
		if len(items) != 3 {
			t.Fatalf("expected 3 items, got %d: %+v", len(items), items)
		}
		for _, it := range items {
			if it.Kind != KindLink || it.Spec == nil {
				t.Fatalf("bad item %+v", it)
			}
		}
	})

	t.Run("lines with comments and a subscription url", func(t *testing.T) {
		input := "# my servers\n\n" + links[0] + "\r\n" + links[1] + "\nhttps://sub.example.com/sub/abc123\nnonsense\n"
		items := ParseAll(input)
		kinds := []Kind{}
		for _, it := range items {
			kinds = append(kinds, it.Kind)
		}
		want := []Kind{KindLink, KindLink, KindSubscriptionURL, KindUnknown}
		if !reflect.DeepEqual(kinds, want) {
			t.Fatalf("kinds = %v, want %v", kinds, want)
		}
		if items[3].Error == "" {
			t.Fatal("unknown line should carry an error")
		}
	})

	t.Run("several links on one line", func(t *testing.T) {
		if items := ParseAll(links[0] + " " + links[1]); len(items) != 2 {
			t.Fatalf("expected 2 items, got %d", len(items))
		}
	})

	t.Run("parse rejects several outbounds", func(t *testing.T) {
		if _, err := Parse(strings.Join(links, "\n")); !errors.Is(err, ErrNotSingle) {
			t.Fatalf("expected ErrNotSingle, got %v", err)
		}
		if _, err := Parse("https://sub.example.com/sub/abc123"); err == nil {
			t.Fatal("expected an error for a subscription URL")
		}
	})
}

func TestParseJSON(t *testing.T) {
	t.Run("xray config keeps only proxies", func(t *testing.T) {
		cfg := `{"outbounds":[
			{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]}},
			{"tag":"direct","protocol":"freedom"},
			{"tag":"block","protocol":"blackhole"}]}`
		items := ParseAll(cfg)
		if len(items) != 1 {
			t.Fatalf("expected 1 item, got %d", len(items))
		}
		s := items[0].Spec
		if items[0].Kind != KindXrayJSON || s.Protocol != Raw || s.RawConfig.Engine != EngineXray ||
			s.RawConfig.Protocol != "vless" || s.Server != "x.example.com" || s.Port != 443 || s.Remark != "proxy" {
			t.Fatalf("bad item: %s", dump(items[0]))
		}
		out, err := s.ToXray("renamed")
		if err != nil || out["tag"] != "renamed" || out["protocol"] != "vless" {
			t.Fatalf("ToXray: %v %v", out, err)
		}
		if _, err := s.ToSingbox("x"); !errors.Is(err, ErrUnsupportedByCore) {
			t.Fatalf("expected ErrUnsupportedByCore, got %v", err)
		}
	})

	t.Run("single freedom outbound is kept", func(t *testing.T) {
		s, err := Parse(`{"tag":"fragment","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}}`)
		if err != nil {
			t.Fatal(err)
		}
		if e, err := s.SelectEngine(); err != nil || e != EngineXray {
			t.Fatalf("engine %v %v", e, err)
		}
	})

	t.Run("sing-box config with endpoints", func(t *testing.T) {
		cfg := `{"outbounds":[{"type":"direct","tag":"direct"},
			{"type":"tuic","tag":"t","server":"t.example.com","server_port":443,"uuid":"` + testUUID + `","password":"p"}],
			"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"` + wgPriv + `",
			"peers":[{"address":"1.2.3.4","port":51820,"public_key":"` + wgPub + `"}]}]}`
		items := ParseAll(cfg)
		if len(items) != 2 {
			t.Fatalf("expected 2 items, got %d", len(items))
		}
		if items[0].Spec.RawConfig.Protocol != "tuic" || items[0].Spec.RawConfig.Endpoint {
			t.Fatalf("first item: %s", dump(items[0]))
		}
		wg := items[1].Spec
		if !wg.RawConfig.Endpoint || wg.Server != "1.2.3.4" || wg.Port != 51820 {
			t.Fatalf("second item: %s", dump(items[1]))
		}
		obj, err := wg.ToSingbox("wg2")
		if err != nil || !obj.Endpoint || obj.Value["tag"] != "wg2" {
			t.Fatalf("ToSingbox: %+v %v", obj, err)
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		items := ParseAll(`{"outbounds": [`)
		if len(items) != 1 || items[0].Error == "" {
			t.Fatalf("expected one error item, got %+v", items)
		}
	})
}

func TestSelectEngine(t *testing.T) {
	parse := func(link string) *Spec {
		t.Helper()
		s, err := ParseLink(link)
		if err != nil {
			t.Fatalf("ParseLink(%s): %v", link, err)
		}
		return s
	}
	cases := []struct {
		name string
		spec *Spec
		want Engine
	}{
		{"vless reality runs on xray", parse(linkCases()[0].link), EngineXray},
		{"insecure tls prefers sing-box", parse(linkCases()[1].link), EngineSingbox},
		{"xhttp needs xray even when insecure", parse("vless://" + testUUID + "@e.com:443?type=xhttp&security=tls&allowInsecure=1"), EngineXray},
		{"vmess over http/2 needs sing-box", parse("vmess://" + testUUID + "@e.com:443?type=h2&security=tls"), EngineSingbox},
		{"tuic needs sing-box", parse(linkCases()[16].link), EngineSingbox},
		{"legacy shadowsocks cipher needs sing-box", parse(linkCases()[11].link), EngineSingbox},
		{"shadowsocks plugin needs sing-box", parse(linkCases()[12].link), EngineSingbox},
		{"hysteria2 runs on xray", parse(linkCases()[13].link), EngineXray},
		{"socks4 needs sing-box", parse("socks4://1.2.3.4:1080"), EngineSingbox},
		{"psiphon", &Spec{Protocol: Psiphon, Psiphon: &PsiphonOptions{Region: "DE"}}, EnginePsiphon},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.spec.SelectEngine()
			if err != nil || got != tc.want {
				t.Fatalf("SelectEngine = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	t.Run("forced engine", func(t *testing.T) {
		s := parse(linkCases()[13].link)
		s.Engine = EngineSingbox
		if e, err := s.SelectEngine(); err != nil || e != EngineSingbox {
			t.Fatalf("forced sing-box: %v %v", e, err)
		}
		kcp := parse("vless://" + testUUID + "@e.com:443?type=kcp")
		kcp.Engine = EngineSingbox
		if _, err := kcp.SelectEngine(); !errors.Is(err, ErrUnsupportedByCore) {
			t.Fatalf("expected ErrUnsupportedByCore, got %v", err)
		}
	})
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		link string
		code string
	}{
		{"reality without public key", "vless://" + testUUID + "@e.com:443?security=reality&sni=e.com", "reality_key_required"},
		{"reality without server name", "vless://" + testUUID + "@e.com:443?security=reality&pbk=" + realityPK, "reality_sni_required"},
		{"vision over websocket", "vless://" + testUUID + "@e.com:443?type=ws&security=tls&flow=xtls-rprx-vision", "flow_needs_tcp"},
		{"vision without tls", "vless://" + testUUID + "@e.com:443?flow=xtls-rprx-vision", "flow_needs_tls"},
		{"short 2022 key", "ss://2022-blake3-aes-256-gcm:c2hvcnQ%3D@1.2.3.4:8388", "invalid_2022_key"},
		{"legacy vmess", linkCases()[5].link, "vmess_legacy"},
		{"insecure tls", linkCases()[1].link, "insecure_tls"},
		{"custom vless id", "vless://my-short-id@e.com:443", "custom_id"},
		{"legacy cipher", linkCases()[11].link, "legacy_cipher"},
		{"bad server", "trojan://pw@exa mple.com:443", "invalid_server"},
		{"hysteria v1 without bandwidth", "hysteria://h.example.com:443?auth=x", "bandwidth_required"},
		{"bad short id", "vless://" + testUUID + "@e.com:443?security=reality&sni=e.com&pbk=" + realityPK + "&sid=xyz", "invalid_short_id"},
		{"short certificate pin", "trojan://pw@e.com:443?sni=e.com&pcs=deadbeef", "invalid_pin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParseLink(tc.link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			if issues := s.Validate(); !hasCode(issues, tc.code) {
				t.Fatalf("expected %s, got %+v", tc.code, issues)
			}
		})
	}

	t.Run("valid links have no errors", func(t *testing.T) {
		for i, tc := range linkCases() {
			s, _ := ParseLink(tc.link)
			if issues := s.Validate(); HasErrors(issues) {
				t.Errorf("case %d (%s): unexpected errors %+v", i, tc.name, issues)
			}
		}
	})
}

func TestToXray(t *testing.T) {
	t.Run("vless reality", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[0].link)
		got, err := s.ToXray("proxy")
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got, `{
			"tag": "proxy",
			"protocol": "vless",
			"settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [
				{"id": "d342d11e-d424-4583-b36e-524ab1f0afa4", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
			"streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
				"serverName": "www.microsoft.com", "fingerprint": "chrome", "publicKey": "`+realityPK+`",
				"shortId": "6ba85179e30d4fc2", "spiderX": "/"}}
		}`)
	})

	t.Run("hysteria2 builds finalmask", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[13].link)
		s.Hysteria.UpMbps, s.Hysteria.DownMbps, s.Hysteria.HopInterval = 50, 200, 30
		got, err := s.ToXray("hy2")
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got, `{
			"tag": "hy2",
			"protocol": "hysteria",
			"settings": {"address": "example.com", "port": 443, "version": 2},
			"streamSettings": {
				"network": "hysteria",
				"hysteriaSettings": {"version": 2, "auth": "letmein"},
				"security": "tls",
				"tlsSettings": {"serverName": "real.example.com", "pinnedPeerCertSha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
				"finalmask": {
					"udp": [{"type": "salamander", "settings": {"password": "gawrgura"}}],
					"quicParams": {"brutalUp": "50 mbps", "brutalDown": "200 mbps",
						"udpHop": {"ports": "20000-30000", "interval": 30}}}}
		}`)
	})

	t.Run("wireguard with chain", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[18].link)
		s.Via = "upstream"
		got, err := s.ToXray("warp")
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got, `{
			"tag": "warp",
			"protocol": "wireguard",
			"settings": {"secretKey": "`+wgPriv+`", "address": ["172.16.0.2/32", "2606:4700:110:8f81::1/128"],
				"peers": [{"publicKey": "`+warpPub+`", "endpoint": "162.159.192.1:2408"}], "mtu": 1280, "reserved": [1, 2, 3]},
			"streamSettings": {"sockopt": {"dialerProxy": "upstream"}}
		}`)
	})

	t.Run("unsupported protocol", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[16].link)
		if _, err := s.ToXray("t"); !errors.Is(err, ErrUnsupportedByCore) {
			t.Fatalf("expected ErrUnsupportedByCore, got %v", err)
		}
	})
}

func TestToSingbox(t *testing.T) {
	t.Run("vless websocket early data", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[1].link)
		s.Via = "chain"
		got, err := s.ToSingbox("ws")
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got.Value, `{
			"type": "vless", "tag": "ws", "server": "example.com", "server_port": 443, "uuid": "`+testUUID+`",
			"tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true, "alpn": ["h2", "http/1.1"],
				"utls": {"enabled": true, "fingerprint": "firefox"}},
			"transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"},
				"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"},
			"detour": "chain"
		}`)
	})

	t.Run("hysteria2 port hopping", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[13].link)
		got, err := s.ToSingbox("hy2")
		if err != nil {
			t.Fatal(err)
		}
		assertJSON(t, got.Value, `{
			"type": "hysteria2", "tag": "hy2", "server": "example.com", "server_port": 443,
			"server_ports": ["20000:30000"], "password": "letmein",
			"obfs": {"type": "salamander", "password": "gawrgura"},
			"tls": {"enabled": true, "server_name": "real.example.com", "insecure": true}
		}`)
	})

	t.Run("tuic defaults alpn to h3", func(t *testing.T) {
		s, _ := ParseLink("tuic://" + testUUID + ":p@t.example.com:443?sni=t.example.com")
		got, err := s.ToSingbox("t")
		if err != nil {
			t.Fatal(err)
		}
		tls := got.Value["tls"].(map[string]any)
		if !reflect.DeepEqual(tls["alpn"], []string{"h3"}) {
			t.Fatalf("alpn = %v", tls["alpn"])
		}
	})

	t.Run("wireguard is an endpoint", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[18].link)
		got, err := s.ToSingbox("warp")
		if err != nil {
			t.Fatal(err)
		}
		if !got.Endpoint {
			t.Fatal("WireGuard must be a sing-box endpoint")
		}
		assertJSON(t, got.Value, `{
			"type": "wireguard", "tag": "warp", "address": ["172.16.0.2/32", "2606:4700:110:8f81::1/128"],
			"private_key": "`+wgPriv+`", "mtu": 1280,
			"peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "`+warpPub+`",
				"allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": [1, 2, 3]}]
		}`)
	})

	t.Run("shadowsocks plugin", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[12].link)
		got, err := s.ToSingbox("ss")
		if err != nil {
			t.Fatal(err)
		}
		if got.Value["plugin"] != "obfs-local" || got.Value["plugin_opts"] != "obfs=http;obfs-host=example.com" {
			t.Fatalf("plugin = %v %v", got.Value["plugin"], got.Value["plugin_opts"])
		}
	})

	t.Run("xhttp is not supported", func(t *testing.T) {
		s, _ := ParseLink(linkCases()[2].link)
		if _, err := s.ToSingbox("x"); !errors.Is(err, ErrUnsupportedByCore) {
			t.Fatalf("expected ErrUnsupportedByCore, got %v", err)
		}
	})
}

func TestSplitEarlyData(t *testing.T) {
	cases := map[string]struct {
		path string
		ed   int
	}{
		"/ws":                 {"/ws", 0},
		"/ws?ed=2048":         {"/ws", 2048},
		"/ws?a=1&ed=2048&b=2": {"/ws?a=1&b=2", 2048},
		"/ws?ed=abc":          {"/ws?ed=abc", 0},
	}
	for in, want := range cases {
		path, ed := splitEarlyData(in)
		if path != want.path || ed != want.ed {
			t.Errorf("splitEarlyData(%q) = %q, %d; want %q, %d", in, path, ed, want.path, want.ed)
		}
	}
}

func hasCode(issues []Issue, code string) bool {
	for _, i := range issues {
		if i.Code == code {
			return true
		}
	}
	return false
}

func dump(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// assertJSON compares a value with expected JSON, ignoring key order and
// whitespace.
func assertJSON(t *testing.T, got any, want string) {
	t.Helper()
	gb, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad expected JSON: %v", err)
	}
	if !reflect.DeepEqual(g, w) {
		wb, _ := json.Marshal(w)
		t.Fatalf("JSON mismatch\n got: %s\nwant: %s", gb, wb)
	}
}
