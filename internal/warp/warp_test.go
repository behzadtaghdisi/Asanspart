package warp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

func TestRegisterAndOutbound(t *testing.T) {
	var gotKey, gotLicense string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/reg":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body) //nolint:errcheck
			gotKey, _ = body["key"].(string)
			w.Write([]byte(`{"id":"dev1","token":"tok","account":{"license":"free","warp_plus":false},
				"config":{"client_id":"AQID","peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				"endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1:0"}}],
				"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a36::2"}}}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/reg/dev1/account":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body) //nolint:errcheck
			gotLicense = body["license"]
			w.Write([]byte(`{"license":"` + gotLicense + `","warp_plus":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	API = srv.URL

	a, err := Register(context.Background(), srv.Client(), "abc-123")
	if err != nil {
		t.Fatal(err)
	}
	if gotKey == "" || gotLicense != "abc-123" || !a.Plus || a.Reserved[0] != 1 || a.Reserved[2] != 3 || a.AddressV6 == "" {
		t.Fatalf("account %+v key %q license %q", a, gotKey, gotLicense)
	}
	out := Outbound(a, "warp", "")
	cfg, _ := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"tag": "s", "port": 1080, "protocol": "socks", "settings": map[string]any{}}}, "outbounds": []any{out}})
	clean, _, err := xrayconf.Parse(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(clean, []byte("_asp")) {
		t.Fatal("panel keys reach Xray")
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(clean)); err != nil {
		t.Fatalf("xray refuses the WARP outbound: %v\n%s", err, clean)
	}
}
