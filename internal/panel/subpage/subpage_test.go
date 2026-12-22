package subpage

import (
	"encoding/base64"
	"html"
	"net/http/httptest"
	"strings"
	"testing"
)

func render(t *testing.T, d Data) string {
	t.Helper()
	w := httptest.NewRecorder()
	if err := Render(w, d); err != nil {
		t.Fatal(err)
	}
	return html.UnescapeString(w.Body.String()) // the template writes + as &#43;
}

func TestGroupsAndOrder(t *testing.T) {
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VM one"}`))
	page := render(t, Data{
		Lang: "en", Title: "My VPN", Username: "ali", Status: "active", SubURL: "https://example.com/sub/x",
		Links: []string{"trojan://p@h:1#Tr", "vless://u@h:1?x=1#DE%201", vmess, "vless://u@h:2#DE%202", "hy2://p@h:3#Hy", "naive+https://u:p@h:4#Na", "socks5://h:5#So"},
		Files: []File{
			{Name: "a.conf", Kind: "amneziawg", URL: "https://example.com/sub/x?file=0", Content: "[Interface]"},
			{Name: "b.ovpn", Kind: "openvpn", URL: "https://example.com/sub/x?file=1", Username: "ali", Password: "secret"},
		},
	})
	last := -1
	for _, want := range []string{`data-tab="vless"`, `data-tab="vmess"`, `data-tab="trojan"`, `data-tab="hysteria2"`, `data-tab="naive"`,
		`data-tab="amneziawg"`, `data-tab="openvpn"`, `data-tab="other"`, `data-panel="vless"`, "DE 1", "DE 2", `data-panel="vmess"`, "VM one", "Add to an app"} {
		i := strings.Index(page, want)
		if i <= last {
			t.Fatalf("%s is missing or out of order (%d after %d)", want, i, last)
		}
		last = i
	}
	if n := strings.Count(page, `class="group on"`); n != 1 {
		t.Fatalf("%d open groups", n)
	}
}

func TestPageShowsOnlyTheLogo(t *testing.T) {
	d := Data{Title: "Some Brand", Username: "ali", Status: "active", SubURL: "https://example.com/sub/x"}
	page := render(t, d)
	if strings.Contains(strings.ToLower(page), "asanspart") {
		t.Fatal("the page names the panel")
	}
	// The title is only in the links that add the subscription to an app.
	if strings.Contains(page, "Some Brand") || !strings.Contains(page, string(defaultLogo)) {
		t.Fatal("want the logo without the brand name")
	}
	d.BrandLogo = "data:image/png;base64,QUJD"
	if page = render(t, d); strings.Contains(page, string(defaultLogo)) || !strings.Contains(page, `class="logo" src="data:image/png;base64,QUJD"`) {
		t.Fatal("the reseller's logo does not replace the panel's")
	}
}
