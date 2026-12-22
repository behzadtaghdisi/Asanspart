package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
	"github.com/behzadtaghdisi/asanspart/web"
)

const base = "/k3j9x"

func TestMain(m *testing.M) {
	auth.PasswordParams = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}
	os.Exit(m.Run())
}

type testServer struct {
	t   *testing.T
	srv *httptest.Server
	svc *core.Service
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx := context.Background()
	if err := svc.EnsureBuiltinRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOwner(ctx, "owner", "owner-password-1"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(svc, Options{BasePath: base}).Handler())
	t.Cleanup(srv.Close)
	return &testServer{t: t, srv: srv, svc: svc}
}

// client is a browser with its own cookies.
type client struct {
	ts    *testServer
	http  *http.Client
	token string // bearer token instead of cookies, when set
}

func (ts *testServer) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{ts: ts, http: &http.Client{Jar: jar}}
}

func (c *client) csrf() string {
	u, _ := url.Parse(c.ts.srv.URL + base + "/")
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == CSRFCookie {
			return ck.Value
		}
	}
	return ""
}

// do sends a request and decodes the JSON answer into a generic value.
func (c *client) do(method, path string, body any, withCSRF bool) (int, map[string]any) {
	c.ts.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.ts.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withCSRF {
		req.Header.Set(CSRFHeader, c.csrf())
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.ts.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := map[string]any{}
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &out); err != nil {
			c.ts.t.Fatalf("bad JSON %s: %v", raw, err)
		}
	} else if len(raw) > 0 && raw[0] == '[' {
		var arr []any
		json.Unmarshal(raw, &arr) //nolint:errcheck
		out["items"] = arr
	}
	return res.StatusCode, out
}

func (c *client) login(user, pass string) map[string]any {
	c.ts.t.Helper()
	status, body := c.do("POST", base+"/api/auth/login", map[string]string{"username": user, "password": pass}, false)
	if status != http.StatusOK {
		c.ts.t.Fatalf("login %s: %d %v", user, status, body)
	}
	return body
}

func expect(t *testing.T, status int, body map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status %d, want %d: %v", status, wantStatus, body)
	}
	if wantCode != "" && body["code"] != wantCode {
		t.Fatalf("code %v, want %s: %v", body["code"], wantCode, body)
	}
}

func TestBasePathAndHealth(t *testing.T) {
	ts := newTestServer(t)
	for _, p := range []string{"/", "/api/health", "/k3j9", "/k3j9xx/api/health"} {
		res, err := http.Get(ts.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound || len(body) != 0 {
			t.Fatalf("%s: %d %q", p, res.StatusCode, body)
		}
	}
	c := ts.client()
	status, body := c.do("GET", base+"/api/health", nil, false)
	expect(t, status, body, http.StatusOK, "")
	status, body = c.do("GET", base+"/api/nothing", nil, false)
	expect(t, status, body, http.StatusNotFound, "not_found")
}

func TestSessionCSRFAndErrors(t *testing.T) {
	ts := newTestServer(t)
	c := ts.client()

	status, body := c.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusUnauthorized, "signed_out")
	status, body = c.do("POST", base+"/api/auth/login", map[string]string{"username": "owner", "password": "nope-nope-nope"}, false)
	expect(t, status, body, http.StatusUnauthorized, "bad_credentials")

	c.login("owner", "owner-password-1")
	status, body = c.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if acct := body["account"].(map[string]any); acct["username"] != "owner" || acct["isOwner"] != true {
		t.Fatalf("me %v", body)
	}

	// Changes need the CSRF header.
	status, body = c.do("POST", base+"/api/groups", map[string]any{"name": "eu"}, false)
	expect(t, status, body, http.StatusForbidden, "csrf")
	status, body = c.do("POST", base+"/api/groups", map[string]any{"name": "eu"}, true)
	expect(t, status, body, http.StatusCreated, "")
	status, body = c.do("POST", base+"/api/groups", map[string]any{"name": "EU"}, true)
	expect(t, status, body, http.StatusConflict, "exists")
	status, body = c.do("POST", base+"/api/groups", map[string]any{"name": "x", "colour": "red"}, true)
	expect(t, status, body, http.StatusBadRequest, "bad_json")

	status, body = c.do("POST", base+"/api/users", map[string]any{"username": "user1", "trafficLimitBytes": 1 << 30, "days": 30}, true)
	expect(t, status, body, http.StatusCreated, "")
	id := int(body["id"].(float64))
	status, body = c.do("PATCH", base+"/api/users/"+strconv.Itoa(id), map[string]any{"note": "hello", "expireAt": nil}, true)
	expect(t, status, body, http.StatusOK, "")
	if body["note"] != "hello" || body["expireAt"] != nil {
		t.Fatalf("patch %v", body)
	}
	status, body = c.do("GET", base+"/api/users?search=user1&sort=username", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if body["total"].(float64) != 1 {
		t.Fatalf("list %v", body)
	}
	status, body = c.do("GET", base+"/api/users/999999", nil, false)
	expect(t, status, body, http.StatusNotFound, "not_found")

	status, _ = c.do("POST", base+"/api/auth/logout", nil, true)
	if status != http.StatusNoContent {
		t.Fatalf("logout %d", status)
	}
	status, body = c.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusUnauthorized, "")
}

func TestResellerOverHTTP(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.client()
	owner.login("owner", "owner-password-1")

	_, g := owner.do("POST", base+"/api/groups", map[string]any{"name": "eu"}, true)
	_, roles := owner.do("GET", base+"/api/roles", nil, false)
	var resellerRole float64
	for _, r := range roles["items"].([]any) {
		if m := r.(map[string]any); m["name"] == "reseller" {
			resellerRole = m["id"].(float64)
		}
	}
	status, body := owner.do("POST", base+"/api/admins", map[string]any{
		"username": "shop1", "password": "shop1-password", "roleId": resellerRole, "poolBytes": 10 << 30,
		"limits": map[string]any{"groups": []any{g["id"]}, "maxTrafficBytes": 8 << 30},
	}, true)
	expect(t, status, body, http.StatusCreated, "")

	r := ts.client()
	r.login("shop1", "shop1-password")
	status, body = r.do("POST", base+"/api/users", map[string]any{"username": "cust1", "trafficLimitBytes": 9 << 30, "days": 30, "groupIds": []any{g["id"]}}, true)
	expect(t, status, body, http.StatusBadRequest, "invalid")
	if fields := body["fields"].([]any); fields[0].(map[string]any)["field"] != "trafficLimitBytes" {
		t.Fatalf("fields %v", fields)
	}
	status, body = r.do("POST", base+"/api/users", map[string]any{"username": "cust1", "trafficLimitBytes": 8 << 30, "days": 30, "groupIds": []any{g["id"]}}, true)
	expect(t, status, body, http.StatusCreated, "")
	status, body = r.do("POST", base+"/api/users", map[string]any{"username": "cust2", "trafficLimitBytes": 4 << 30, "days": 30, "groupIds": []any{g["id"]}}, true)
	expect(t, status, body, http.StatusConflict, "pool_insufficient")
	if body["params"].(map[string]any)["leftBytes"].(float64) != 2<<30 {
		t.Fatalf("params %v", body["params"])
	}
	status, body = r.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if pool := body["account"].(map[string]any)["pool"].(map[string]any); pool["usedBytes"].(float64) != 8<<30 {
		t.Fatalf("pool %v", pool)
	}
	// Resellers cannot manage groups or see the owner.
	status, body = r.do("POST", base+"/api/groups", map[string]any{"name": "mine"}, true)
	expect(t, status, body, http.StatusForbidden, "forbidden")
	status, body = r.do("GET", base+"/api/admins/1", nil, false)
	expect(t, status, body, http.StatusNotFound, "")
}

func TestBearerTokenAndTwoFactor(t *testing.T) {
	ts := newTestServer(t)
	c := ts.client()
	c.login("owner", "owner-password-1")

	status, body := c.do("POST", base+"/api/account/tokens", map[string]any{"name": "bot"}, true)
	expect(t, status, body, http.StatusCreated, "")
	bot := &client{ts: ts, http: &http.Client{}, token: body["token"].(string)}
	status, body = bot.do("POST", base+"/api/users", map[string]any{"username": "fromBot", "trafficLimitBytes": 1 << 30, "days": 7}, false)
	expect(t, status, body, http.StatusCreated, "")
	status, body = bot.do("POST", base+"/api/tools/parse-outbound", map[string]any{"input": "trojan://pw@example.com:443?sni=example.com#t"}, false)
	expect(t, status, body, http.StatusOK, "")
	if items := body["items"].([]any); items[0].(map[string]any)["engine"] != "xray" {
		t.Fatalf("parse %v", items)
	}
	// Bots write the header in different ways.
	for name, set := range map[string]func(http.Header){
		"lower case": func(h http.Header) { h.Set("Authorization", "bearer "+bot.token) },
		"bare token": func(h http.Header) { h.Set("Authorization", bot.token) },
		"api key":    func(h http.Header) { h.Set("X-API-Key", bot.token) },
	} {
		req, _ := http.NewRequest("GET", ts.srv.URL+base+"/api/users", nil)
		set(req.Header)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", name, res.StatusCode)
		}
	}
	// Not even an owner's token gets the whole panel or its server.
	for _, p := range []string{"GET /api/system/backup", "POST /api/system/restore?confirm=replace-everything", "POST /api/system/update",
		"POST /api/system/update/upload", "POST /api/system/restart"} {
		method, path, _ := strings.Cut(p, " ")
		status, body = bot.do(method, base+path, map[string]any{}, false)
		expect(t, status, body, http.StatusForbidden, "forbidden")
	}
	bad := &client{ts: ts, http: &http.Client{}, token: "asp_nope"}
	status, body = bad.do("GET", base+"/api/users", nil, false)
	expect(t, status, body, http.StatusUnauthorized, "token_invalid")

	// Two-factor sign-in over HTTP.
	status, setup := c.do("POST", base+"/api/account/2fa/setup", nil, true)
	expect(t, status, setup, http.StatusOK, "")
	code, _ := auth.TOTPCode(setup["secret"].(string), ts.svc.Now())
	status, body = c.do("POST", base+"/api/account/2fa/enable", map[string]any{"code": code}, true)
	expect(t, status, body, http.StatusOK, "")
	recovery := body["recoveryCodes"].([]any)

	c2 := ts.client()
	if res := c2.login("owner", "owner-password-1"); res["mfaRequired"] != true {
		t.Fatalf("login %v", res)
	}
	status, body = c2.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusUnauthorized, "mfa_required")
	status, body = c2.do("POST", base+"/api/auth/2fa", map[string]any{"code": "000000"}, true)
	expect(t, status, body, http.StatusUnauthorized, "bad_code")
	status, _ = c2.do("POST", base+"/api/auth/2fa", map[string]any{"code": recovery[0]}, true)
	if status != http.StatusNoContent {
		t.Fatalf("2fa %d", status)
	}
	status, body = c2.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusOK, "")
	status, body = c2.do("GET", base+"/api/account/sessions", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if n := len(body["items"].([]any)); n != 2 {
		t.Fatalf("sessions %d", n)
	}
}

func TestTokensCannotMakeOwners(t *testing.T) {
	ts := newTestServer(t)
	c := ts.client()
	c.login("owner", "owner-password-1")
	status, body := c.do("POST", base+"/api/account/tokens", map[string]any{"name": "bot"}, true)
	expect(t, status, body, http.StatusCreated, "")
	bot := &client{ts: ts, http: &http.Client{}, token: body["token"].(string)}
	status, body = bot.do("POST", base+"/api/admins", map[string]any{"username": "second", "password": "second-password-1", "isOwner": true}, false)
	expect(t, status, body, http.StatusForbidden, "forbidden")
}

func TestOwnPasswordGuessesAreLimited(t *testing.T) {
	ts := newTestServer(t)
	c := ts.client()
	c.login("owner", "owner-password-1")
	change := map[string]any{"currentPassword": "wrong-password-1", "newPassword": "another-password-1"}
	for i := 0; i < 5; i++ {
		status, body := c.do("POST", base+"/api/account/password", change, true)
		expect(t, status, body, http.StatusBadRequest, "wrong_password")
	}
	change["currentPassword"] = "owner-password-1"
	status, body := c.do("POST", base+"/api/account/password", change, true)
	expect(t, status, body, http.StatusTooManyRequests, "locked")
}

func TestNodesAndSubscriptionOverHTTP(t *testing.T) {
	ts := newTestServer(t)
	c := ts.client()
	c.login("owner", "owner-password-1")

	cfg := `{"inbounds": [{"tag": "v", "port": 443, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [{"protocol": "freedom"}]}`
	status, body := c.do("POST", base+"/api/profiles", map[string]any{"name": "p", "config": json.RawMessage(cfg)}, true)
	expect(t, status, body, http.StatusCreated, "")
	profileID := body["id"]

	key, err := agent.Init(t.TempDir(), 62050)
	if err != nil {
		t.Fatal(err)
	}
	status, body = c.do("POST", base+"/api/nodes", map[string]any{"name": "de", "address": "203.0.113.5", "key": key.Encode(), "profileId": profileID}, true)
	expect(t, status, body, http.StatusCreated, "")
	if _, leaked := body["secret"]; leaked {
		t.Fatal("the node secret must never be returned")
	}
	status, body = c.do("GET", base+"/api/inbounds", nil, false)
	expect(t, status, body, http.StatusOK, "")

	status, body = c.do("POST", base+"/api/users", map[string]any{"username": "subuser", "trafficLimitBytes": 5 << 30, "days": 30}, true)
	expect(t, status, body, http.StatusCreated, "")
	token := body["subToken"].(string)

	res, err := http.Get(ts.srv.URL + "/sub/" + token)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Subscription-Userinfo"), "upload=0; download=0; total=5368709120; expire=") {
		t.Fatalf("subscription %d %v", res.StatusCode, res.Header)
	}
	links, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil || !strings.HasPrefix(string(links), "vless://") || !strings.Contains(string(links), "@203.0.113.5:443") {
		t.Fatalf("body %q %v", links, err)
	}
	res, _ = http.Get(ts.srv.URL + "/sub/unknown-token")
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token: %d", res.StatusCode)
	}
	// Under the secret path the same address is only a page of the web
	// interface; it never serves the subscription.
	res, _ = http.Get(ts.srv.URL + base + "/sub/" + token)
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Subscription-Userinfo") != "" || strings.Contains(string(page), "vless://") {
		t.Fatal("the subscription must not be served under the panel path")
	}
}

func TestWebInterfaceAndDashboard(t *testing.T) {
	ts := newTestServer(t)
	get := func(path string) (*http.Response, string) {
		t.Helper()
		res, err := http.Get(ts.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	// The page and every route of the interface return index.html with the
	// base path filled in.
	for _, p := range []string{base + "/", base + "/users", base + "/users/5?x=1"} {
		res, body := get(p)
		if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: %d %s", p, res.StatusCode, res.Header.Get("Content-Type"))
		}
		if !strings.Contains(body, `<base href="`+base+`/">`) || !strings.Contains(body, `<meta name="asp-base" content="`+base+`">`) {
			t.Fatalf("%s: base path missing: %.300s", p, body)
		}
		if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Fatalf("CSP %q", csp)
		}
	}
	// Built files are served with a long cache; unknown files are 404.
	entries, _ := fs.ReadDir(web.Dist, "dist/assets")
	if len(entries) > 0 {
		res, _ := get(base + "/assets/" + entries[0].Name())
		if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
			t.Fatalf("asset: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
		}
	}
	if res, _ := get(base + "/assets/missing.js"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset: %d", res.StatusCode)
	}
	// Nothing is served outside the secret path.
	if res, _ := get("/"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("root: %d", res.StatusCode)
	}

	c := ts.client()
	c.login("owner", "owner-password-1")
	status, body := c.do("POST", base+"/api/users", map[string]any{"username": "dash", "trafficLimitBytes": 1 << 30, "days": 2}, true)
	expect(t, status, body, http.StatusCreated, "")
	status, body = c.do("GET", base+"/api/dashboard", nil, false)
	expect(t, status, body, http.StatusOK, "")
	users := body["users"].(map[string]any)
	if users["total"].(float64) != 1 || users["active"].(float64) != 1 || users["expiringSoon"].(float64) != 1 {
		t.Fatalf("dashboard users %v", users)
	}
	if daily := body["daily"].([]any); len(daily) != 14 {
		t.Fatalf("daily %d", len(daily))
	}
	if _, ok := body["nodes"]; !ok {
		t.Fatal("an owner sees node stats")
	}
	status, body = c.do("GET", base+"/api/auth/me", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if body["subPath"] != "/sub" || body["version"] == "" {
		t.Fatalf("me %v %v", body["subPath"], body["version"])
	}
}

func TestSubscriptionSettingsAndPage(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx := context.Background()
	if err := svc.EnsureBuiltinRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOwner(ctx, "owner", "owner-password-1"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(svc, Options{BasePath: base, SubPathAliases: []string{"/api/sub"}}).Handler())
	defer srv.Close()
	ts := &testServer{t: t, srv: srv, svc: svc}
	c := ts.client()
	c.login("owner", "owner-password-1")

	cfg := `{"inbounds": [{"tag": "v", "port": 443, "protocol": "vless", "settings": {"decryption": "none"}}], "outbounds": [{"protocol": "freedom"}]}`
	status, body := c.do("POST", base+"/api/profiles", map[string]any{"name": "p", "config": json.RawMessage(cfg)}, true)
	expect(t, status, body, http.StatusCreated, "")
	key, _ := agent.Init(t.TempDir(), 62050)
	status, body = c.do("POST", base+"/api/nodes", map[string]any{"name": "de", "address": "203.0.113.5", "key": key.Encode(), "profileId": body["id"]}, true)
	expect(t, status, body, http.StatusCreated, "")
	status, body = c.do("POST", base+"/api/users", map[string]any{"username": "pageuser", "trafficLimitBytes": 10 << 30, "days": 30}, true)
	expect(t, status, body, http.StatusCreated, "")
	token := body["subToken"].(string)

	status, body = c.do("GET", base+"/api/settings/subscription", nil, false)
	expect(t, status, body, http.StatusOK, "")
	if body["updateHours"].(float64) != 12 || body["page"] != true {
		t.Fatalf("defaults %v", body)
	}
	status, body = c.do("PUT", base+"/api/settings/subscription", map[string]any{"title": "VPN شما", "updateHours": 6,
		"announce": "سرور جدید اضافه شد", "announceAsConfig": true, "supportUrl": "https://t.me/support", "page": true,
		"pageLang": "fa", "remarkPrefix": "🇩🇪 ", "pageNote": "راهنما"}, true)
	expect(t, status, body, http.StatusOK, "")
	status, body = c.do("PUT", base+"/api/settings/subscription", map[string]any{"updateHours": 0}, true)
	expect(t, status, body, http.StatusBadRequest, "invalid")

	get := func(path, accept string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}

	// Apps get the links with the settings applied.
	res, raw := get("/sub/"+token, "")
	if res.Header.Get("Profile-Update-Interval") != "6" || res.Header.Get("Support-Url") != "https://t.me/support" ||
		!strings.HasPrefix(res.Header.Get("Announce"), "base64:") {
		t.Fatalf("headers %v", res.Header)
	}
	title, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(res.Header.Get("Profile-Title"), "base64:"))
	if string(title) != "VPN شما" {
		t.Fatalf("title %q", title)
	}
	decoded, _ := base64.StdEncoding.DecodeString(raw)
	lines := strings.Split(string(decoded), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "127.0.0.1:1") || !strings.Contains(lines[1], "#%F0%9F%87%A9%F0%9F%87%AA%20de") {
		t.Fatalf("links %q", lines)
	}

	// A browser gets the page.
	res, page := get("/sub/"+token, "text/html,application/xhtml+xml")
	if !strings.Contains(res.Header.Get("Content-Type"), "text/html") || !strings.Contains(page, "pageuser") ||
		!strings.Contains(page, "سرور جدید اضافه شد") || !strings.Contains(page, "data:image/png;base64,") ||
		!strings.Contains(page, "happ://add/") || !strings.Contains(res.Header.Get("Content-Security-Policy"), "nonce-") {
		t.Fatalf("page: %s %.400s", res.Header.Get("Content-Type"), page)
	}
	if res, _ := get("/_asp/font/vazirmatn-arabic.woff2", ""); res.StatusCode != 200 || res.Header.Get("Content-Type") != "font/woff2" {
		t.Fatalf("font %d", res.StatusCode)
	}

	// The alias path serves the same subscription, for links from another panel.
	if res, _ := get("/api/sub/"+token, ""); res.StatusCode != 200 || res.Header.Get("Subscription-Userinfo") == "" {
		t.Fatalf("alias %d", res.StatusCode)
	}

	// Device limit: two devices, by the id apps send in x-hwid.
	status, body = c.do("GET", base+"/api/users?search=pageuser", nil, false)
	expect(t, status, body, http.StatusOK, "")
	uid := body["items"].([]any)[0].(map[string]any)["id"].(float64)
	status, body = c.do("PATCH", base+fmt.Sprintf("/api/users/%d", int(uid)), map[string]any{"deviceLimit": 2}, true)
	expect(t, status, body, http.StatusOK, "")
	fetch := func(hwid string) string {
		req, _ := http.NewRequest("GET", srv.URL+"/sub/"+token, nil)
		if hwid != "" {
			req.Header.Set("X-Hwid", hwid)
			req.Header.Set("X-Device-Os", "Android")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		d, _ := base64.StdEncoding.DecodeString(string(b))
		return string(d)
	}
	limitReached := "%F0%9F%93%B5" // 📵
	if strings.Contains(fetch("phone-1"), limitReached) || strings.Contains(fetch("phone-2"), limitReached) || strings.Contains(fetch("phone-1"), limitReached) {
		t.Fatal("a device within the limit was refused")
	}
	if !strings.Contains(fetch("tablet"), limitReached) {
		t.Fatal("a third device got the configs")
	}
	if strings.Contains(fetch(""), limitReached) {
		t.Fatal("an app without a device id was refused although the setting allows it")
	}
	status, body = c.do("GET", base+fmt.Sprintf("/api/users/%d/devices", int(uid)), nil, false)
	devs, _ := body["items"].([]any)
	if status != http.StatusOK || len(devs) != 2 {
		t.Fatalf("devices %d %v", status, devs)
	}
	status, body = c.do("DELETE", base+fmt.Sprintf("/api/users/%d/devices/all", int(uid)), nil, true)
	expect(t, status, body, http.StatusNoContent, "")
	if strings.Contains(fetch("tablet"), limitReached) {
		t.Fatal("a freed place was not given to a new device")
	}
}
