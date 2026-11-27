package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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
	for _, p := range []string{"/sub/unknown-token", base + "/sub/" + token} {
		res, _ := http.Get(ts.srv.URL + p)
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", p, res.StatusCode)
		}
	}
}
