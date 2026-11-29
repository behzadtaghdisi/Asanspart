package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudflareSolver(t *testing.T) {
	var created, deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Write([]byte(`{"success":false,"errors":[{"message":"bad token"}]}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				w.Write([]byte(`{"success":true,"result":[{"id":"z1"}]}`))
			} else {
				w.Write([]byte(`{"success":true,"result":[]}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b) //nolint:errcheck
			created = b["name"].(string) + "=" + b["content"].(string)
			w.Write([]byte(`{"success":true,"result":{"id":"r1"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/z1/dns_records/r1":
			deleted = "r1"
			w.Write([]byte(`{"success":true,"result":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	CloudflareAPI, DNSWait = srv.URL, 0
	s := &CloudflareSolver{Token: "tok"}
	if err := s.Present(context.Background(), "*.node.example.com", "t1", "value1"); err != nil {
		t.Fatal(err)
	}
	if created != "_acme-challenge.node.example.com=value1" {
		t.Fatalf("record %q", created)
	}
	s.CleanUp(context.Background(), "node.example.com", "t1")
	if deleted != "r1" {
		t.Fatal("record not removed")
	}
	if err := (&CloudflareSolver{Token: "x"}).Present(context.Background(), "a.example.com", "t", "v"); err == nil || !strings.Contains(err.Error(), "bad token") {
		t.Fatalf("bad token: %v", err)
	}
}

func TestSelfSignedAndInspect(t *testing.T) {
	c, k, err := SelfSigned([]string{"panel.example.com", "203.0.113.5"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(c, k)
	if err != nil || len(info.Domains) != 2 || info.NotAfter.Before(time.Now().AddDate(9, 0, 0)) {
		t.Fatalf("%+v %v", info, err)
	}
	_, k2, _ := SelfSigned([]string{"x.example.com"})
	if _, err := Inspect(c, k2); err == nil {
		t.Fatal("a key of another certificate was accepted")
	}
}

// TestIssueWithPebble issues a real certificate from Pebble, Let's Encrypt's
// test authority, answering HTTP-01 from a Challenges store. It runs when
// PEBBLE points at a pebble binary.
func TestIssueWithPebble(t *testing.T) {
	bin := os.Getenv("PEBBLE")
	if bin == "" {
		t.Skip("set PEBBLE to a pebble binary to run")
	}
	dir := t.TempDir()
	caPEM, caKey, _ := SelfSigned([]string{"localhost", "127.0.0.1"})
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(caPEM), 0o600) //nolint:errcheck
	os.WriteFile(filepath.Join(dir, "key.pem"), []byte(caKey), 0o600)  //nolint:errcheck
	cfg := `{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000",
		"certificate":"` + filepath.Join(dir, "cert.pem") + `","privateKey":"` + filepath.Join(dir, "key.pem") + `",
		"httpPort":5002,"tlsPort":5001,"ocspResponderURL":"","externalAccountBindingRequired":false}}`
	os.WriteFile(filepath.Join(dir, "pebble.json"), []byte(cfg), 0o600) //nolint:errcheck
	cmd := exec.Command(bin, "-config", filepath.Join(dir, "pebble.json"))
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill() //nolint:errcheck
	time.Sleep(time.Second)

	pool := x509.NewCertPool()
	block, _ := pem.Decode([]byte(caPEM))
	ca, _ := x509.ParseCertificate(block.Bytes)
	pool.AddCert(ca)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	store := NewChallenges()
	start, stop := Port80("127.0.0.1:5002", store)
	var logs []string
	res, err := Issue(context.Background(), Request{Domains: []string{"localhost"}, Directory: "https://127.0.0.1:14000/dir",
		HTTPClient: hc, Solver: &HTTPSolver{Store: store, Start: start, Stop: stop}, Log: func(s string) { logs = append(logs, s) }})
	if err != nil {
		t.Fatalf("issue: %v (%v)", err, logs)
	}
	info, err := Inspect(res.CertPEM, res.KeyPEM)
	if err != nil || info.Domains[0] != "localhost" || res.AccountKey == "" {
		t.Fatalf("%+v %v", info, err)
	}
	if store.Len() != 0 {
		t.Fatal("challenge answers left behind")
	}
	// The same account issues again.
	if _, err := Issue(context.Background(), Request{Domains: []string{"localhost"}, Directory: "https://127.0.0.1:14000/dir",
		AccountKey: res.AccountKey, HTTPClient: hc, Solver: &HTTPSolver{Store: store, Start: start, Stop: stop}}); err != nil {
		t.Fatalf("renew: %v", err)
	}
}
