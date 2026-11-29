package certman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/certs"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
)

// TestIssueAndServe issues a certificate from Pebble (PEBBLE names the
// binary) through the manager, then serves it as the panel's certificate.
func TestIssueAndServe(t *testing.T) {
	bin := os.Getenv("PEBBLE")
	if bin == "" {
		t.Skip("set PEBBLE to a pebble binary to run")
	}
	auth.PasswordParams = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1}
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx := context.Background()
	svc.EnsureBuiltinRoles(ctx)                       //nolint:errcheck
	svc.CreateOwner(ctx, "owner", "owner-password-1") //nolint:errcheck
	var ownerID int64
	pool.QueryRow(ctx, "SELECT id FROM admins").Scan(&ownerID) //nolint:errcheck
	owner, _ := svc.ActorFor(ctx, ownerID)

	dir := t.TempDir()
	caPEM, caKey, _ := certs.SelfSigned([]string{"localhost", "127.0.0.1"})
	os.WriteFile(filepath.Join(dir, "c.pem"), []byte(caPEM), 0o600) //nolint:errcheck
	os.WriteFile(filepath.Join(dir, "k.pem"), []byte(caKey), 0o600) //nolint:errcheck
	cfg := `{"pebble":{"listenAddress":"127.0.0.1:14001","managementListenAddress":"127.0.0.1:15001","certificate":"` +
		filepath.Join(dir, "c.pem") + `","privateKey":"` + filepath.Join(dir, "k.pem") + `","httpPort":5003,"tlsPort":5004}}`
	os.WriteFile(filepath.Join(dir, "p.json"), []byte(cfg), 0o600) //nolint:errcheck
	cmd := exec.Command(bin, "-config", filepath.Join(dir, "p.json"))
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill() //nolint:errcheck
	time.Sleep(time.Second)
	roots := x509.NewCertPool()
	b, _ := pem.Decode([]byte(caPEM))
	ca, _ := x509.ParseCertificate(b.Bytes)
	roots.AddCert(ca)

	m := New(svc, nil, nil)
	m.Directory, m.Port80Addr = "https://127.0.0.1:14001/dir", "127.0.0.1:5003"
	m.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	c, err := svc.CreateCertificate(ctx, owner, core.CertificateInput{Method: "http", Domains: []string{"panel.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	// Pebble checks the name through this machine's resolver.
	pool.Exec(ctx, "UPDATE certificates SET domains = '{localhost}' WHERE id = $1", c.ID) //nolint:errcheck
	m.RunOnce(ctx)
	list, _ := svc.ListCertificates(ctx, owner)
	if list[0].Status != "valid" || list[0].NotAfter == nil {
		t.Fatalf("after issuing: %+v", list[0])
	}
	if _, err := svc.SaveTLSSettings(ctx, owner, core.TLSSettings{PanelCertID: &c.ID}); err != nil {
		t.Fatal(err)
	}
	src := NewSource(svc, nil)
	got, err := src.GetCertificate("panel", nil)(&tls.ClientHelloInfo{})
	if err != nil || got == nil {
		t.Fatalf("serving the chosen certificate: %v", err)
	}
	if key, _, _ := svc.ACMEAccountKey(ctx); key == "" {
		t.Fatal("the ACME account was not kept")
	}
}
