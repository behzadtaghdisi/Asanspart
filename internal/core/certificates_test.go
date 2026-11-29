package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/certs"
)

func TestCertificates(t *testing.T) {
	e := setup(t)
	self, err := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "self-signed", Domains: []string{"tj.example.com"}})
	if err != nil || self.Status != "valid" || self.NotAfter == nil {
		t.Fatalf("self-signed %+v %v", self, err)
	}
	c, k, _ := certs.SelfSigned([]string{"up.example.com"})
	up, err := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "upload", CertPEM: c, KeyPEM: k})
	if err != nil || up.Domains[0] != "up.example.com" {
		t.Fatalf("upload %+v %v", up, err)
	}
	if _, err := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "upload", CertPEM: c, KeyPEM: "junk"}); err == nil {
		t.Fatal("a certificate without its key was accepted")
	}
	if _, err := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "http", Domains: []string{"*.example.com"}}); err == nil {
		t.Fatal("a wildcard over HTTP-01 was accepted")
	}
	acme, err := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "dns-cloudflare", Domains: []string{"*.example.com"}, Token: "cf"})
	if err != nil || acme.Status != "pending" || !acme.HasToken {
		t.Fatalf("dns %+v %v", acme, err)
	}
	jobs, err := e.s.DueCertificates(e.ctx, 30*24*time.Hour)
	if err != nil || len(jobs) != 1 || jobs[0].Token != "cf" {
		t.Fatalf("due %+v %v", jobs, err)
	}
	if again, _ := e.s.DueCertificates(e.ctx, 30*24*time.Hour); len(again) != 0 {
		t.Fatal("a certificate being issued is handed out twice")
	}
	if err := e.s.FinishIssue(e.ctx, acme.ID, &certs.Result{CertPEM: c, KeyPEM: k, NotAfter: time.Now().AddDate(0, 3, 0), Issuer: "Test CA"}, nil, "ok"); err != nil {
		t.Fatal(err)
	}

	// An inbound using the self-signed certificate gets it inline on nodes.
	cfg := strings.Replace(profileConfig(`[]`), `"certificates": []`, `"certificates": [{"_aspCertId": `+itoa(self.ID)+`}]`, 1)
	p, err := e.s.CreateProfile(e.ctx, e.owner, ProfileInput{Name: "tls", Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	n, err := e.s.CreateNode(e.ctx, e.owner, NodeInput{Name: "n", Address: "203.0.113.20", Key: e.nodeKey(), ProfileID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := e.s.DesiredState(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(st.Config), "BEGIN CERTIFICATE") || strings.Contains(string(st.Config), "_aspCertId") {
		t.Fatal("the certificate is not inlined for the node")
	}
	list, _ := e.s.ListCertificates(e.ctx, e.owner)
	used := map[int64][]string{}
	for _, x := range list {
		used[x.ID] = x.UsedBy
	}
	if len(used[self.ID]) != 1 || used[self.ID][0] != "tls / trojan-ws" {
		t.Fatalf("used by %v", used)
	}
	if err := e.s.DeleteCertificate(e.ctx, e.owner, self.ID); err == nil {
		t.Fatal("a certificate in use was deleted")
	}

	// The panel and subscription choose certificates; only valid ones.
	if _, err := e.s.SaveTLSSettings(e.ctx, e.owner, TLSSettings{PanelCertID: &up.ID, SubCertID: &acme.ID}); err != nil {
		t.Fatal(err)
	}
	pending, _ := e.s.CreateCertificate(e.ctx, e.owner, CertificateInput{Method: "http", Domains: []string{"p.example.com"}})
	if _, err := e.s.SaveTLSSettings(e.ctx, e.owner, TLSSettings{PanelCertID: &pending.ID}); err == nil {
		t.Fatal("a certificate not issued yet was chosen for the panel")
	}
	if err := e.s.DeleteCertificate(e.ctx, e.owner, up.ID); err == nil {
		t.Fatal("the panel's certificate was deleted")
	}
	if err := e.s.DeleteCertificate(e.ctx, e.owner, pending.ID); err != nil {
		t.Fatal(err)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
