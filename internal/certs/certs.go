// Package certs issues TLS certificates with ACME (Let's Encrypt and
// others). It proves control of a domain in one of two ways: HTTP-01, where
// a server on the domain's port 80 answers a token (the panel's own, or a
// node's for a node's domain), or DNS-01, where a TXT record is created in
// Cloudflare, which also works for servers without a free port 80 and for
// wildcard names.
package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncrypt is Let's Encrypt's production directory.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// Solver proves control of a domain for one challenge type.
type Solver interface {
	// Type is "http-01" or "dns-01".
	Type() string
	// Present makes the proof available; value is the key authorization for
	// HTTP-01 and the TXT record value for DNS-01.
	Present(ctx context.Context, domain, token, value string) error
	// CleanUp removes it.
	CleanUp(ctx context.Context, domain, token string)
}

// Request is a certificate to issue.
type Request struct {
	Domains []string
	// Email receives expiry notices from the authority; optional.
	Email string
	// AccountKey is the ACME account's key in PEM; empty makes a new one.
	AccountKey string
	// Directory is the authority's directory URL; empty uses Let's Encrypt.
	Directory string
	// HTTPClient talks to the authority; tests use one trusting their own.
	HTTPClient *http.Client
	Solver     Solver
	// Log, when set, receives progress messages.
	Log func(string)
}

// Result is an issued certificate.
type Result struct {
	CertPEM    string
	KeyPEM     string
	NotAfter   time.Time
	Issuer     string
	AccountKey string
}

// Issue runs the ACME order for req.
func Issue(ctx context.Context, req Request) (*Result, error) {
	logf := func(f string, a ...any) {
		if req.Log != nil {
			req.Log(fmt.Sprintf(f, a...))
		}
	}
	if len(req.Domains) == 0 {
		return nil, errors.New("no domain")
	}
	accountKey, accountPEM, err := loadOrNewKey(req.AccountKey)
	if err != nil {
		return nil, err
	}
	dir := req.Directory
	if dir == "" {
		dir = LetsEncrypt
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: dir, HTTPClient: req.HTTPClient}
	acct := &acme.Account{}
	if req.Email != "" {
		acct.Contact = []string{"mailto:" + req.Email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register with the certificate authority: %w", err)
	}
	logf("ordering a certificate for %s", strings.Join(req.Domains, ", "))
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(req.Domains...))
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == req.Solver.Type() {
				ch = c
			}
		}
		if ch == nil {
			return nil, fmt.Errorf("the authority offers no %s challenge for %s", req.Solver.Type(), authz.Identifier.Value)
		}
		domain := authz.Identifier.Value
		var value string
		switch ch.Type {
		case "http-01":
			value, err = client.HTTP01ChallengeResponse(ch.Token)
		case "dns-01":
			value, err = client.DNS01ChallengeRecord(ch.Token)
		}
		if err != nil {
			return nil, err
		}
		logf("proving %s with %s", domain, ch.Type)
		if err := req.Solver.Present(ctx, domain, ch.Token, value); err != nil {
			return nil, fmt.Errorf("%s for %s: %w", ch.Type, domain, err)
		}
		_, err = client.Accept(ctx, ch)
		if err == nil {
			_, err = client.WaitAuthorization(ctx, authz.URI)
		}
		req.Solver.CleanUp(context.WithoutCancel(ctx), domain, ch.Token)
		if err != nil {
			return nil, fmt.Errorf("the authority could not verify %s: %w", domain, explain(err))
		}
		logf("%s verified", domain)
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("order: %w", explain(err))
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: req.Domains[0]}, DNSNames: req.Domains}, certKey)
	if err != nil {
		return nil, err
	}
	ders, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("issue: %w", explain(err))
	}
	var chain strings.Builder
	for _, d := range ders {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: d}) //nolint:errcheck
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return nil, err
	}
	keyDER, _ := x509.MarshalECPrivateKey(certKey)
	logf("issued; valid until %s", leaf.NotAfter.Format("2006-01-02"))
	return &Result{CertPEM: chain.String(), KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		NotAfter: leaf.NotAfter, Issuer: leaf.Issuer.CommonName, AccountKey: accountPEM}, nil
}

func explain(err error) error {
	var ae *acme.AuthorizationError
	if errors.As(err, &ae) {
		var parts []string
		for _, e := range ae.Errors {
			parts = append(parts, e.Error())
		}
		if len(parts) > 0 {
			return errors.New(strings.Join(parts, "; "))
		}
	}
	return err
}

func loadOrNewKey(pemText string) (crypto.Signer, string, error) {
	if pemText != "" {
		block, _ := pem.Decode([]byte(pemText))
		if block == nil {
			return nil, "", errors.New("the ACME account key is damaged")
		}
		k, err := x509.ParseECPrivateKey(block.Bytes)
		return k, pemText, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

// Info describes a certificate and checks it matches its key.
type Info struct {
	Domains  []string
	NotAfter time.Time
	Issuer   string
	// SHA256 is the hex SHA-256 of the leaf certificate, as clients pin it.
	SHA256     string
	SelfSigned bool
}

// Inspect reads a PEM certificate chain and key.
func Inspect(certPEM, keyPEM string) (Info, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return Info{}, errors.New("the certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Info{}, err
	}
	if keyPEM != "" {
		if _, err := tlsKeyPair(certPEM, keyPEM); err != nil {
			return Info{}, err
		}
	}
	domains := leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		domains = append(domains, ip.String())
	}
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	sum := sha256.Sum256(leaf.Raw)
	self := leaf.CheckSignatureFrom(leaf) == nil && bytes.Equal(leaf.RawIssuer, leaf.RawSubject)
	return Info{Domains: domains, NotAfter: leaf.NotAfter, Issuer: leaf.Issuer.CommonName, SHA256: hex.EncodeToString(sum[:]),
		SelfSigned: self}, nil
}

// SelfSigned makes a certificate for names (domains or IPs) valid for ten
// years, for testing or for clients told to trust it by its hash.
func SelfSigned(names []string) (certPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})), nil
}

// Challenges holds HTTP-01 answers and serves them under
// /.well-known/acme-challenge/.
type Challenges struct {
	mu sync.Mutex
	m  map[string]string
}

// NewChallenges returns an empty store.
func NewChallenges() *Challenges { return &Challenges{m: map[string]string{}} }

// Set stores the answer for a token; an empty answer removes it.
func (c *Challenges) Set(token, keyAuth string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if keyAuth == "" {
		delete(c.m, token)
	} else {
		c.m[token] = keyAuth
	}
}

// Len is the number of answers held.
func (c *Challenges) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Handler answers challenges and passes other requests to next (which may
// be nil).
func (c *Challenges) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/"); ok {
			c.mu.Lock()
			v, found := c.m[token]
			c.mu.Unlock()
			if found {
				w.Header().Set("Content-Type", "text/plain")
				w.Write([]byte(v)) //nolint:errcheck
				return
			}
		}
		if next == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// HTTPSolver answers HTTP-01 from a Challenges store. Start is called before
// the first answer (to open port 80 when nothing else serves it) and Stop
// after the last.
type HTTPSolver struct {
	Store       *Challenges
	Start, Stop func() error
	started     bool
}

// Type implements Solver.
func (s *HTTPSolver) Type() string { return "http-01" }

// Present implements Solver.
func (s *HTTPSolver) Present(_ context.Context, _, token, keyAuth string) error {
	if !s.started && s.Start != nil {
		if err := s.Start(); err != nil {
			return err
		}
	}
	s.started = true
	s.Store.Set(token, keyAuth)
	return nil
}

// CleanUp implements Solver.
func (s *HTTPSolver) CleanUp(_ context.Context, _, token string) {
	s.Store.Set(token, "")
	if s.started && s.Store.Len() == 0 && s.Stop != nil {
		s.Stop() //nolint:errcheck
		s.started = false
	}
}

// Port80 serves a Challenges store on addr (normally ":80") until stopped:
// for issuing when nothing else listens there.
func Port80(addr string, store *Challenges) (start, stop func() error) {
	var srv *http.Server
	start = func() error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("port %s is busy; stop what uses it during issuing or use the DNS method: %w", addr, err)
		}
		srv = &http.Server{Handler: store.Handler(nil), ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln) //nolint:errcheck
		return nil
	}
	stop = func() error {
		if srv == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
	return start, stop
}

func tlsKeyPair(certPEM, keyPEM string) (any, error) {
	c, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("the certificate and key do not match: %w", err)
	}
	return c, nil
}
