package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// openVPNPKI is the panel's own certificate authority for OpenVPN: nodes'
// OpenVPN servers present the server certificate, and users' apps trust it
// through the CA in their .ovpn file. Users sign in with their username and
// password, so they need no certificate of their own.
type openVPNPKI struct {
	CACert     string `json:"caCert"`
	ServerCert string `json:"serverCert"`
	ServerKey  string `json:"serverKey"` // sealed in the database
	TLSCrypt   string `json:"tlsCrypt"`  // sealed in the database
}

const openVPNKey = "openvpn-pki"

var pkiMu sync.Mutex

// openVPN returns the PKI, making it the first time.
func (s *Service) openVPN(ctx context.Context) (openVPNPKI, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	var stored openVPNPKI
	if err := s.loadSetting(ctx, openVPNKey, &stored); err != nil {
		return stored, err
	}
	if stored.CACert != "" {
		key, err := s.Box.Open(stored.ServerKey)
		if err != nil {
			return stored, err
		}
		tc, err := s.Box.Open(stored.TLSCrypt)
		if err != nil {
			return stored, err
		}
		stored.ServerKey, stored.TLSCrypt = key, tc
		return stored, nil
	}
	p, err := newOpenVPNPKI()
	if err != nil {
		return p, err
	}
	sealed := p
	sealed.ServerKey, sealed.TLSCrypt = s.Box.Seal(p.ServerKey), s.Box.Seal(p.TLSCrypt)
	b, _ := json.Marshal(sealed)
	if _, err := s.DB.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO NOTHING`, openVPNKey, b); err != nil {
		return p, err
	}
	return p, nil
}

func newOpenVPNPKI() (openVPNPKI, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return openVPNPKI{}, err
	}
	serial := func() *big.Int {
		n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		return n
	}
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Asanspart OpenVPN CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(30, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return openVPNPKI{}, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return openVPNPKI{}, err
	}
	srv := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "asanspart-openvpn"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(30, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	srvDER, err := x509.CreateCertificate(rand.Reader, srv, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return openVPNPKI{}, err
	}
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	// An OpenVPN static key: 256 random bytes, in 16 lines of hex.
	raw := make([]byte, 256)
	if _, err := rand.Read(raw); err != nil {
		return openVPNPKI{}, err
	}
	var tc strings.Builder
	tc.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < 256; i += 16 {
		tc.WriteString(hex.EncodeToString(raw[i:i+16]) + "\n")
	}
	tc.WriteString("-----END OpenVPN Static key V1-----\n")
	return openVPNPKI{
		CACert:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		ServerCert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})),
		ServerKey:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})),
		TLSCrypt:   tc.String(),
	}, nil
}

// injectOpenVPN gives OpenVPN inbounds in a node's config the server's
// certificate and keys.
func (s *Service) injectOpenVPN(ctx context.Context, config []byte) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	inbounds, _ := root["inbounds"].([]any)
	found := false
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		if p, _ := in["protocol"].(string); strings.ToLower(p) == xrayconf.OpenVPN {
			found = true
		}
	}
	if !found {
		return config, nil
	}
	p, err := s.openVPN(ctx)
	if err != nil {
		return nil, err
	}
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		if pr, _ := in["protocol"].(string); strings.ToLower(pr) != xrayconf.OpenVPN {
			continue
		}
		settings, _ := in["settings"].(map[string]any)
		if settings == nil {
			settings = map[string]any{}
		}
		pki := map[string]string{"ca": p.CACert, "cert": p.ServerCert, "key": p.ServerKey, "tlsCrypt": p.TLSCrypt}
		if id := openVPNCertID(in); id > 0 {
			c, err := s.openVPNServerCert(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("inbound %v: %w", in["tag"], err)
			}
			pki["ca"], pki["cert"], pki["key"] = c.CA, c.Chain, c.Key
		}
		settings["pki"] = pki
		in["settings"] = settings
	}
	return json.Marshal(root)
}

// openVPNFile is a user's .ovpn file for one host of an OpenVPN inbound.
func (s *Service) openVPNFile(ctx context.Context, in *xrayconf.Inbound, u *User, h *Host, port int) (ConfigFile, error) {
	p, err := s.openVPN(ctx)
	if err != nil {
		return ConfigFile{}, err
	}
	var raw struct {
		Settings struct {
			Proto string `json:"proto"`
		} `json:"settings"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	ca, verify := p.CACert, "verify-x509-name asanspart-openvpn name\n"
	var rawMap map[string]any
	json.Unmarshal(in.Raw, &rawMap) //nolint:errcheck
	if id := openVPNCertID(rawMap); id > 0 {
		c, err := s.openVPNServerCert(ctx, id)
		if err != nil {
			return ConfigFile{}, err
		}
		ca, verify = c.CA, ""
		if c.Name != "" {
			verify = "verify-x509-name " + c.Name + " name\n"
		}
	}
	proto := raw.Settings.Proto
	if proto == "" {
		proto = "udp"
	}
	name := h.Remark
	if name == "" {
		name = strings.TrimSpace(h.nodeName + " " + in.Tag)
	}
	content := fmt.Sprintf(`# %s
client
dev tun
proto %s
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
%sauth SHA256
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth-user-pass
auth-nocache
verb 3
<ca>
%s</ca>
<tls-crypt>
%s</tls-crypt>
`, name, proto, h.Address, port, verify, ca, p.TLSCrypt)
	return ConfigFile{Name: fileName(name, 0) + ".ovpn", Kind: "openvpn", Content: content, Username: u.Username, Password: u.TrojanPassword}, nil
}

// openVPNCertID is the panel certificate an OpenVPN inbound presents instead
// of the panel's own OpenVPN certificate ("_asp": {"certId": N}), or 0.
func openVPNCertID(in map[string]any) int64 {
	hints, _ := in[xrayconf.PanelKey].(map[string]any)
	id, _ := hints["certId"].(float64)
	return int64(id)
}

// ovpnCert is a panel certificate as an OpenVPN server and its users' apps
// need it.
type ovpnCert struct {
	Chain, Key string
	// CA is what users' apps trust: the root the chain ends in.
	CA string
	// Name is the certificate's common name, which apps check.
	Name string
}

// systemRoots are the files the operating system keeps trusted roots in.
var systemRoots = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/cert.pem",
	"/etc/ssl/ca-bundle.pem",
}

func (s *Service) openVPNServerCert(ctx context.Context, id int64) (ovpnCert, error) {
	chainPEM, keyPEM, err := s.CertificatePEM(ctx, id)
	if err != nil {
		return ovpnCert{}, err
	}
	var chain []*x509.Certificate
	for rest := []byte(chainPEM); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			chain = append(chain, c)
		}
	}
	if len(chain) == 0 {
		return ovpnCert{}, fmt.Errorf("certificate %d has no certificate in it", id)
	}
	out := ovpnCert{Chain: chainPEM, Key: keyPEM, Name: chain[0].Subject.CommonName}
	if strings.ContainsAny(out.Name, " \t\"'") {
		out.Name = ""
	}
	top := chain[len(chain)-1]
	enc := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	if bytes.Equal(top.RawIssuer, top.RawSubject) {
		out.CA = enc(top) // self-signed: it is its own root
		return out, nil
	}
	if root := findRoot(top); root != nil {
		out.CA = enc(root)
		return out, nil
	}
	// No root found on this server: apps get the last certificate of the
	// chain, which OpenVPN accepts only if it is a root itself.
	out.CA = enc(top)
	return out, nil
}

// findRoot looks for the trusted root that signed c.
func findRoot(c *x509.Certificate) *x509.Certificate {
	for _, f := range systemRoots {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for rest := data; ; {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			r, err := x509.ParseCertificate(b.Bytes)
			if err != nil || !bytes.Equal(r.RawSubject, c.RawIssuer) {
				continue
			}
			if c.CheckSignatureFrom(r) == nil {
				return r
			}
		}
	}
	return nil
}
