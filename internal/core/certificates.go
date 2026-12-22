package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/certs"
)

// Certificate is a TLS certificate the panel holds. Its private key and
// Cloudflare token never leave the panel except to nodes that use it.
type Certificate struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Domains   []string   `json:"domains"`
	Method    string     `json:"method"`
	NodeID    *int64     `json:"nodeId,omitempty"`
	Email     string     `json:"email"`
	HasToken  bool       `json:"hasToken"`
	NotAfter  *time.Time `json:"notAfter,omitempty"`
	Issuer    string     `json:"issuer"`
	AutoRenew bool       `json:"autoRenew"`
	Status    string     `json:"status"`
	LastError string     `json:"lastError,omitempty"`
	Log       string     `json:"log,omitempty"`
	IssuedAt  *time.Time `json:"issuedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	// UsedBy names what uses the certificate: "panel", "subscription" and
	// inbound tags.
	UsedBy []string `json:"usedBy"`
	// SHA256 is the hex SHA-256 of the leaf certificate, for clients that
	// pin it; SelfSigned is true when no authority signed it.
	SHA256     string `json:"sha256,omitempty"`
	SelfSigned bool   `json:"selfSigned"`
}

// CertificateInput creates a certificate.
type CertificateInput struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Method  string   `json:"method"`
	// NodeID serves the HTTP challenge from a node instead of the panel.
	NodeID *int64 `json:"nodeId"`
	Email  string `json:"email"`
	// Token is a Cloudflare API token (dns-cloudflare) or an ArvanCloud API
	// key (dns-arvan) for the DNS methods.
	Token string `json:"token"`
	// CertPEM and KeyPEM are for an uploaded certificate.
	CertPEM   string `json:"certPem"`
	KeyPEM    string `json:"keyPem"`
	AutoRenew *bool  `json:"autoRenew"`
}

const certSelect = `SELECT id, name, domains, method, node_id, email, dns_token IS NOT NULL, not_after, issuer, auto_renew,
	status, last_error, log, issued_at, created_at, cert_pem FROM certificates`

func scanCert(row pgx.Row) (*Certificate, error) {
	var c Certificate
	var pemText *string
	err := row.Scan(&c.ID, &c.Name, &c.Domains, &c.Method, &c.NodeID, &c.Email, &c.HasToken, &c.NotAfter, &c.Issuer,
		&c.AutoRenew, &c.Status, &c.LastError, &c.Log, &c.IssuedAt, &c.CreatedAt, &pemText)
	c.UsedBy = []string{}
	c.SelfSigned = c.Method == "self-signed"
	if pemText != nil {
		if info, ierr := certs.Inspect(*pemText, ""); ierr == nil {
			c.SHA256, c.SelfSigned = info.SHA256, c.SelfSigned || info.SelfSigned
		}
	}
	return &c, err
}

var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// ErrCertificateNotFound is returned for a missing certificate.
var ErrCertificateNotFound = errNotFound("certificate")

// ListCertificates returns the certificates and what uses them.
func (s *Service) ListCertificates(ctx context.Context, a *Actor) ([]*Certificate, error) {
	if err := s.canManageInbounds(a); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, certSelect+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	var out []*Certificate
	byID := map[int64]*Certificate{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
		byID[c.ID] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	use, err := s.certificateUse(ctx)
	if err != nil {
		return nil, err
	}
	for id, names := range use {
		if c := byID[id]; c != nil {
			c.UsedBy = names
		}
	}
	if out == nil {
		out = []*Certificate{}
	}
	return out, nil
}

// certificateUse maps certificate IDs to what uses them.
func (s *Service) certificateUse(ctx context.Context) (map[int64][]string, error) {
	out := map[int64][]string{}
	tls, err := s.TLSSettings(ctx)
	if err != nil {
		return nil, err
	}
	if tls.PanelCertID != nil {
		out[*tls.PanelCertID] = append(out[*tls.PanelCertID], "panel")
	}
	if tls.SubCertID != nil {
		out[*tls.SubCertID] = append(out[*tls.SubCertID], "subscription")
	}
	rows, err := s.DB.Query(ctx, "SELECT name, config FROM config_profiles")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var config []byte
		if err := rows.Scan(&name, &config); err != nil {
			return nil, err
		}
		walkCertRefs(config, func(tag string, id int64) {
			out[id] = append(out[id], name+" / "+tag)
		})
	}
	return out, rows.Err()
}

// walkCertRefs calls fn for every inbound certificate entry that refers to
// a panel certificate ("_aspCertId").
func walkCertRefs(config []byte, fn func(tag string, id int64)) {
	var root struct {
		Inbounds []struct {
			Tag   string `json:"tag"`
			Hints struct {
				CertID int64 `json:"certId"`
			} `json:"_asp"`
			// A sing-box inbound's TLS.
			Settings struct {
				TLS struct {
					CertID int64 `json:"_aspCertId"`
				} `json:"tls"`
			} `json:"settings"`
			Stream struct {
				TLS struct {
					Certificates []struct {
						ID int64 `json:"_aspCertId"`
					} `json:"certificates"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(config, &root) != nil {
		return
	}
	for _, in := range root.Inbounds {
		if in.Hints.CertID > 0 {
			fn(in.Tag, in.Hints.CertID) // an OpenVPN inbound's certificate
		}
		if in.Settings.TLS.CertID > 0 {
			fn(in.Tag, in.Settings.TLS.CertID)
		}
		for _, c := range in.Stream.TLS.Certificates {
			if c.ID > 0 {
				fn(in.Tag, c.ID)
			}
		}
	}
}

// CreateCertificate stores a certificate. Uploaded and self-signed ones are
// ready at once; ACME ones are issued in the background (see
// PendingCertificates).
func (s *Service) CreateCertificate(ctx context.Context, a *Actor, in CertificateInput) (*Certificate, error) {
	if err := s.canManageInbounds(a); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(in.Name)
	var domains []string
	for _, d := range in.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		isIP := net.ParseIP(d) != nil
		if !domainRe.MatchString(d) && !(isIP && in.Method == "self-signed") {
			return nil, errInvalid("domains", "invalid", fmt.Sprintf("%q is not a domain name", d))
		}
		if strings.HasPrefix(d, "*.") && in.Method == "http" {
			return nil, errInvalid("domains", "wildcard_http", "a wildcard name needs the DNS method")
		}
		domains = append(domains, d)
	}
	autoRenew := in.AutoRenew == nil || *in.AutoRenew
	var certPEM, keyPEM, token *string
	var notAfter *time.Time
	issuer, status := "", "pending"
	switch in.Method {
	case "http":
	case "dns-cloudflare", "dns-arvan":
		if strings.TrimSpace(in.Token) == "" {
			if in.Method == "dns-arvan" {
				return nil, errInvalid("token", "required", "an ArvanCloud API key is needed")
			}
			return nil, errInvalid("token", "required", "a Cloudflare API token is needed")
		}
		// Tokens are often copied together with "Bearer " from an example.
		dnsToken := strings.TrimSpace(in.Token)
		if f := strings.Fields(dnsToken); len(f) == 2 && strings.EqualFold(f[0], "bearer") {
			dnsToken = f[1]
		}
		sealed := s.Box.Seal(dnsToken)
		token = &sealed
	case "upload":
		info, err := certs.Inspect(in.CertPEM, in.KeyPEM)
		if err != nil {
			return nil, errInvalid("certPem", "invalid", err.Error())
		}
		if len(domains) == 0 {
			domains = info.Domains
		}
		certPEM, keyPEM, notAfter, issuer, status, autoRenew = &in.CertPEM, &in.KeyPEM, &info.NotAfter, info.Issuer, "valid", false
	case "self-signed":
		if len(domains) == 0 {
			return nil, errInvalid("domains", "required", "name at least one domain or IP")
		}
		c, k, err := certs.SelfSigned(domains)
		if err != nil {
			return nil, err
		}
		info, _ := certs.Inspect(c, k)
		certPEM, keyPEM, notAfter, issuer, status, autoRenew = &c, &k, &info.NotAfter, "self-signed", "valid", false
	default:
		return nil, errInvalid("method", "invalid", "choose http, dns-cloudflare, dns-arvan, upload or self-signed")
	}
	if len(domains) == 0 {
		return nil, errInvalid("domains", "required", "name at least one domain")
	}
	if len(domains) > 20 {
		return nil, errInvalid("domains", "too_many", "use at most 20 names")
	}
	if in.Name == "" {
		in.Name = domains[0]
	}
	if keyPEM != nil {
		sealed := s.Box.Seal(*keyPEM)
		keyPEM = &sealed
	}
	var id int64
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO certificates (name, domains, method, node_id, dns_token, email, cert_pem, key_pem,
			not_after, issuer, auto_renew, status, issued_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
			CASE WHEN $12 = 'valid' THEN now() END) RETURNING id`, in.Name, domains, in.Method, in.NodeID, token,
			strings.TrimSpace(in.Email), certPEM, keyPEM, notAfter, issuer, autoRenew, status).Scan(&id); err != nil {
			return err
		}
		return audit(ctx, tx, a, "certificate.create", "certificate", id, in.Name, map[string]any{"domains": domains, "method": in.Method})
	})
	if err != nil {
		return nil, err
	}
	return s.getCertificate(ctx, id)
}

func (s *Service) getCertificate(ctx context.Context, id int64) (*Certificate, error) {
	c, err := scanCert(s.DB.QueryRow(ctx, certSelect+" WHERE id = $1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrCertificateNotFound
	}
	return c, err
}

// UpdateCertificate renames a certificate or turns renewal on or off.
func (s *Service) UpdateCertificate(ctx context.Context, a *Actor, id int64, name *string, autoRenew *bool) (*Certificate, error) {
	if err := s.canManageInbounds(a); err != nil {
		return nil, err
	}
	tag, err := s.DB.Exec(ctx, `UPDATE certificates SET name = coalesce(nullif($2, ''), name), auto_renew = coalesce($3, auto_renew),
		updated_at = now() WHERE id = $1`, id, name, autoRenew)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrCertificateNotFound
	}
	return s.getCertificate(ctx, id)
}

// RenewCertificate queues an ACME certificate for issuing now.
func (s *Service) RenewCertificate(ctx context.Context, a *Actor, id int64) error {
	if err := s.canManageInbounds(a); err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `UPDATE certificates SET status = 'pending', last_error = '', updated_at = now()
		WHERE id = $1 AND method IN ('http', 'dns-cloudflare', 'dns-arvan') AND status <> 'issuing'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errInvalid("id", "not_renewable", "only an ACME certificate that is not being issued can be renewed")
	}
	return nil
}

// DeleteCertificate removes a certificate nothing uses.
func (s *Service) DeleteCertificate(ctx context.Context, a *Actor, id int64) error {
	if err := s.canManageInbounds(a); err != nil {
		return err
	}
	use, err := s.certificateUse(ctx)
	if err != nil {
		return err
	}
	if names := use[id]; len(names) > 0 {
		return errInvalid("id", "in_use", "the certificate is used by "+strings.Join(names, ", "))
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM certificates WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrCertificateNotFound
			}
			return err
		}
		return audit(ctx, tx, a, "certificate.delete", "certificate", id, name, nil)
	})
}

// CertificatePEM returns a valid certificate's chain and key.
func (s *Service) CertificatePEM(ctx context.Context, id int64) (certPEM, keyPEM string, err error) {
	var c, k *string
	err = s.DB.QueryRow(ctx, "SELECT cert_pem, key_pem FROM certificates WHERE id = $1", id).Scan(&c, &k)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrCertificateNotFound
	}
	if err != nil {
		return "", "", err
	}
	if c == nil || k == nil {
		return "", "", fmt.Errorf("certificate %d is not issued yet", id)
	}
	key, err := s.Box.Open(*k)
	return *c, key, err
}

// IssueJob is an ACME certificate due for issuing.
type IssueJob struct {
	ID      int64
	Domains []string
	Method  string
	NodeID  *int64
	Email   string
	Token   string
}

// DueCertificates returns ACME certificates to issue: queued ones and those
// renewing automatically within renewBefore of their end. They are marked
// as issuing.
func (s *Service) DueCertificates(ctx context.Context, renewBefore time.Duration) ([]IssueJob, error) {
	rows, err := s.DB.Query(ctx, `UPDATE certificates SET status = 'issuing', updated_at = now()
		WHERE method IN ('http', 'dns-cloudflare', 'dns-arvan') AND (status = 'pending'
		   OR (status IN ('valid', 'failed') AND auto_renew AND not_after IS NOT NULL AND not_after < $1
		       AND updated_at < now() - interval '6 hours'))
		RETURNING id, domains, method, node_id, email, dns_token`, s.now().Add(renewBefore))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssueJob
	for rows.Next() {
		var j IssueJob
		var token *string
		if err := rows.Scan(&j.ID, &j.Domains, &j.Method, &j.NodeID, &j.Email, &token); err != nil {
			return nil, err
		}
		if token != nil {
			if j.Token, err = s.Box.Open(*token); err != nil {
				return nil, err
			}
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ResetStuckCertificates queues again certificates left issuing by a panel
// that stopped in the middle.
func (s *Service) ResetStuckCertificates(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, "UPDATE certificates SET status = 'pending' WHERE status = 'issuing'")
	return err
}

// FinishIssue stores the outcome of an issue job.
func (s *Service) FinishIssue(ctx context.Context, id int64, res *certs.Result, issueErr error, log string) error {
	if len(log) > 8000 {
		log = log[len(log)-8000:]
	}
	if issueErr != nil {
		_, err := s.DB.Exec(ctx, `UPDATE certificates SET status = CASE WHEN cert_pem IS NULL THEN 'failed' ELSE 'valid' END,
			last_error = $2, log = $3, updated_at = now() WHERE id = $1`, id, truncate(issueErr.Error(), 1000), log)
		return err
	}
	sealed := s.Box.Seal(res.KeyPEM)
	_, err := s.DB.Exec(ctx, `UPDATE certificates SET status = 'valid', cert_pem = $2, key_pem = $3, not_after = $4, issuer = $5,
		last_error = '', log = $6, issued_at = now(), updated_at = now() WHERE id = $1`, id, res.CertPEM, sealed, res.NotAfter, res.Issuer, log)
	return err
}

// ACMEAccount is the panel's account with the certificate authority.
type ACMEAccount struct {
	Key       string `json:"key"` // sealed
	Directory string `json:"directory,omitempty"`
}

const acmeKey = "acme"

// ACMEAccountKey returns the account key in PEM, or "" before the first
// issue.
func (s *Service) ACMEAccountKey(ctx context.Context) (string, string, error) {
	var a ACMEAccount
	if err := s.loadSetting(ctx, acmeKey, &a); err != nil || a.Key == "" {
		return "", a.Directory, err
	}
	k, err := s.Box.Open(a.Key)
	return k, a.Directory, err
}

// SaveACMEAccountKey keeps the account key for later issues.
func (s *Service) SaveACMEAccountKey(ctx context.Context, keyPEM, directory string) error {
	b, _ := json.Marshal(ACMEAccount{Key: s.Box.Seal(keyPEM), Directory: directory})
	_, err := s.DB.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, acmeKey, b)
	return err
}

// TLSSettings chooses certificates for the panel and the subscription
// address.
type TLSSettings struct {
	PanelCertID *int64 `json:"panelCertId,omitempty"`
	SubCertID   *int64 `json:"subCertId,omitempty"`
}

const tlsSettingsKey = "tls"

// TLSSettings returns the saved TLS settings.
func (s *Service) TLSSettings(ctx context.Context) (TLSSettings, error) {
	var v TLSSettings
	return v, s.loadSetting(ctx, tlsSettingsKey, &v)
}

// SaveTLSSettings stores the TLS settings; the certificates must be valid.
func (s *Service) SaveTLSSettings(ctx context.Context, a *Actor, in TLSSettings) (TLSSettings, error) {
	if err := s.canManageInbounds(a); err != nil {
		return in, err
	}
	for field, id := range map[string]*int64{"panelCertId": in.PanelCertID, "subCertId": in.SubCertID} {
		if id == nil {
			continue
		}
		if _, _, err := s.CertificatePEM(ctx, *id); err != nil {
			return in, errInvalid(field, "invalid", err.Error())
		}
	}
	return in, s.storeSetting(ctx, a, tlsSettingsKey, "settings.tls", in)
}

// injectCertificates replaces references to panel certificates in a node's
// config with the certificates themselves, so nodes need no files.
func (s *Service) injectCertificates(ctx context.Context, config []byte) ([]byte, error) {
	found := false
	walkCertRefs(config, func(string, int64) { found = true })
	if !found {
		return config, nil
	}
	var root map[string]any
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	inbounds, _ := root["inbounds"].([]any)
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		// sing-box inbounds keep their TLS in settings, in sing-box's form.
		if settings, _ := in["settings"].(map[string]any); settings != nil {
			if tlsSet, _ := settings["tls"].(map[string]any); tlsSet != nil {
				if idf, ok := tlsSet["_aspCertId"].(float64); ok {
					certPEM, keyPEM, err := s.CertificatePEM(ctx, int64(idf))
					if err != nil {
						return nil, fmt.Errorf("inbound %v: %w", in["tag"], err)
					}
					delete(tlsSet, "_aspCertId")
					delete(tlsSet, "certificate_path")
					delete(tlsSet, "key_path")
					tlsSet["certificate"] = pemLines(certPEM)
					tlsSet["key"] = pemLines(keyPEM)
				}
			}
		}
		stream, _ := in["streamSettings"].(map[string]any)
		tlsSet, _ := stream["tlsSettings"].(map[string]any)
		list, _ := tlsSet["certificates"].([]any)
		for _, item := range list {
			c, _ := item.(map[string]any)
			idf, ok := c["_aspCertId"].(float64)
			if !ok {
				continue
			}
			certPEM, keyPEM, err := s.CertificatePEM(ctx, int64(idf))
			if err != nil {
				return nil, fmt.Errorf("inbound %v: %w", in["tag"], err)
			}
			delete(c, "_aspCertId")
			delete(c, "certificateFile")
			delete(c, "keyFile")
			c["certificate"] = pemLines(certPEM)
			c["key"] = pemLines(keyPEM)
		}
	}
	return json.Marshal(root)
}

func pemLines(s string) []string {
	return strings.Split(strings.TrimSpace(s), "\n")
}

// NodeAddress returns the address a node is reached at, for checks before
// a certificate is issued through it.
func (s *Service) NodeAddress(ctx context.Context, id int64) (string, error) {
	n, err := s.getNode(ctx, s.DB, id)
	if err != nil {
		return "", err
	}
	return n.Address, nil
}
