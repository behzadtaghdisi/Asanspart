// Package certman issues and renews the panel's ACME certificates in the
// background and serves stored certificates to the panel's HTTPS listeners.
package certman

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/certs"
	"github.com/behzadtaghdisi/asanspart/internal/core"
)

// NodeChallenger serves HTTP-01 answers from a node's port 80.
type NodeChallenger interface {
	ACMEChallenge(ctx context.Context, nodeID int64, token, keyAuth string) error
}

// Manager runs certificate issues.
type Manager struct {
	svc   *core.Service
	log   *slog.Logger
	nodes NodeChallenger
	// Challenges answers HTTP-01 on the panel; the panel's port 80 server,
	// if any, must serve it (see Port80Busy).
	Challenges *certs.Challenges
	// Port80Busy is true when the panel already serves port 80 with
	// Challenges; otherwise a server is opened there while issuing.
	Port80Busy bool
	// Port80Addr is where that temporary server listens.
	Port80Addr string
	// Directory and HTTPClient override the authority (tests).
	Directory  string
	HTTPClient *http.Client
	// RenewBefore is how long before the end a certificate is renewed.
	RenewBefore time.Duration

	kick chan struct{}
}

// New returns a manager.
func New(svc *core.Service, nodes NodeChallenger, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{svc: svc, nodes: nodes, log: log, Challenges: certs.NewChallenges(), Port80Addr: ":80",
		RenewBefore: 30 * 24 * time.Hour, kick: make(chan struct{}, 1)}
}

// Kick makes the manager look for work now.
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Run issues queued certificates and renews old ones until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if err := m.svc.ResetStuckCertificates(ctx); err != nil {
		m.log.Error("certificates", "error", err)
	}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		m.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.kick:
		}
	}
}

// RunOnce issues what is due now.
func (m *Manager) RunOnce(ctx context.Context) {
	jobs, err := m.svc.DueCertificates(ctx, m.RenewBefore)
	if err != nil {
		m.log.Error("certificates due", "error", err)
		return
	}
	for _, j := range jobs {
		m.issue(ctx, j)
	}
}

func (m *Manager) issue(ctx context.Context, j core.IssueJob) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	var log strings.Builder
	logf := func(s string) {
		fmt.Fprintf(&log, "%s %s\n", time.Now().UTC().Format("15:04:05"), s)
		m.log.Info("certificate", "id", j.ID, "msg", s)
	}
	var solver certs.Solver
	switch {
	case j.Method == "dns-cloudflare":
		solver = &certs.CloudflareSolver{Token: j.Token}
	case j.Method == "dns-arvan":
		solver = &certs.ArvanSolver{Key: j.Token}
		logf("the challenge is a TXT record in ArvanCloud's DNS")
	case j.NodeID != nil:
		solver = &nodeSolver{nodes: m.nodes, nodeID: *j.NodeID}
		logf(fmt.Sprintf("the challenge is answered by node %d on its port 80", *j.NodeID))
	default:
		s := &certs.HTTPSolver{Store: m.Challenges}
		if !m.Port80Busy {
			s.Start, s.Stop = certs.Port80(m.Port80Addr, m.Challenges)
		}
		solver = s
		logf("the challenge is answered by the panel on port 80")
	}
	hint := m.preflight(ctx, j, logf)
	key, dir, err := m.svc.ACMEAccountKey(ctx)
	if err != nil {
		logf("account key: " + err.Error())
	}
	if m.Directory != "" {
		dir = m.Directory
	}
	res, err := certs.Issue(ctx, certs.Request{Domains: j.Domains, Email: j.Email, AccountKey: key, Directory: dir,
		HTTPClient: m.HTTPClient, Solver: solver, Log: logf})
	if err != nil {
		if hint != "" {
			err = fmt.Errorf("%w — %s", err, hint)
		}
		logf("failed: " + err.Error())
	} else if res.AccountKey != key {
		if err := m.svc.SaveACMEAccountKey(ctx, res.AccountKey, dir); err != nil {
			m.log.Error("save ACME account", "error", err)
		}
	}
	if ferr := m.svc.FinishIssue(context.WithoutCancel(ctx), j.ID, res, err, log.String()); ferr != nil {
		m.log.Error("save certificate", "error", ferr)
	}
}

// preflight checks, before an HTTP-01 order, that each domain points to the
// server that answers the challenge (the node chosen, or the panel), and
// logs what is wrong. It returns advice to add to a failure, or "".
//
// Let's Encrypt connects to port 80 of the address the domain points to,
// from servers abroad: a domain that points elsewhere (another node, a CDN
// such as ArvanCloud or Cloudflare) or a server in Iran that is not reachable
// from abroad fails, which the authority reports only as a timeout.
func (m *Manager) preflight(ctx context.Context, j core.IssueJob, logf func(string)) string {
	if j.Method != "http" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	where, want := "the panel", []string(nil)
	if j.NodeID != nil {
		addr, err := m.svc.NodeAddress(ctx, *j.NodeID)
		if err != nil {
			return ""
		}
		where = "the node (" + addr + ")"
		want = lookup(ctx, addr)
	} else if m.svc.PanelIPs != nil {
		want = m.svc.PanelIPs(ctx)
	}
	var hints []string
	for _, d := range j.Domains {
		if strings.HasPrefix(d, "*.") {
			continue
		}
		got := lookup(ctx, d)
		switch {
		case len(got) == 0:
			logf(fmt.Sprintf("warning: %s has no A or AAAA record (yet); point it to %s", d, where))
			hints = append(hints, d+" has no address record")
		case len(want) > 0 && !overlap(got, want):
			logf(fmt.Sprintf("warning: %s points to %s, but the challenge is answered by %s at %s", d, strings.Join(got, ", "), where, strings.Join(want, ", ")))
			hints = append(hints, d+" points to "+strings.Join(got, ", ")+", not to "+where+
				" (behind a CDN, or for another server, use a DNS method or pick that server)")
		default:
			logf(fmt.Sprintf("%s points to %s", d, strings.Join(got, ", ")))
		}
		if strings.HasSuffix(d, ".ir") {
			logf("note: " + d + " is a .ir domain; Let's Encrypt checks it from abroad, which often cannot reach port 80 of a server in Iran")
			hints = append(hints, "for a .ir domain on a server in Iran use the ArvanCloud DNS method, which needs no open port")
		}
	}
	return strings.Join(hints, "; ")
}

// lookup returns the addresses of a name, or the address itself.
func lookup(ctx context.Context, name string) []string {
	if ip := net.ParseIP(name); ip != nil {
		return []string{ip.String()}
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP.String())
	}
	return out
}

func overlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

type nodeSolver struct {
	nodes  NodeChallenger
	nodeID int64
}

func (s *nodeSolver) Type() string { return "http-01" }

func (s *nodeSolver) Present(ctx context.Context, _, token, keyAuth string) error {
	if s.nodes == nil {
		return fmt.Errorf("nodes are not available")
	}
	return s.nodes.ACMEChallenge(ctx, s.nodeID, token, keyAuth)
}

func (s *nodeSolver) CleanUp(ctx context.Context, _, token string) {
	if s.nodes != nil {
		s.nodes.ACMEChallenge(ctx, s.nodeID, token, "") //nolint:errcheck
	}
}

// Source serves stored certificates to TLS listeners, following the TLS
// settings, so a renewed or newly chosen certificate is used without a
// restart.
type Source struct {
	svc *core.Service
	log *slog.Logger

	mu    sync.Mutex
	at    time.Time
	set   core.TLSSettings
	certs map[int64]*tls.Certificate
}

// NewSource returns a source.
func NewSource(svc *core.Service, log *slog.Logger) *Source {
	if log == nil {
		log = slog.Default()
	}
	return &Source{svc: svc, log: log, certs: map[int64]*tls.Certificate{}}
}

func (s *Source) refresh(ctx context.Context) {
	if time.Since(s.at) < time.Minute && !s.at.IsZero() {
		return
	}
	s.at = time.Now()
	set, err := s.svc.TLSSettings(ctx)
	if err != nil {
		s.log.Warn("tls settings", "error", err)
		return
	}
	s.set = set
	certs := map[int64]*tls.Certificate{}
	for _, id := range []*int64{set.PanelCertID, set.SubCertID} {
		if id == nil || certs[*id] != nil {
			continue
		}
		c, k, err := s.svc.CertificatePEM(ctx, *id)
		if err != nil {
			s.log.Warn("certificate for HTTPS", "id", *id, "error", err)
			continue
		}
		pair, err := tls.X509KeyPair([]byte(c), []byte(k))
		if err != nil {
			s.log.Warn("certificate for HTTPS", "id", *id, "error", err)
			continue
		}
		certs[*id] = &pair
	}
	s.certs = certs
}

// Chosen returns the certificate chosen for "panel" or "subscription", or
// nil.
func (s *Source) Chosen(ctx context.Context, which string) *tls.Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh(ctx)
	id := s.set.PanelCertID
	if which == "subscription" {
		id = s.set.SubCertID
	}
	if id == nil {
		return nil
	}
	return s.certs[*id]
}

// Forget makes the next lookup read the settings again.
func (s *Source) Forget() {
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}

// GetCertificate returns a tls.Config callback serving the chosen
// certificate, or fallback (which may be nil) when none is chosen.
func (s *Source) GetCertificate(which string, fallback func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		ctx := hello.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		if c := s.Chosen(ctx, which); c != nil {
			return c, nil
		}
		if fallback != nil {
			return fallback(hello)
		}
		return nil, fmt.Errorf("no certificate chosen for the %s", which)
	}
}
