// Package snitest finds and grades server names (SNI) for REALITY and other
// TLS camouflage: it tests each name from the server that will use it, and
// it can look for names hosted next to that server.
//
// A good REALITY target answers with TLS 1.3, HTTP/2 and X25519 (ideally
// also the post-quantum X25519MLKEM768 Chrome uses), has a valid
// certificate for the name, does not send visitors to another site, is fast
// from the node (the same data centre is best) and is not one of the names
// every tutorial copies.
package snitest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Request is what to test.
type Request struct {
	// Domains are the names to test.
	Domains []string `json:"domains,omitempty"`
	// Scan looks for sites on the addresses next to this server ("auto",
	// its own /24) or in a range such as 203.0.113.0/24 (at most /22), and
	// tests the names their certificates carry.
	Scan string `json:"scan,omitempty"`
	// Port is the TLS port; 443 when 0.
	Port int `json:"port,omitempty"`
}

// Result is how one name did.
type Result struct {
	Domain      string   `json:"domain"`
	IP          string   `json:"ip,omitempty"`
	DNSMs       int      `json:"dnsMs,omitempty"`
	ConnectMs   int      `json:"connectMs,omitempty"`
	HandshakeMs int      `json:"handshakeMs,omitempty"`
	TLS13       bool     `json:"tls13"`
	H2          bool     `json:"h2"`
	Curve       string   `json:"curve,omitempty"`
	PQ          bool     `json:"pq"`
	CertValid   bool     `json:"certValid"`
	CertError   string   `json:"certError,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	CertDays    int      `json:"certDays,omitempty"`
	OCSP        bool     `json:"ocsp"`
	Status      int      `json:"status,omitempty"`
	Redirect    string   `json:"redirect,omitempty"`
	Server      string   `json:"server,omitempty"`
	CDN         string   `json:"cdn,omitempty"`
	SameNet     bool     `json:"sameNet"`
	Popular     bool     `json:"popular"`
	Found       bool     `json:"found,omitempty"` // found by the scan
	Score       int      `json:"score"`
	Notes       []string `json:"notes,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Report is the outcome of a request.
type Report struct {
	// Range is the range scanned, if any.
	Range string `json:"range,omitempty"`
	// Scanned and Responded count the addresses of a scan.
	Scanned   int      `json:"scanned,omitempty"`
	Responded int      `json:"responded,omitempty"`
	Results   []Result `json:"results"`
}

// MaxDomains is how many names one request may test; the panel's answer
// must come within its one-minute limit.
const MaxDomains = 60

// Run tests the request's names, and with Scan the names found nearby.
// publicIP is this server's own IPv4 address, for "auto" and for telling
// which names live in the same network.
func Run(ctx context.Context, req Request, publicIP string) (*Report, error) {
	port := req.Port
	if port == 0 {
		port = 443
	}
	rep := &Report{}
	var near netip.Prefix
	if ip, err := netip.ParseAddr(publicIP); err == nil && ip.Is4() {
		near = netip.PrefixFrom(ip, 24).Masked()
	}
	names := map[string]bool{}
	var list []string
	addName := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://"), "/")
		if h, _, err := net.SplitHostPort(d); err == nil {
			d = h
		}
		if d == "" || names[d] || net.ParseIP(d) != nil || !strings.Contains(d, ".") || len(list) >= MaxDomains {
			return
		}
		names[d] = true
		list = append(list, d)
	}
	for _, d := range req.Domains {
		addName(d)
	}
	found := map[string]bool{}
	if req.Scan != "" {
		pfx := near
		if req.Scan != "auto" {
			p, err := netip.ParsePrefix(strings.TrimSpace(req.Scan))
			if err != nil || !p.Addr().Is4() {
				return nil, errors.New("the range must be IPv4, such as 203.0.113.0/24")
			}
			pfx = p.Masked()
		}
		if !pfx.IsValid() {
			return nil, errors.New("this server's IPv4 address is unknown; give a range to scan")
		}
		if pfx.Bits() < 22 {
			return nil, errors.New("scan at most a /22 (1024 addresses)")
		}
		rep.Range = pfx.String()
		hits, scanned := scan(ctx, pfx, port)
		rep.Scanned, rep.Responded = scanned, len(hits)
		for _, d := range hits {
			if !names[d] {
				found[d] = true
			}
			addName(d)
		}
		near = pfx
	}

	results := make([]Result, len(list))
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for i, d := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := Test(ctx, d, port)
			r.Found = found[d]
			if ip, err := netip.ParseAddr(r.IP); err == nil && near.IsValid() {
				if near.Contains(ip) || netip.PrefixFrom(near.Addr(), 16).Masked().Contains(ip) {
					r.SameNet = true
				}
			}
			score(&r)
			results[i] = r
		}()
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool { return results[i].Score > results[j].Score })
	rep.Results = results
	return rep, nil
}

func ms(d time.Duration) int { return int(d / time.Millisecond) }

// Test checks one name from this server.
func Test(ctx context.Context, domain string, port int) Result {
	r := Result{Domain: domain, Popular: popular(domain)}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	r.DNSMs = ms(time.Since(t0))
	if err != nil || len(addrs) == 0 {
		r.Error = "no address (DNS)"
		return r
	}
	ip := addrs[0].IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			ip = a.IP
			break
		}
	}
	r.IP = ip.String()
	target := net.JoinHostPort(r.IP, fmt.Sprint(port))

	d := &net.Dialer{Timeout: 5 * time.Second}
	t0 = time.Now()
	raw, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		r.Error = "no TCP connection: " + short(err)
		return r
	}
	r.ConnectMs = ms(time.Since(t0))
	cfg := &tls.Config{
		ServerName:       domain,
		NextProtos:       []string{"h2", "http/1.1"},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
	conn := tls.Client(raw, cfg)
	raw.SetDeadline(time.Now().Add(6 * time.Second)) //nolint:errcheck
	t0 = time.Now()
	err = conn.HandshakeContext(ctx)
	r.HandshakeMs = ms(time.Since(t0))
	if err != nil {
		raw.Close()
		var verr *tls.CertificateVerificationError
		if !errors.As(err, &verr) {
			r.Error = "TLS failed: " + short(err)
			return r
		}
		// The certificate is wrong; look at the rest anyway.
		r.CertError = short(verr.Err)
		raw2, err2 := d.DialContext(ctx, "tcp", target)
		if err2 != nil {
			r.Error = "no TCP connection: " + short(err2)
			return r
		}
		cfg2 := cfg.Clone()
		cfg2.InsecureSkipVerify = true //nolint:gosec // only to describe a broken server
		conn = tls.Client(raw2, cfg2)
		raw2.SetDeadline(time.Now().Add(6 * time.Second)) //nolint:errcheck
		if err := conn.HandshakeContext(ctx); err != nil {
			raw2.Close()
			r.Error = "TLS failed: " + short(err)
			return r
		}
	} else {
		r.CertValid = true
	}
	st := conn.ConnectionState()
	conn.Close()
	r.TLS13 = st.Version == tls.VersionTLS13
	r.H2 = st.NegotiatedProtocol == "h2"
	r.Curve = st.CurveID.String()
	r.PQ = st.CurveID == tls.X25519MLKEM768
	r.OCSP = len(st.OCSPResponse) > 0
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		r.Issuer = leaf.Issuer.CommonName
		if r.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
			r.Issuer = leaf.Issuer.Organization[0]
		}
		r.CertDays = int(time.Until(leaf.NotAfter).Hours() / 24)
	}

	// What a browser gets from the site.
	hc := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{ServerName: domain, InsecureSkipVerify: !r.CertValid}, //nolint:gosec
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, target)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer hc.CloseIdleConnections()
	hreq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	hreq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	if res, err := hc.Do(hreq); err == nil {
		res.Body.Close()
		r.Status = res.StatusCode
		r.Server = res.Header.Get("Server")
		r.CDN = cdnOf(res.Header)
		if loc := res.Header.Get("Location"); loc != "" {
			if u, err := url.Parse(loc); err == nil && u.Host != "" && !sameSite(u.Hostname(), domain) {
				r.Redirect = u.Hostname()
			}
		}
	}
	return r
}

func sameSite(a, b string) bool {
	base := func(h string) string {
		p := strings.Split(strings.ToLower(h), ".")
		if len(p) > 2 {
			p = p[len(p)-2:]
		}
		return strings.Join(p, ".")
	}
	return base(a) == base(b)
}

func cdnOf(h http.Header) string {
	server := strings.ToLower(h.Get("Server"))
	switch {
	case h.Get("Cf-Ray") != "" || server == "cloudflare":
		return "Cloudflare"
	case h.Get("X-Amz-Cf-Id") != "":
		return "CloudFront"
	case strings.Contains(server, "akamai") || h.Get("X-Akamai-Transformed") != "":
		return "Akamai"
	case h.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(h.Get("Via")), "varnish") || h.Get("X-Fastly-Request-Id") != "":
		return "Fastly"
	case strings.Contains(server, "arvancloud"):
		return "ArvanCloud"
	case strings.Contains(server, "gws") || strings.Contains(server, "google"):
		return "Google"
	}
	return ""
}

func short(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 80 {
		s = s[i+2:]
	}
	return s
}

// score grades a result from 0 to 100 and explains it.
func score(r *Result) {
	note := func(s string) { r.Notes = append(r.Notes, s) }
	if r.Error != "" {
		r.Score = 0
		return
	}
	if !r.TLS13 {
		r.Score = 0
		note("no TLS 1.3: unusable for REALITY")
		return
	}
	s := 40
	if r.H2 {
		s += 15
	} else {
		s -= 20
		note("no HTTP/2")
	}
	if r.PQ {
		s += 5
	} else if r.Curve != "X25519" {
		s -= 10
		note("no X25519")
	}
	if r.CertValid {
		s += 10
	} else {
		s -= 30
		note("certificate not valid for the name")
	}
	if r.Redirect != "" {
		s -= 10
		note("sends visitors to " + r.Redirect)
	}
	switch {
	case r.Status >= 200 && r.Status < 400:
		s += 5
	case r.Status == 0:
		note("no HTTP answer")
	}
	hs := r.HandshakeMs
	switch {
	case hs <= 30:
		s += 20
	case hs <= 80:
		s += 12
	case hs <= 150:
		s += 5
	case hs > 300:
		s -= 5
		note("slow from this server")
	}
	if r.SameNet {
		s += 10
		note("in this server's network")
	}
	if r.Popular {
		s -= 10
		note("overused name")
	}
	if r.CDN != "" {
		note("behind " + r.CDN)
	}
	if r.CertDays > 0 && r.CertDays < 7 {
		s -= 5
		note("certificate about to expire")
	}
	r.Score = max(0, min(100, s))
}

// scan connects to every address of pfx and returns the names on the
// certificates of those that speak TLS 1.3 with HTTP/2.
func scan(ctx context.Context, pfx netip.Prefix, port int) (names []string, scanned int) {
	var addrs []netip.Addr
	for a := pfx.Addr(); pfx.Contains(a); a = a.Next() {
		b := a.As4()
		if b[3] == 0 || b[3] == 255 {
			continue
		}
		addrs = append(addrs, a)
	}
	// Half of the time a request has goes to the scan; the rest to tests.
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := map[string]bool{}
	sem := make(chan struct{}, 128)
	var wg sync.WaitGroup
	for _, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			for _, n := range certNames(ctx, a, port) {
				mu.Lock()
				if !seen[n] {
					seen[n] = true
					names = append(names, n)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(names)
	if len(names) > 30 {
		names = names[:30]
	}
	return names, len(addrs)
}

// certNames reads the names on the certificate of a TLS 1.3 + HTTP/2
// server at addr, without sending a name.
func certNames(ctx context.Context, addr netip.Addr, port int) []string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		return nil
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(3 * time.Second))                                                                                     //nolint:errcheck
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS13}) //nolint:gosec
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil
	}
	st := conn.ConnectionState()
	if st.NegotiatedProtocol != "h2" || len(st.PeerCertificates) == 0 {
		return nil
	}
	leaf := st.PeerCertificates[0]
	var out []string
	for _, n := range append([]string{leaf.Subject.CommonName}, leaf.DNSNames...) {
		n = strings.ToLower(strings.TrimPrefix(n, "*."))
		if n == "" || !strings.Contains(n, ".") || net.ParseIP(n) != nil || strings.HasSuffix(n, ".local") ||
			strings.Contains(n, "localhost") || strings.Contains(n, "invalid") || strings.Contains(n, "traefik.default") {
			continue
		}
		out = append(out, n)
		if len(out) >= 3 {
			break
		}
	}
	return out
}
