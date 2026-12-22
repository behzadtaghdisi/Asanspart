package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ArvanAPI is ArvanCloud's CDN/DNS API; tests point it elsewhere.
var ArvanAPI = "https://napi.arvancloud.ir/cdn/4.0"

// ArvanSolver answers DNS-01 with TXT records in ArvanCloud's DNS, the usual
// home of .ir domains (Cloudflare does not take them). Key is an API key
// from the ArvanCloud panel (Profile → API keys), with or without its
// "Apikey " prefix.
//
// DNS-01 needs nothing from the server the domain points to, so it also
// works for a node in Iran whose port 80 Let's Encrypt cannot reach from
// abroad, and for a domain behind ArvanCloud's CDN.
type ArvanSolver struct {
	Key    string
	Client *http.Client

	mu      sync.Mutex
	records map[string][2]string // token -> zone, record id
}

// Type implements Solver.
func (s *ArvanSolver) Type() string { return "dns-01" }

func (s *ArvanSolver) auth() string {
	k := strings.TrimSpace(s.Key)
	if !strings.HasPrefix(strings.ToLower(k), "apikey ") {
		k = "Apikey " + k
	}
	return k
}

func (s *ArvanSolver) call(ctx context.Context, method, path string, body, out any) (int, error) {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, ArvanAPI+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", s.auth())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	hc := s.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("reach ArvanCloud: %w", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return res.StatusCode, errors.New("arvancloud refused the API key (check it and its DNS access)")
	}
	if res.StatusCode >= 300 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &e) //nolint:errcheck
		if e.Message == "" {
			e.Message = res.Status
		}
		return res.StatusCode, fmt.Errorf("arvancloud: %s", e.Message)
	}
	if out != nil {
		var wrap struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			return res.StatusCode, fmt.Errorf("arvancloud answered %s", res.Status)
		}
		return res.StatusCode, json.Unmarshal(wrap.Data, out)
	}
	return res.StatusCode, nil
}

// zone finds the ArvanCloud domain (zone) that holds name.
func (s *ArvanSolver) zone(ctx context.Context, name string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i+1 < len(labels); i++ {
		z := strings.Join(labels[i:], ".")
		code, err := s.call(ctx, http.MethodGet, "/domains/"+url.PathEscape(z), nil, nil)
		if err == nil {
			return z, nil
		}
		if code == http.StatusUnauthorized || code == http.StatusForbidden || code == 0 {
			return "", err
		}
	}
	return "", errors.New("no ArvanCloud domain holds " + name + "; add the domain to ArvanCloud's DNS first")
}

// Present implements Solver.
func (s *ArvanSolver) Present(ctx context.Context, domain, token, value string) error {
	domain = strings.TrimPrefix(domain, "*.")
	zone, err := s.zone(ctx, domain)
	if err != nil {
		return err
	}
	sub := "_acme-challenge"
	if rest := strings.TrimSuffix(domain, "."+zone); rest != domain && rest != "" {
		sub += "." + rest
	}
	var rec struct {
		ID string `json:"id"`
	}
	if _, err := s.call(ctx, http.MethodPost, "/domains/"+url.PathEscape(zone)+"/dns-records", map[string]any{
		"type": "txt", "name": sub, "value": map[string]string{"text": value}, "ttl": 120, "cloud": false,
	}, &rec); err != nil {
		return err
	}
	s.mu.Lock()
	if s.records == nil {
		s.records = map[string][2]string{}
	}
	s.records[token] = [2]string{zone, rec.ID}
	s.mu.Unlock()
	// ArvanCloud's name servers take a little longer than Cloudflare's.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(DNSWait + 20*time.Second):
	}
	return nil
}

// CleanUp implements Solver.
func (s *ArvanSolver) CleanUp(ctx context.Context, _, token string) {
	s.mu.Lock()
	r, ok := s.records[token]
	delete(s.records, token)
	s.mu.Unlock()
	if ok && r[1] != "" {
		s.call(ctx, http.MethodDelete, "/domains/"+url.PathEscape(r[0])+"/dns-records/"+url.PathEscape(r[1]), nil, nil) //nolint:errcheck
	}
}
