package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CloudflareAPI is Cloudflare's API; tests point it elsewhere.
var CloudflareAPI = "https://api.cloudflare.com/client/v4"

// DNSWait is how long to wait after creating a TXT record before asking the
// authority to check it, for the record to reach Cloudflare's name servers.
var DNSWait = 20 * time.Second

// CloudflareSolver answers DNS-01 with TXT records in Cloudflare. The token
// needs the Zone:DNS:Edit permission on the domain's zone.
type CloudflareSolver struct {
	Token  string
	Client *http.Client

	mu      sync.Mutex
	records map[string][2]string // token -> zone id, record id
}

// Type implements Solver.
func (s *CloudflareSolver) Type() string { return "dns-01" }

type cfResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (s *CloudflareSolver) call(ctx context.Context, method, path string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, CloudflareAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Content-Type", "application/json")
	hc := s.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("reach Cloudflare: %w", err)
	}
	defer res.Body.Close()
	var r cfResponse
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
		return fmt.Errorf("cloudflare answered %s", res.Status)
	}
	if !r.Success {
		msgs := []string{}
		for _, e := range r.Errors {
			msgs = append(msgs, e.Message)
		}
		return fmt.Errorf("cloudflare: %s", strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

// zone finds the Cloudflare zone holding domain.
func (s *CloudflareSolver) zone(ctx context.Context, domain string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	for i := 0; i+1 < len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		var zones []struct {
			ID string `json:"id"`
		}
		if err := s.call(ctx, http.MethodGet, "/zones?name="+name, nil, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", errors.New("no zone for " + domain + " in this Cloudflare account; check the token's zone access")
}

// Present implements Solver.
func (s *CloudflareSolver) Present(ctx context.Context, domain, token, value string) error {
	domain = strings.TrimPrefix(domain, "*.")
	zone, err := s.zone(ctx, domain)
	if err != nil {
		return err
	}
	var rec struct {
		ID string `json:"id"`
	}
	if err := s.call(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", map[string]any{
		"type": "TXT", "name": "_acme-challenge." + domain, "content": value, "ttl": 60,
	}, &rec); err != nil {
		return err
	}
	s.mu.Lock()
	if s.records == nil {
		s.records = map[string][2]string{}
	}
	s.records[token] = [2]string{zone, rec.ID}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(DNSWait):
	}
	return nil
}

// CleanUp implements Solver.
func (s *CloudflareSolver) CleanUp(ctx context.Context, _, token string) {
	s.mu.Lock()
	r, ok := s.records[token]
	delete(s.records, token)
	s.mu.Unlock()
	if ok {
		s.call(ctx, http.MethodDelete, "/zones/"+r[0]+"/dns_records/"+r[1], nil, nil) //nolint:errcheck
	}
}
