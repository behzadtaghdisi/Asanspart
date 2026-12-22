// Package client is the panel's side of the node API. It trusts exactly the
// certificate named in the node key, so no certificate authority is needed
// and nobody else can pose as the node.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
	"github.com/behzadtaghdisi/asanspart/internal/snitest"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
)

// Client calls one node.
type Client struct {
	base   string
	secret string
	http   *http.Client
}

// New returns a client for the node at address with key.
func New(address string, key nodeapi.Key) *Client {
	want, _ := hex.DecodeString(key.CertSHA256)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The certificate is self-signed; it is checked by its hash below.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("node sent no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("node certificate does not match the node key")
			}
			return nil
		},
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         dialPreferIPv4,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     time.Minute,
	}
	return &Client{
		base:   "https://" + net.JoinHostPort(address, strconv.Itoa(key.Port)),
		secret: key.Secret,
		http:   &http.Client{Transport: tr, Timeout: 2 * time.Minute},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// Installing a core answers 202 Accepted: it goes on in the background.
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e nodeapi.Error
		json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&e) //nolint:errcheck
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("node: %s", e.Error)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// Status asks the node how it is.
func (c *Client) Status(ctx context.Context) (*nodeapi.Status, error) {
	var st nodeapi.Status
	return &st, c.do(ctx, http.MethodGet, "/v1/status", nil, &st)
}

// Apply pushes the desired state.
func (c *Client) Apply(ctx context.Context, req nodeapi.ApplyRequest) (*nodeapi.ApplyResponse, error) {
	var res nodeapi.ApplyResponse
	return &res, c.do(ctx, http.MethodPost, "/v1/apply", req, &res)
}

// Traffic acknowledges the saved batches, sends limits and fetches the
// traffic not saved yet.
func (c *Client) Traffic(ctx context.Context, req nodeapi.TrafficRequest) (*nodeapi.TrafficResponse, error) {
	var res nodeapi.TrafficResponse
	return &res, c.do(ctx, http.MethodPost, "/v1/traffic", req, &res)
}

// Stop shuts Xray down until the next Apply.
func (c *Client) Stop(ctx context.Context) error {
	var out map[string]string
	return c.do(ctx, http.MethodPost, "/v1/stop", map[string]string{}, &out)
}

// Restart restarts Xray ("xray") or the node service ("service").
func (c *Client) Restart(ctx context.Context, what string) error {
	var out map[string]string
	return c.do(ctx, http.MethodPost, "/v1/restart", nodeapi.RestartRequest{What: what}, &out)
}

// Core installs ("install") or removes ("uninstall") an optional core such
// as "openvpn" on the node. It runs in the background on the node.
func (c *Client) Core(ctx context.Context, name, action string) error {
	var out map[string]any
	return c.do(ctx, http.MethodPost, "/v1/cores/"+name+"/"+action, map[string]string{}, &out)
}

// Probe tests an outbound or a Psiphon tunnel from the node.
func (c *Client) Probe(ctx context.Context, req nodeapi.ProbeRequest) (*probe.Result, error) {
	var res probe.Result
	return &res, c.do(ctx, http.MethodPost, "/v1/probe", req, &res)
}

// SNI tests server names from the node, or looks for names hosted next to
// it.
func (c *Client) SNI(ctx context.Context, req snitest.Request) (*snitest.Report, error) {
	var res snitest.Report
	return &res, c.do(ctx, http.MethodPost, "/v1/sni", req, &res)
}

// ACMEChallenge makes the node answer (or, with an empty keyAuth, stop
// answering) an ACME HTTP-01 challenge on its port 80.
func (c *Client) ACMEChallenge(ctx context.Context, token, keyAuth string) error {
	var out map[string]string
	return c.do(ctx, http.MethodPost, "/v1/acme", nodeapi.ACMERequest{Token: token, KeyAuth: keyAuth}, &out)
}

// Warp registers a WARP device from the node's network.
func (c *Client) Warp(ctx context.Context, license string) (*warp.Account, error) {
	var res warp.Account
	return &res, c.do(ctx, http.MethodPost, "/v1/warp", nodeapi.WarpRequest{License: license}, &res)
}

// PutAsset uploads a file to the node's asset folder.
func (c *Client) PutAsset(ctx context.Context, name string, content []byte, sha256Hex string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/v1/assets/"+url.PathEscape(name), bytes.NewReader(content))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Content-Sha256", sha256Hex)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var e nodeapi.Error
		json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&e) //nolint:errcheck
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("node: %s", e.Error)
	}
	return nil
}

// DeleteAsset removes a file from the node's asset folder.
func (c *Client) DeleteAsset(ctx context.Context, name string) error {
	var out map[string]string
	return c.do(ctx, http.MethodDelete, "/v1/assets/"+url.PathEscape(name), nil, &out)
}

// SingBox installs ("install", downloading version, "" for the newest) or
// removes ("uninstall") sing-box on the node, in the background.
func (c *Client) SingBox(ctx context.Context, action, version string) error {
	var out map[string]any
	return c.do(ctx, http.MethodPost, "/v1/cores/singbox/"+action, map[string]string{"version": version}, &out)
}

// UploadSingBox installs sing-box on the node from a release archive or the
// program, for nodes that cannot reach GitHub.
func (c *Client) UploadSingBox(ctx context.Context, archive []byte) error {
	return c.putRaw(ctx, http.MethodPost, "/v1/cores/singbox/upload", archive, "")
}

// PutProgram sends the node a new version of the program, which the node's
// updater installs (the node restarts on its own).
func (c *Client) PutProgram(ctx context.Context, program []byte, sha256Hex string) error {
	return c.putRaw(ctx, http.MethodPut, "/v1/program", program, sha256Hex)
}

// putRaw sends a large body, with no time limit but ctx's.
func (c *Client) putRaw(ctx context.Context, method, path string, body []byte, sha256Hex string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	if sha256Hex != "" {
		req.Header.Set("X-Content-Sha256", sha256Hex)
	}
	hc := &http.Client{Transport: c.http.Transport}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		var e nodeapi.Error
		json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&e) //nolint:errcheck
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("node: %s", e.Error)
	}
	return nil
}

// Close releases idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// dialPreferIPv4 connects over IPv4 when the node's address has one and
// falls back to IPv6. Go would try IPv6 first for a name with both records;
// the node then sees the panel's IPv6 address, which its setup key may not
// allow, and the panel shows the node as never connecting.
func dialPreferIPv4(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	if c, err4 := d.DialContext(ctx, "tcp4", addr); err4 == nil {
		return c, nil
	} else if c, err6 := d.DialContext(ctx, "tcp6", addr); err6 == nil {
		return c, nil
	} else {
		return nil, err4
	}
}
