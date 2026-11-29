// Package warp registers a Cloudflare WARP device and turns it into an Xray
// WireGuard outbound, the way Cloudflare's own app does: a new WireGuard key
// is registered with Cloudflare's client API, which answers with the
// addresses, the peer and the "reserved" bytes the connection needs.
package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// API is Cloudflare's client API; tests point it elsewhere.
var API = "https://api.cloudflareclient.com/v0a4005"

// DefaultEndpoint is where WARP listens; any of Cloudflare's WARP addresses
// and ports work, and a scanned address can be faster.
const DefaultEndpoint = "engage.cloudflareclient.com:2408"

// Account is a registered WARP device.
type Account struct {
	ID         string `json:"id"`
	Token      string `json:"token"`
	License    string `json:"license,omitempty"`
	Plus       bool   `json:"plus"`
	PrivateKey string `json:"privateKey"`
	PeerKey    string `json:"peerPublicKey"`
	AddressV4  string `json:"addressV4"`
	AddressV6  string `json:"addressV6"`
	Reserved   []int  `json:"reserved"`
	Endpoint   string `json:"endpoint"`
}

func headers(req *http.Request, token string) {
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.30-3596")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func call(ctx context.Context, hc *http.Client, method, path, token string, body, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, method, API+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	headers(req, token)
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("reach Cloudflare: %w", err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("cloudflare answered %s: %s", res.Status, msg)
	}
	return json.Unmarshal(data, out)
}

type regResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		License  string `json:"license"`
		WarpPlus bool   `json:"warp_plus"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host string `json:"host"`
				V4   string `json:"v4"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// NewKey returns a WireGuard private key and its public key, in base64.
func NewKey() (private, public string, err error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	pub, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// Register creates a WARP device. With a license key (from a WARP+
// subscription) the device becomes WARP+.
func Register(ctx context.Context, hc *http.Client, license string) (*Account, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	priv, pub, err := NewKey()
	if err != nil {
		return nil, err
	}
	var r regResponse
	err = call(ctx, hc, http.MethodPost, "/reg", "", map[string]any{
		"install_id": "", "fcm_token": "", "tos": time.Now().UTC().Format(time.RFC3339Nano), "key": pub,
		"type": "Android", "model": "PC", "locale": "en_US", "warp_enabled": true,
	}, &r)
	if err != nil {
		return nil, err
	}
	if r.ID == "" || r.Token == "" || len(r.Config.Peers) == 0 || r.Config.Interface.Addresses.V4 == "" {
		return nil, errors.New("cloudflare's answer has no device configuration")
	}
	a := &Account{ID: r.ID, Token: r.Token, License: r.Account.License, Plus: r.Account.WarpPlus, PrivateKey: priv,
		PeerKey: r.Config.Peers[0].PublicKey, AddressV4: r.Config.Interface.Addresses.V4,
		AddressV6: r.Config.Interface.Addresses.V6, Endpoint: DefaultEndpoint}
	if h := r.Config.Peers[0].Endpoint.Host; h != "" && strings.Contains(h, ":") {
		a.Endpoint = h
	}
	if id, err := base64.StdEncoding.DecodeString(r.Config.ClientID); err == nil && len(id) == 3 {
		a.Reserved = []int{int(id[0]), int(id[1]), int(id[2])}
	}
	if license = strings.TrimSpace(license); license != "" {
		var acc struct {
			License  string `json:"license"`
			WarpPlus bool   `json:"warp_plus"`
		}
		if err := call(ctx, hc, http.MethodPut, "/reg/"+a.ID+"/account", a.Token, map[string]string{"license": license}, &acc); err != nil {
			return a, fmt.Errorf("the device was made but the license key was refused: %w", err)
		}
		a.License, a.Plus = acc.License, acc.WarpPlus
	}
	return a, nil
}

// Outbound returns an Xray WireGuard outbound for the account. endpoint
// overrides the account's when set.
func Outbound(a *Account, tag, endpoint string) map[string]any {
	if endpoint == "" {
		endpoint = a.Endpoint
	}
	addrs := []string{a.AddressV4 + "/32"}
	if a.AddressV6 != "" {
		addrs = append(addrs, a.AddressV6+"/128")
	}
	settings := map[string]any{
		"secretKey": a.PrivateKey,
		"address":   addrs,
		"peers": []any{map[string]any{
			"publicKey":  a.PeerKey,
			"endpoint":   endpoint,
			"allowedIPs": []string{"0.0.0.0/0", "::/0"},
			"keepAlive":  25,
		}},
		"mtu":            1280,
		"domainStrategy": "ForceIP",
	}
	if len(a.Reserved) == 3 {
		settings["reserved"] = a.Reserved
	}
	return map[string]any{
		"tag": tag, "protocol": "wireguard", "settings": settings,
		"_asp": map[string]any{"kind": "warp", "warpId": a.ID, "warpPlus": a.Plus},
	}
}
