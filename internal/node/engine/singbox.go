package engine

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"

	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// Inbounds that run on sing-box (see package singbox): sing-box serves the
// protocol, and each user's connections come back into this Xray through a
// local VLESS inbound with the inbound's own tag, as that user. Xray then
// counts, limits and routes them like any other connection.

// SetSingBox lets the engine run inbounds on m.
func (e *Engine) SetSingBox(m *singbox.Manager) {
	e.mu.Lock()
	e.sb = m
	e.mu.Unlock()
}

// SingBoxError is why the sing-box inbounds do not run, if they do not.
func (e *Engine) SingBoxError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sbErr
}

// bridgeInbound is the Xray inbound a sing-box inbound's users arrive on.
func bridgeInbound(tag string, port int) xrayconf.Inbound {
	raw, _ := json.Marshal(map[string]any{
		"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
		"settings": map[string]any{"decryption": "none"},
		"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
	})
	return xrayconf.Inbound{Tag: tag, Protocol: xrayconf.VLESS, Port: port, Network: "tcp", Security: "none", Raw: raw}
}

// sbUserOf is a user as sing-box gets it.
func sbUserOf(in *xrayconf.Inbound, c xrayconf.Client) singbox.User {
	if in.Protocol == xrayconf.WireGuard {
		return singbox.User{UUID: c.UUID, Source: in.WGPeerAddr(c.ID).String(), JSON: xrayconf.SingBoxPeer(in, c)}
	}
	return singbox.User{Name: xrayconf.Email(c.ID), UUID: c.UUID, JSON: xrayconf.ClientJSON(in, c)}
}

// bridgePort is the local port of a sing-box inbound's bridge. It stays the
// same for a tag while the node runs.
func (e *Engine) bridgePort(tag string) (int, error) {
	if p := e.sbPorts[tag]; p != 0 {
		return p, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close() //nolint:errcheck
	e.sbPorts[tag] = p
	return p, nil
}

// sbWireGuard is a WireGuard inbound's server settings for sing-box.
func sbWireGuard(in *xrayconf.Inbound) (*singbox.WireGuard, error) {
	var raw struct {
		Settings struct {
			SecretKey string `json:"secretKey"`
			MTU       int    `json:"mtu"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return nil, err
	}
	key, err := xrayconf.WGPrivateStd(raw.Settings.SecretKey)
	if err != nil {
		return nil, err
	}
	p, err := netip.ParsePrefix(in.WGSubnet)
	if err != nil {
		return nil, errors.New("invalid WireGuard subnet")
	}
	self := netip.PrefixFrom(p.Masked().Addr().Next(), p.Bits())
	return &singbox.WireGuard{PrivateKey: key, Address: self.String(), MTU: raw.Settings.MTU}, nil
}

// syncSingBox runs sing-box with the inbounds and users it serves now. Only
// new users (or changed settings) restart sing-box: a user who left is
// already refused by Xray, so sing-box keeps them until the next restart.
func (e *Engine) syncSingBox() {
	if e.sb == nil {
		return
	}
	var list []singbox.Inbound
	var tags []string
	grew := false
	var hops []portHop
	now := map[string]map[string]string{} // tag -> email -> user JSON
	for tag, r := range e.inbounds {
		if r.sb == nil {
			continue
		}
		in := singbox.Inbound{Tag: tag, Port: r.sb.Port, Bridge: r.bridge}
		want := e.sbUsers[tag]
		emails := make([]string, 0, len(want))
		for email := range want {
			emails = append(emails, email)
		}
		sort.Strings(emails)
		applied := e.sbApplied[tag]
		now[tag] = map[string]string{}
		for _, email := range emails {
			in.Users = append(in.Users, want[email])
			now[tag][email] = string(want[email].JSON)
			if applied == nil || applied[email] != string(want[email].JSON) {
				grew = true
			}
		}
		if r.sb.Protocol == xrayconf.WireGuard {
			wg, err := sbWireGuard(r.sb)
			if err != nil {
				e.sbErr = "WireGuard " + tag + ": " + err.Error()
				continue
			}
			in.WireGuard = wg
		} else {
			var raw struct {
				Settings json.RawMessage `json:"settings"`
			}
			json.Unmarshal(r.sb.Raw, &raw) //nolint:errcheck
			in.Options = raw.Settings
			if h, ok := hopOf(r.sb.Raw, r.sb.Port); ok {
				hops = append(hops, h)
			}
		}
		list = append(list, in)
		tags = append(tags, tag)
	}
	applyPortHops(hops)
	if len(list) == 0 {
		e.sb.Sync(nil, nil) //nolint:errcheck
		e.sbApplied = nil
		return
	}
	sort.Strings(tags)
	cfg, err := singbox.BuildConfig(list)
	if err != nil {
		e.sbErr = err.Error()
		return
	}
	// Leaving users alone do not restart sing-box; settings do (they
	// change the config sing-box runs with, which Sync compares).
	if !grew && e.sbAppliedBase == settingsKey(list) {
		return
	}
	if err := e.sb.Sync(cfg, tags); err != nil {
		e.sbErr = err.Error()
		return
	}
	e.sbErr = ""
	e.sbAppliedBase = settingsKey(list)
	e.sbApplied = now
}

// settingsKey describes the inbounds without their users.
func settingsKey(list []singbox.Inbound) string {
	b, _ := json.Marshal(func() []singbox.Inbound {
		out := make([]singbox.Inbound, len(list))
		for i, in := range list {
			in.Users = nil
			out[i] = in
		}
		return out
	}())
	return string(b)
}
