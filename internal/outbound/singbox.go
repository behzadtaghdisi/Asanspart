package outbound

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SingboxObject is a rendered sing-box object. WireGuard is an endpoint in
// current sing-box, so it goes under "endpoints"; everything else under
// "outbounds".
type SingboxObject struct {
	Endpoint bool           `json:"endpoint,omitempty"`
	Value    map[string]any `json:"value"`
}

// ToSingbox renders the outbound for sing-box with the given tag.
func (s *Spec) ToSingbox(tag string) (*SingboxObject, error) {
	if reason := s.singboxLimit(); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedByCore, reason)
	}
	if s.Protocol == Raw {
		var out obj
		if err := json.Unmarshal(s.RawConfig.JSON, &out); err != nil {
			return nil, fmt.Errorf("raw JSON: %v", err)
		}
		if tag != "" {
			out["tag"] = tag
		}
		return &SingboxObject{Endpoint: s.RawConfig.Endpoint, Value: out}, nil
	}

	out := obj{"tag": tag, "server": s.Server, "server_port": s.Port}
	endpoint := false
	switch s.Protocol {
	case VLESS:
		out["type"] = "vless"
		out["uuid"] = s.UUID
		if s.Flow != "" {
			out["flow"] = s.Flow
		}
		s.singboxStream(out)
	case VMess:
		method := s.Method
		if method == "" {
			method = "auto"
		}
		out["type"] = "vmess"
		out["uuid"] = s.UUID
		out["security"] = method
		if s.AlterID > 0 {
			out["alter_id"] = s.AlterID
		}
		s.singboxStream(out)
	case Trojan:
		out["type"] = "trojan"
		out["password"] = s.Password
		s.singboxStream(out)
	case Shadowsocks:
		out["type"] = "shadowsocks"
		out["method"] = s.Method
		out["password"] = s.Password
		if s.Plugin != "" {
			out["plugin"] = ssSingboxPlugins[s.Plugin]
			if s.PluginOpts != "" {
				out["plugin_opts"] = s.PluginOpts
			}
		}
		if s.UDPOverTCP {
			out["udp_over_tcp"] = true
		}
	case Hysteria2:
		out["type"] = "hysteria2"
		out["password"] = s.Password
		s.singboxHysteriaCommon(out)
		if h := s.Hysteria; h != nil && h.Obfs == "salamander" {
			out["obfs"] = obj{"type": "salamander", "password": h.ObfsPassword}
		}
		out["tls"] = singboxTLS(s.TLS, true)
	case Hysteria:
		out["type"] = "hysteria"
		if s.Password != "" {
			out["auth_str"] = s.Password
		}
		s.singboxHysteriaCommon(out)
		if h := s.Hysteria; h != nil {
			if h.ObfsPassword != "" {
				out["obfs"] = h.ObfsPassword
			}
			if h.RecvWindowConn > 0 {
				out["recv_window_conn"] = h.RecvWindowConn
			}
			if h.RecvWindow > 0 {
				out["recv_window"] = h.RecvWindow
			}
		}
		out["tls"] = singboxTLS(s.TLS, true)
	case TUIC:
		out["type"] = "tuic"
		out["uuid"] = s.UUID
		out["password"] = s.Password
		if t := s.TUIC; t != nil {
			if t.CongestionControl != "" {
				out["congestion_control"] = t.CongestionControl
			}
			if t.UDPRelayMode != "" {
				out["udp_relay_mode"] = t.UDPRelayMode
			}
			if t.ZeroRTT {
				out["zero_rtt_handshake"] = true
			}
			if t.Heartbeat != "" {
				out["heartbeat"] = t.Heartbeat
			}
		}
		tls := singboxTLS(s.TLS, true)
		if _, ok := tls["alpn"]; !ok {
			tls["alpn"] = []string{"h3"}
		}
		out["tls"] = tls
	case AnyTLS:
		out["type"] = "anytls"
		out["password"] = s.Password
		out["tls"] = singboxTLS(s.TLS, true)
	case Naive:
		out["type"] = "naive"
		out["username"] = s.Username
		out["password"] = s.Password
		out["tls"] = singboxTLS(s.TLS, true)
		if s.Transport != nil && s.Transport.Type == "quic" {
			out["quic"] = true
		}
	case SSH:
		out["type"] = "ssh"
		out["user"] = s.Username
		if s.Password != "" {
			out["password"] = s.Password
		}
		if s.SSH != nil {
			if s.SSH.PrivateKey != "" {
				out["private_key"] = s.SSH.PrivateKey
			}
			if len(s.SSH.HostKey) > 0 {
				out["host_key"] = s.SSH.HostKey
			}
		}
	case SOCKS:
		version := s.SocksVersion
		if version == "" {
			version = "5"
		}
		out["type"] = "socks"
		out["version"] = version
		if s.Username != "" {
			out["username"] = s.Username
		}
		if s.Password != "" {
			out["password"] = s.Password
		}
		if s.UDPOverTCP {
			out["udp_over_tcp"] = true
		}
	case HTTP:
		out["type"] = "http"
		if s.Username != "" {
			out["username"] = s.Username
		}
		if s.Password != "" {
			out["password"] = s.Password
		}
		if s.TLS != nil {
			out["tls"] = singboxTLS(s.TLS, false)
		}
	case WireGuard, WARP:
		out = s.singboxWireGuard(tag)
		endpoint = true
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedByCore, s.Protocol)
	}
	if s.Via != "" {
		out["detour"] = s.Via
	}
	return &SingboxObject{Endpoint: endpoint, Value: out}, nil
}

// singboxStream adds TLS and transport for VLESS, VMess and Trojan.
func (s *Spec) singboxStream(out obj) {
	if s.TLS != nil {
		out["tls"] = singboxTLS(s.TLS, false)
	}
	t := s.Transport
	if t == nil {
		return
	}
	switch t.Type {
	case "ws":
		path, earlyData := splitEarlyData(t.Path)
		tr := obj{"type": "ws", "path": path}
		if t.Host != "" {
			tr["headers"] = obj{"Host": t.Host}
		}
		if earlyData > 0 {
			tr["max_early_data"] = earlyData
			tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		out["transport"] = tr
	case "httpupgrade":
		tr := obj{"type": "httpupgrade", "path": t.Path}
		if t.Host != "" {
			tr["host"] = t.Host
		}
		out["transport"] = tr
	case "grpc":
		out["transport"] = obj{"type": "grpc", "service_name": t.ServiceName}
	case "http":
		tr := obj{"type": "http"}
		if t.Path != "" {
			tr["path"] = t.Path
		}
		if t.Host != "" {
			tr["host"] = splitList(t.Host)
		}
		out["transport"] = tr
	case "quic":
		out["transport"] = obj{"type": "quic"}
	}
}

// splitEarlyData turns Xray's "/path?ed=2048" into a path and an early-data size.
func splitEarlyData(path string) (string, int) {
	base, query, ok := strings.Cut(path, "?")
	if !ok {
		return path, 0
	}
	var rest []string
	ed := 0
	for _, kv := range strings.Split(query, "&") {
		if v, found := strings.CutPrefix(kv, "ed="); found {
			if n, err := strconv.Atoi(v); err == nil {
				ed = n
				continue
			}
		}
		if kv != "" {
			rest = append(rest, kv)
		}
	}
	if len(rest) > 0 {
		base += "?" + strings.Join(rest, "&")
	}
	return base, ed
}

func (s *Spec) singboxHysteriaCommon(out obj) {
	if hop := hopPorts(s.Ports); hop != "" {
		var ranges []string
		for _, p := range strings.Split(hop, ",") {
			lo, hi, isRange := strings.Cut(p, "-")
			if !isRange {
				hi = lo
			}
			ranges = append(ranges, lo+":"+hi)
		}
		out["server_ports"] = ranges
		if s.Hysteria != nil && s.Hysteria.HopInterval > 0 {
			out["hop_interval"] = strconv.Itoa(s.Hysteria.HopInterval) + "s"
		}
	}
	if h := s.Hysteria; h != nil {
		if h.UpMbps > 0 {
			out["up_mbps"] = h.UpMbps
		}
		if h.DownMbps > 0 {
			out["down_mbps"] = h.DownMbps
		}
	}
}

// singboxTLS renders the tls block. quic is true for QUIC-based protocols,
// which take no uTLS fingerprint.
func singboxTLS(t *TLS, quic bool) obj {
	m := obj{"enabled": true}
	if t == nil {
		return m
	}
	if t.ServerName != "" {
		m["server_name"] = t.ServerName
	}
	if t.DisableSNI {
		m["disable_sni"] = true
	}
	// sing-box cannot pin Xray's certificate hash; like other panels, an
	// outbound with a pin skips verification there (Validate warns).
	if t.Insecure || t.PinnedPeerCertSHA256 != "" {
		m["insecure"] = true
	}
	if len(t.ALPN) > 0 {
		m["alpn"] = t.ALPN
	}
	if !quic && (t.Fingerprint != "" || t.Reality) {
		fp := t.Fingerprint
		if fp == "" || fp == "randomizednoalpn" || fp == "unsafe" {
			fp = "chrome"
		}
		m["utls"] = obj{"enabled": true, "fingerprint": fp}
	}
	if t.Reality {
		r := obj{"enabled": true, "public_key": t.PublicKey}
		if t.ShortID != "" {
			r["short_id"] = t.ShortID
		}
		m["reality"] = r
		delete(m, "alpn")
	}
	return m
}

func (s *Spec) singboxWireGuard(tag string) obj {
	w := s.WireGuard
	if w == nil {
		w = &WireGuardOptions{}
	}
	allowed := w.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	peer := obj{
		"address":     s.Server,
		"port":        s.Port,
		"public_key":  w.PeerPublicKey,
		"allowed_ips": allowed,
	}
	if w.PreSharedKey != "" {
		peer["pre_shared_key"] = w.PreSharedKey
	}
	if w.KeepAlive != 0 {
		peer["persistent_keepalive_interval"] = w.KeepAlive
	}
	if len(w.Reserved) > 0 {
		peer["reserved"] = w.Reserved
	}
	out := obj{
		"type":        "wireguard",
		"tag":         tag,
		"address":     w.LocalAddress,
		"private_key": w.PrivateKey,
		"peers":       []any{peer},
	}
	if w.MTU != 0 {
		out["mtu"] = w.MTU
	}
	return out
}
