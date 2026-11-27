package outbound

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// obj is a JSON object under construction.
type obj = map[string]any

// ToXray renders the outbound as an Xray outbound object with the given tag.
func (s *Spec) ToXray(tag string) (map[string]any, error) {
	if reason := s.xrayLimit(); reason != "" {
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
		return out, nil
	}

	out := obj{"tag": tag}
	var stream obj
	switch s.Protocol {
	case VLESS:
		enc := s.Encryption
		if enc == "" {
			enc = "none"
		}
		user := obj{"id": s.UUID, "encryption": enc}
		if s.Flow != "" {
			user["flow"] = s.Flow
		}
		out["protocol"] = "vless"
		out["settings"] = obj{"vnext": []any{obj{"address": s.Server, "port": s.Port, "users": []any{user}}}}
		stream = s.xrayStream()
	case VMess:
		method := s.Method
		if method == "" {
			method = "auto"
		}
		user := obj{"id": s.UUID, "security": method}
		if s.AlterID > 0 {
			user["alterId"] = s.AlterID
		}
		out["protocol"] = "vmess"
		out["settings"] = obj{"vnext": []any{obj{"address": s.Server, "port": s.Port, "users": []any{user}}}}
		stream = s.xrayStream()
	case Trojan:
		out["protocol"] = "trojan"
		out["settings"] = obj{"servers": []any{obj{"address": s.Server, "port": s.Port, "password": s.Password}}}
		stream = s.xrayStream()
	case Shadowsocks:
		server := obj{"address": s.Server, "port": s.Port, "method": s.Method, "password": s.Password}
		if s.UDPOverTCP {
			server["uot"] = true
			server["UoTVersion"] = 2
		}
		out["protocol"] = "shadowsocks"
		out["settings"] = obj{"servers": []any{server}}
	case SOCKS, HTTP:
		server := obj{"address": s.Server, "port": s.Port}
		if s.Username != "" || s.Password != "" {
			server["users"] = []any{obj{"user": s.Username, "pass": s.Password}}
		}
		out["protocol"] = map[Protocol]string{SOCKS: "socks", HTTP: "http"}[s.Protocol]
		out["settings"] = obj{"servers": []any{server}}
		if s.Protocol == HTTP && s.TLS != nil {
			stream = obj{"network": "tcp", "security": "tls", "tlsSettings": xrayTLS(s.TLS)}
		}
	case WireGuard, WARP:
		out["protocol"] = "wireguard"
		out["settings"] = s.xrayWireGuard()
	case Hysteria2:
		out["protocol"] = "hysteria"
		out["settings"] = obj{"address": s.Server, "port": s.Port, "version": 2}
		stream = obj{
			"network":          "hysteria",
			"hysteriaSettings": obj{"version": 2, "auth": s.Password},
			"security":         "tls",
			"tlsSettings":      xrayTLS(s.TLS),
		}
		if fm := s.xrayHysteriaFinalMask(); fm != nil {
			stream["finalmask"] = fm
		}
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedByCore, s.Protocol)
	}

	if s.Via != "" {
		if stream == nil {
			stream = obj{}
		}
		stream["sockopt"] = obj{"dialerProxy": s.Via}
	}
	if stream != nil {
		out["streamSettings"] = stream
	}
	if s.Mux != nil && s.Mux.Enabled {
		mux := obj{"enabled": true}
		if s.Mux.Concurrency != 0 {
			mux["concurrency"] = s.Mux.Concurrency
		}
		if s.Mux.XUDPConcurrency != 0 {
			mux["xudpConcurrency"] = s.Mux.XUDPConcurrency
		}
		if s.Mux.XUDPProxyUDP443 != "" {
			mux["xudpProxyUDP443"] = s.Mux.XUDPProxyUDP443
		}
		out["mux"] = mux
	}
	return out, nil
}

// xrayStream builds streamSettings for VLESS, VMess and Trojan.
func (s *Spec) xrayStream() obj {
	t := s.Transport
	if t == nil {
		t = &Transport{Type: "tcp"}
	}
	st := obj{"network": t.Type}
	switch t.Type {
	case "tcp":
		if t.HeaderType == "http" {
			req := obj{}
			if t.Path != "" {
				req["path"] = splitList(t.Path)
			}
			if t.Host != "" {
				req["headers"] = obj{"Host": splitList(t.Host)}
			}
			st["tcpSettings"] = obj{"header": obj{"type": "http", "request": req}}
		}
	case "ws":
		ws := obj{"path": t.Path}
		if t.Host != "" {
			ws["host"] = t.Host
		}
		st["wsSettings"] = ws
	case "httpupgrade":
		hu := obj{"path": t.Path}
		if t.Host != "" {
			hu["host"] = t.Host
		}
		st["httpupgradeSettings"] = hu
	case "grpc":
		g := obj{"serviceName": t.ServiceName, "multiMode": t.Mode == "multi"}
		if t.Authority != "" {
			g["authority"] = t.Authority
		}
		st["grpcSettings"] = g
	case "xhttp":
		x := obj{"path": t.Path}
		if t.Host != "" {
			x["host"] = t.Host
		}
		if t.Mode != "" {
			x["mode"] = t.Mode
		}
		if len(t.Extra) > 0 {
			x["extra"] = t.Extra
		}
		st["xhttpSettings"] = x
	case "kcp":
		k := obj{}
		if t.MTU != 0 {
			k["mtu"] = t.MTU
		}
		if t.TTI != 0 {
			k["tti"] = t.TTI
		}
		st["kcpSettings"] = k
	}

	switch {
	case s.TLS == nil:
		st["security"] = "none"
	case s.TLS.Reality:
		st["security"] = "reality"
		st["realitySettings"] = xrayReality(s.TLS)
	default:
		st["security"] = "tls"
		st["tlsSettings"] = xrayTLS(s.TLS)
	}
	if len(s.FinalMask) > 0 {
		st["finalmask"] = s.FinalMask
	} else if masks := legacyKCPMasks(t); masks != nil {
		st["finalmask"] = obj{"udp": masks}
	}
	return st
}

// kcpHeaderMasks maps the removed mKCP header types to finalmask UDP masks.
var kcpHeaderMasks = map[string]string{
	"srtp":         "header-srtp",
	"utp":          "header-utp",
	"wechat-video": "header-wechat",
	"dtls":         "header-dtls",
	"wireguard":    "header-wireguard",
	"dns":          "header-dns",
}

// legacyKCPMasks converts the mKCP header and seed of old links, which
// current Xray rejects, into the equivalent finalmask. The header is the
// outermost layer on the wire, so it comes first.
func legacyKCPMasks(t *Transport) []any {
	if t.Type != "kcp" || (t.HeaderType == "" && t.Seed == "") {
		return nil
	}
	var masks []any
	if t.HeaderType != "" {
		name, ok := kcpHeaderMasks[t.HeaderType]
		if !ok {
			name = "header-" + t.HeaderType
		}
		masks = append(masks, obj{"type": name})
	}
	if t.Seed != "" {
		masks = append(masks, obj{"type": "mkcp-aes128gcm", "settings": obj{"password": t.Seed}})
	} else {
		masks = append(masks, obj{"type": "mkcp-original"})
	}
	return masks
}

func xrayTLS(t *TLS) obj {
	m := obj{}
	if t == nil {
		return m
	}
	if t.ServerName != "" {
		m["serverName"] = t.ServerName
	}
	if t.Fingerprint != "" {
		m["fingerprint"] = t.Fingerprint
	}
	if len(t.ALPN) > 0 {
		m["alpn"] = t.ALPN
	}
	if t.PinnedPeerCertSHA256 != "" {
		m["pinnedPeerCertSha256"] = t.PinnedPeerCertSHA256
	}
	if t.VerifyPeerCertByName != "" {
		m["verifyPeerCertByName"] = t.VerifyPeerCertByName
	}
	if t.ECHConfigList != "" {
		m["echConfigList"] = t.ECHConfigList
	}
	return m
}

func xrayReality(t *TLS) obj {
	fp := t.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	m := obj{"serverName": t.ServerName, "fingerprint": fp, "publicKey": t.PublicKey}
	if t.ShortID != "" {
		m["shortId"] = t.ShortID
	}
	if t.SpiderX != "" {
		m["spiderX"] = t.SpiderX
	}
	if t.MLDSA65Verify != "" {
		m["mldsa65Verify"] = t.MLDSA65Verify
	}
	return m
}

func (s *Spec) xrayWireGuard() obj {
	w := s.WireGuard
	if w == nil {
		w = &WireGuardOptions{}
	}
	peer := obj{
		"publicKey": w.PeerPublicKey,
		"endpoint":  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
	}
	if w.PreSharedKey != "" {
		peer["preSharedKey"] = w.PreSharedKey
	}
	if len(w.AllowedIPs) > 0 {
		peer["allowedIPs"] = w.AllowedIPs
	}
	if w.KeepAlive != 0 {
		peer["keepAlive"] = w.KeepAlive
	}
	settings := obj{
		"secretKey": w.PrivateKey,
		"address":   w.LocalAddress,
		"peers":     []any{peer},
	}
	if w.MTU != 0 {
		settings["mtu"] = w.MTU
	}
	if len(w.Reserved) > 0 {
		settings["reserved"] = w.Reserved
	}
	return settings
}

// xrayHysteriaFinalMask returns the finalmask for a Hysteria2 outbound: the
// one from the link if there was one, or one built from obfuscation,
// bandwidth and port-hopping settings.
func (s *Spec) xrayHysteriaFinalMask() any {
	if len(s.FinalMask) > 0 {
		return s.FinalMask
	}
	fm := obj{}
	h := s.Hysteria
	if h != nil && h.Obfs == "salamander" {
		fm["udp"] = []any{obj{"type": "salamander", "settings": obj{"password": h.ObfsPassword}}}
	}
	quic := obj{}
	if h != nil && h.UpMbps > 0 {
		quic["brutalUp"] = strconv.Itoa(h.UpMbps) + " mbps"
	}
	if h != nil && h.DownMbps > 0 {
		quic["brutalDown"] = strconv.Itoa(h.DownMbps) + " mbps"
	}
	if hop := hopPorts(s.Ports); hop != "" {
		udpHop := obj{"ports": hop}
		if h != nil && h.HopInterval > 0 {
			udpHop["interval"] = h.HopInterval
		}
		quic["udpHop"] = udpHop
	}
	if len(quic) > 0 {
		fm["quicParams"] = quic
	}
	if len(fm) == 0 {
		return nil
	}
	return fm
}

// hopPorts returns the port list without its leading main port, which is
// how the hop ranges are written in Xray and sing-box.
func hopPorts(ports string) string {
	if ports == "" {
		return ""
	}
	parts := strings.Split(ports, ",")
	if len(parts) > 1 && !strings.Contains(parts[0], "-") {
		parts = parts[1:]
	}
	return strings.Join(parts, ",")
}
