package outbound

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ErrNoLink is returned for outbounds that have no share-link form.
var ErrNoLink = errors.New("this outbound has no share link")

// queryBuilder writes query parameters in a fixed order.
type queryBuilder struct{ parts []string }

func (q *queryBuilder) add(key, value string) {
	if value != "" {
		q.parts = append(q.parts, key+"="+escape(value))
	}
}

func (q *queryBuilder) flag(key string, on bool) {
	if on {
		q.parts = append(q.parts, key+"=1")
	}
}

func (q *queryBuilder) num(key string, n int) {
	if n != 0 {
		q.parts = append(q.parts, key+"="+strconv.Itoa(n))
	}
}

func (q *queryBuilder) String() string { return strings.Join(q.parts, "&") }

// escape percent-encodes everything except unreserved characters.
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// hostPorts writes host and port, or host and the hopping port list.
func (s *Spec) hostPorts() string {
	if s.Ports == "" {
		return hostPort(s.Server, s.Port)
	}
	host := s.Server
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + s.Ports
}

func userPass(user, pass string) string {
	if user == "" && pass == "" {
		return ""
	}
	return escape(user) + ":" + escape(pass) + "@"
}

func fragment(remark string) string {
	if remark == "" {
		return ""
	}
	return "#" + escape(remark)
}

// ToLink renders the outbound as a share link.
func (s *Spec) ToLink() (string, error) {
	var q queryBuilder
	switch s.Protocol {
	case VLESS:
		q.add("encryption", orDefault(s.Encryption, "none"))
		q.add("flow", s.Flow)
		s.streamQuery(&q)
		return "vless://" + escape(s.UUID) + "@" + hostPort(s.Server, s.Port) + "?" + q.String() + fragment(s.Remark), nil
	case Trojan:
		s.streamQuery(&q)
		return "trojan://" + escape(s.Password) + "@" + hostPort(s.Server, s.Port) + "?" + q.String() + fragment(s.Remark), nil
	case VMess:
		return s.vmessLink()
	case Shadowsocks:
		var user string
		if _, is2022 := ss2022KeyLen[s.Method]; is2022 {
			user = escape(s.Method) + ":" + escape(s.Password)
		} else {
			user = base64.RawURLEncoding.EncodeToString([]byte(s.Method + ":" + s.Password))
		}
		plugin := s.Plugin
		if plugin != "" && s.PluginOpts != "" {
			plugin += ";" + s.PluginOpts
		}
		q.add("plugin", plugin)
		q.flag("uot", s.UDPOverTCP)
		link := "ss://" + user + "@" + hostPort(s.Server, s.Port)
		if len(q.parts) > 0 {
			link += "/?" + q.String()
		}
		return link + fragment(s.Remark), nil
	case Hysteria2:
		if s.TLS != nil {
			q.add("sni", s.TLS.ServerName)
			q.flag("insecure", s.TLS.Insecure)
			q.add("pinSHA256", s.TLS.PinnedPeerCertSHA256)
			q.add("alpn", strings.Join(s.TLS.ALPN, ","))
		}
		if h := s.Hysteria; h != nil {
			q.add("obfs", h.Obfs)
			q.add("obfs-password", h.ObfsPassword)
			q.num("upmbps", h.UpMbps)
			q.num("downmbps", h.DownMbps)
		}
		q.add("fm", string(s.FinalMask))
		return "hysteria2://" + escape(s.Password) + "@" + s.hostPorts() + "/?" + q.String() + fragment(s.Remark), nil
	case Hysteria:
		h := s.Hysteria
		if h == nil {
			h = &HysteriaOptions{}
		}
		q.add("protocol", h.Protocol)
		q.add("auth", s.Password)
		if s.TLS != nil {
			q.add("peer", s.TLS.ServerName)
			q.flag("insecure", s.TLS.Insecure)
			q.add("alpn", strings.Join(s.TLS.ALPN, ","))
		}
		q.num("upmbps", h.UpMbps)
		q.num("downmbps", h.DownMbps)
		q.add("obfs", h.Obfs)
		q.add("obfsParam", h.ObfsPassword)
		return "hysteria://" + s.hostPorts() + "?" + q.String() + fragment(s.Remark), nil
	case TUIC:
		if t := s.TUIC; t != nil {
			q.add("congestion_control", t.CongestionControl)
			q.add("udp_relay_mode", t.UDPRelayMode)
			q.flag("zero_rtt_handshake", t.ZeroRTT)
			q.add("heartbeat", t.Heartbeat)
		}
		if s.TLS != nil {
			q.add("alpn", strings.Join(s.TLS.ALPN, ","))
			q.add("sni", s.TLS.ServerName)
			q.flag("allow_insecure", s.TLS.Insecure)
			q.flag("disable_sni", s.TLS.DisableSNI)
		}
		return "tuic://" + escape(s.UUID) + ":" + escape(s.Password) + "@" + hostPort(s.Server, s.Port) + "?" + q.String() + fragment(s.Remark), nil
	case AnyTLS:
		if s.TLS != nil {
			q.add("sni", s.TLS.ServerName)
			q.flag("insecure", s.TLS.Insecure)
			q.add("fp", s.TLS.Fingerprint)
			q.add("alpn", strings.Join(s.TLS.ALPN, ","))
		}
		return "anytls://" + escape(s.Password) + "@" + hostPort(s.Server, s.Port) + "/?" + q.String() + fragment(s.Remark), nil
	case WireGuard:
		w := s.WireGuard
		if w == nil {
			return "", errors.New("missing WireGuard settings")
		}
		q.add("publickey", w.PeerPublicKey)
		q.add("presharedkey", w.PreSharedKey)
		q.add("address", strings.Join(w.LocalAddress, ","))
		q.add("allowedips", strings.Join(w.AllowedIPs, ","))
		q.num("mtu", w.MTU)
		if len(w.Reserved) > 0 {
			parts := make([]string, len(w.Reserved))
			for i, r := range w.Reserved {
				parts[i] = strconv.Itoa(r)
			}
			q.add("reserved", strings.Join(parts, ","))
		}
		q.num("keepalive", w.KeepAlive)
		for _, k := range amneziaKeys {
			q.add(k, w.Amnezia[k])
		}
		return "wireguard://" + escape(w.PrivateKey) + "@" + hostPort(s.Server, s.Port) + "?" + q.String() + fragment(s.Remark), nil
	case SOCKS:
		scheme := "socks5"
		switch s.SocksVersion {
		case "4":
			scheme = "socks4"
		case "4a":
			scheme = "socks4a"
		}
		return scheme + "://" + userPass(s.Username, s.Password) + hostPort(s.Server, s.Port) + fragment(s.Remark), nil
	case HTTP:
		scheme := "http"
		if s.TLS != nil {
			scheme = "https"
			q.add("sni", s.TLS.ServerName)
			q.flag("insecure", s.TLS.Insecure)
		}
		link := scheme + "://" + userPass(s.Username, s.Password) + hostPort(s.Server, s.Port)
		if len(q.parts) > 0 {
			link += "?" + q.String()
		}
		return link + fragment(s.Remark), nil
	case Naive:
		scheme := "naive+https"
		if s.Transport != nil && s.Transport.Type == "quic" {
			scheme = "naive+quic"
		}
		if s.TLS != nil {
			q.add("sni", s.TLS.ServerName)
		}
		link := scheme + "://" + userPass(s.Username, s.Password) + hostPort(s.Server, s.Port)
		if len(q.parts) > 0 {
			link += "?" + q.String()
		}
		return link + fragment(s.Remark), nil
	case SSH:
		if s.SSH != nil {
			q.add("privatekey", s.SSH.PrivateKey)
			q.add("hostkey", strings.Join(s.SSH.HostKey, ","))
		}
		link := "ssh://" + userPass(s.Username, s.Password) + hostPort(s.Server, s.Port)
		if len(q.parts) > 0 {
			link += "?" + q.String()
		}
		return link + fragment(s.Remark), nil
	}
	return "", ErrNoLink
}

// streamQuery writes transport and security parameters of VLESS and Trojan.
func (s *Spec) streamQuery(q *queryBuilder) {
	switch {
	case s.TLS == nil:
		q.add("security", "none")
	case s.TLS.Reality:
		t := s.TLS
		q.add("security", "reality")
		q.add("sni", t.ServerName)
		q.add("fp", t.Fingerprint)
		q.add("pbk", t.PublicKey)
		q.add("sid", t.ShortID)
		q.add("spx", t.SpiderX)
		q.add("pqv", t.MLDSA65Verify)
	default:
		t := s.TLS
		q.add("security", "tls")
		q.add("sni", t.ServerName)
		q.add("fp", t.Fingerprint)
		q.add("alpn", strings.Join(t.ALPN, ","))
		q.flag("allowInsecure", t.Insecure)
		q.add("pcs", t.PinnedPeerCertSHA256)
		q.add("vcn", t.VerifyPeerCertByName)
		q.add("ech", t.ECHConfigList)
	}

	t := s.Transport
	if t == nil {
		t = &Transport{Type: "tcp"}
	}
	q.add("type", t.Type)
	switch t.Type {
	case "tcp":
		if t.HeaderType != "" {
			q.add("headerType", t.HeaderType)
			q.add("path", t.Path)
			q.add("host", t.Host)
		}
	case "ws", "httpupgrade", "http":
		q.add("path", t.Path)
		q.add("host", t.Host)
	case "grpc":
		q.add("serviceName", t.ServiceName)
		q.add("authority", t.Authority)
		q.add("mode", t.Mode)
	case "xhttp":
		q.add("path", t.Path)
		q.add("host", t.Host)
		q.add("mode", t.Mode)
		q.add("extra", string(t.Extra))
	case "kcp":
		q.add("headerType", t.HeaderType)
		q.add("seed", t.Seed)
		q.num("mtu", t.MTU)
		q.num("tti", t.TTI)
	case "quic":
		q.add("headerType", t.HeaderType)
	}
	q.add("fm", string(s.FinalMask))
}

// vmessLink writes the v2rayN form: vmess://base64(JSON).
func (s *Spec) vmessLink() (string, error) {
	t := s.Transport
	if t == nil {
		t = &Transport{Type: "tcp"}
	}
	j := struct {
		V    string `json:"v"`
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port string `json:"port"`
		ID   string `json:"id"`
		Aid  string `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni,omitempty"`
		ALPN string `json:"alpn,omitempty"`
		FP   string `json:"fp,omitempty"`

		AllowInsecure string `json:"allowInsecure,omitempty"`
		PBK           string `json:"pbk,omitempty"`
		SID           string `json:"sid,omitempty"`
		SPX           string `json:"spx,omitempty"`
	}{
		V: "2", PS: s.Remark, Add: s.Server, Port: strconv.Itoa(s.Port), ID: s.UUID,
		Aid: strconv.Itoa(s.AlterID), Scy: orDefault(s.Method, "auto"), Net: t.Type, Host: t.Host, Path: t.Path,
	}
	switch t.Type {
	case "tcp", "kcp", "quic":
		j.Type = orDefault(t.HeaderType, "none")
	case "grpc":
		j.Type = orDefault(t.Mode, "gun")
		j.Path = t.ServiceName
		j.Host = t.Authority
	case "xhttp":
		j.Type = t.Mode
	case "http":
		j.Net = "h2"
	}
	if tls := s.TLS; tls != nil {
		j.TLS = "tls"
		if tls.Reality {
			j.TLS = "reality"
			j.PBK, j.SID, j.SPX = tls.PublicKey, tls.ShortID, tls.SpiderX
		}
		j.SNI = tls.ServerName
		j.ALPN = strings.Join(tls.ALPN, ",")
		j.FP = tls.Fingerprint
		if tls.Insecure {
			j.AllowInsecure = "1"
		}
	}
	b, err := json.Marshal(j)
	if err != nil {
		return "", err
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
