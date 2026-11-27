package outbound

import (
	"errors"
	"strings"
)

// parseTUIC parses tuic://uuid:password@host:port?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=..#remark
func parseTUIC(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: TUIC, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(443); err != nil {
		return nil, err
	}
	rawUUID, rawPass, _ := strings.Cut(l.rawUser, ":")
	s.UUID = strings.TrimSpace(unescape(rawUUID))
	s.Password = unescape(rawPass)
	if s.Password == "" {
		s.Password = l.q("password")
	}
	if s.UUID == "" {
		return nil, errors.New("missing UUID")
	}
	s.TLS = &TLS{
		ServerName: l.q("sni"),
		ALPN:       splitList(l.q("alpn")),
		Insecure:   l.qBool("allow_insecure", "insecure", "allowinsecure"),
		DisableSNI: l.qBool("disable_sni"),
	}
	s.TUIC = &TUICOptions{
		CongestionControl: strings.ToLower(l.q("congestion_control", "congestion")),
		UDPRelayMode:      strings.ToLower(l.q("udp_relay_mode")),
		ZeroRTT:           l.qBool("zero_rtt_handshake", "reduce_rtt", "zero_rtt"),
		Heartbeat:         l.q("heartbeat"),
	}
	return s, nil
}

// parseAnyTLS parses anytls://password@host:port/?sni=..&insecure=1#remark
func parseAnyTLS(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: AnyTLS, Remark: l.fragment, Server: l.host, Password: l.user}
	if s.Port, err = l.portOrDefault(443); err != nil {
		return nil, err
	}
	if s.Password == "" {
		return nil, errors.New("missing password")
	}
	s.TLS = &TLS{
		ServerName:  l.q("sni", "peer"),
		ALPN:        splitList(l.q("alpn")),
		Fingerprint: strings.ToLower(l.q("fp")),
		Insecure:    l.qBool("insecure", "allowinsecure", "allow_insecure"),
	}
	return s, nil
}

// parseSOCKS parses socks5://user:pass@host:port#remark, socks4:// and
// v2rayN's socks://base64(user:pass)@host:port#remark.
func parseSOCKS(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: SOCKS, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(1080); err != nil {
		return nil, err
	}
	switch l.scheme {
	case "socks4":
		s.SocksVersion = "4"
	case "socks4a":
		s.SocksVersion = "4a"
	}
	if l.hasUser {
		s.Username, s.Password = splitUserPass(l)
	}
	return s, nil
}

// splitUserPass reads user:pass, or base64 of it as v2rayN writes it.
func splitUserPass(l *rawLink) (string, string) {
	if !strings.Contains(l.user, ":") {
		if decoded, ok := decodeBase64Text(l.user); ok && strings.Contains(decoded, ":") {
			user, pass, _ := strings.Cut(decoded, ":")
			return user, pass
		}
		return l.user, ""
	}
	user, pass, _ := strings.Cut(l.rawUser, ":")
	return unescape(user), unescape(pass)
}

// parseHTTPProxy parses http://user:pass@host:port#remark and https://...
func parseHTTPProxy(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: HTTP, Remark: l.fragment, Server: l.host}
	def := 80
	if l.scheme == "https" {
		def = 443
		s.TLS = &TLS{
			ServerName: l.q("sni"),
			Insecure:   l.qBool("insecure", "allowinsecure"),
		}
	}
	if s.Port, err = l.portOrDefault(def); err != nil {
		return nil, err
	}
	if l.hasUser {
		s.Username, s.Password = splitUserPass(l)
	}
	return s, nil
}

// parseNaive parses naive+https://user:pass@host:port#remark and naive+quic://.
func parseNaive(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: Naive, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(443); err != nil {
		return nil, err
	}
	if l.hasUser {
		s.Username, s.Password = splitUserPass(l)
	}
	s.TLS = &TLS{ServerName: l.q("sni")}
	if l.scheme == "naive+quic" {
		s.Transport = &Transport{Type: "quic"}
	}
	return s, nil
}

// parseSSH parses ssh://user:pass@host:port#remark.
func parseSSH(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: SSH, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(22); err != nil {
		return nil, err
	}
	if l.hasUser {
		s.Username, s.Password = splitUserPass(l)
	}
	if s.Username == "" {
		s.Username = "root"
	}
	opts := &SSHOptions{PrivateKey: l.q("privatekey", "private_key"), HostKey: splitList(l.q("hostkey", "host_key"))}
	if opts.PrivateKey != "" || len(opts.HostKey) > 0 {
		s.SSH = opts
	}
	return s, nil
}
