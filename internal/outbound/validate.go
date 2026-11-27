package outbound

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"unicode"
)

// Severity of a validation issue.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Issue is one validation finding. Code is stable so the panel can show the
// message in the admin's language; Message is an English fallback.
type Issue struct {
	Severity Severity `json:"severity"`
	Field    string   `json:"field,omitempty"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
}

// HasErrors reports whether issues hold at least one error.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)

	knownFingerprints = map[string]bool{
		"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true,
		"edge": true, "360": true, "qq": true, "random": true, "randomized": true,
		"randomizednoalpn": true, "unsafe": true,
	}
	vmessMethods = map[string]bool{"": true, "auto": true, "aes-128-gcm": true, "chacha20-poly1305": true, "none": true, "zero": true}
	vlessFlows   = map[string]bool{"": true, "xtls-rprx-vision": true, "xtls-rprx-vision-udp443": true}
	xhttpModes   = map[string]bool{"": true, "auto": true, "packet-up": true, "stream-up": true, "stream-one": true}
	tuicCC       = map[string]bool{"": true, "cubic": true, "new_reno": true, "bbr": true}
	tuicRelay    = map[string]bool{"": true, "native": true, "quic": true}
)

type issues []Issue

func (is *issues) err(field, code, msg string) {
	*is = append(*is, Issue{Severity: SeverityError, Field: field, Code: code, Message: msg})
}

func (is *issues) warn(field, code, msg string) {
	*is = append(*is, Issue{Severity: SeverityWarning, Field: field, Code: code, Message: msg})
}

// Validate checks the outbound and returns errors, which block saving, and
// warnings, which the admin should read but may accept.
func (s *Spec) Validate() []Issue {
	var is issues

	switch s.Protocol {
	case VLESS, VMess, Trojan, Shadowsocks, Hysteria2, Hysteria, TUIC, AnyTLS, Naive, WireGuard, SOCKS, HTTP, SSH:
		s.validateEndpoint(&is)
	case WARP:
		if s.WireGuard == nil {
			is.err("warp", "warp_not_registered", "the WARP device is not registered yet")
		} else {
			s.validateEndpoint(&is)
		}
	case Psiphon:
		if s.Psiphon != nil && s.Psiphon.Region != "" && !countryRe.MatchString(s.Psiphon.Region) {
			is.err("psiphon.region", "invalid_region", "the region must be a two-letter country code such as DE")
		}
	case Raw:
		if s.RawConfig == nil || len(s.RawConfig.JSON) == 0 {
			is.err("raw", "raw_empty", "the JSON config is empty")
		}
	default:
		is.err("protocol", "unknown_protocol", "unknown protocol "+string(s.Protocol))
		return is
	}

	switch s.Protocol {
	case VLESS:
		s.validateID(&is)
		if !vlessFlows[s.Flow] {
			is.err("flow", "invalid_flow", "unknown VLESS flow "+s.Flow)
		}
		if s.Flow != "" {
			if s.TLS == nil {
				is.err("flow", "flow_needs_tls", "the Vision flow needs TLS or REALITY")
			}
			if s.Transport != nil && s.Transport.Type != "tcp" {
				is.err("flow", "flow_needs_tcp", "the Vision flow only works over the TCP (raw) transport")
			}
			if s.Mux != nil && s.Mux.Enabled {
				is.err("mux", "flow_with_mux", "mux cannot be used with the Vision flow")
			}
		}
		if s.Encryption != "" {
			is.warn("encryption", "vless_encryption", "VLESS encryption needs a recent Xray on the server")
		}
	case VMess:
		s.validateID(&is)
		if !vmessMethods[s.Method] {
			is.err("method", "invalid_vmess_security", "unknown VMess security "+s.Method)
		}
		if s.AlterID > 0 {
			is.warn("alterId", "vmess_legacy", "alterId above 0 is the legacy VMess handshake; current servers usually refuse it")
		}
	case Trojan, AnyTLS:
		if s.Password == "" {
			is.err("password", "password_required", "a password is required")
		}
	case Shadowsocks:
		s.validateShadowsocks(&is)
	case Hysteria2:
		if s.Password == "" {
			is.warn("password", "no_auth", "no password is set; most servers require one")
		}
		if h := s.Hysteria; h != nil {
			if h.Obfs != "" && h.Obfs != "salamander" {
				is.err("hysteria.obfs", "invalid_obfs", "Hysteria2 only supports salamander obfuscation")
			}
			if h.Obfs != "" && h.ObfsPassword == "" {
				is.err("hysteria.obfsPassword", "obfs_password_required", "salamander needs an obfuscation password")
			}
		}
	case Hysteria:
		if s.Hysteria == nil || s.Hysteria.UpMbps <= 0 || s.Hysteria.DownMbps <= 0 {
			is.err("hysteria", "bandwidth_required", "Hysteria needs upload and download bandwidth in Mbps")
		}
		if h := s.Hysteria; h != nil && h.Protocol != "" && h.Protocol != "udp" {
			is.warn("hysteria.protocol", "hysteria_protocol", "only the udp protocol is supported; "+h.Protocol+" will be ignored")
		}
	case TUIC:
		if !uuidRe.MatchString(s.UUID) {
			is.err("uuid", "invalid_uuid", "TUIC needs a valid UUID")
		}
		if s.Password == "" {
			is.err("password", "password_required", "a password is required")
		}
		if t := s.TUIC; t != nil {
			if !tuicCC[t.CongestionControl] {
				is.err("tuic.congestionControl", "invalid_congestion", "congestion control must be cubic, new_reno or bbr")
			}
			if !tuicRelay[t.UDPRelayMode] {
				is.err("tuic.udpRelayMode", "invalid_relay_mode", "UDP relay mode must be native or quic")
			}
		}
	case WireGuard, WARP:
		s.validateWireGuard(&is)
	case SOCKS:
		switch s.SocksVersion {
		case "", "5", "4", "4a":
		default:
			is.err("socksVersion", "invalid_socks_version", "SOCKS version must be 5, 4 or 4a")
		}
	case Naive:
		is.warn("protocol", "naive_experimental", "Naive needs a sing-box build with Naive support")
	}

	s.validateTLS(&is)
	s.validateTransport(&is)

	if s.Via != "" && strings.ContainsAny(s.Via, " \t") {
		is.err("via", "invalid_via", "the chained outbound tag cannot contain spaces")
	}

	engine, err := s.SelectEngine()
	if err != nil {
		is.err("engine", "no_engine", err.Error())
	} else if engine == EngineSingbox && s.TLS != nil && s.TLS.PinnedPeerCertSHA256 != "" {
		is.warn("tls.pinnedPeerCertSha256", "pin_not_in_singbox", "sing-box cannot pin this certificate hash, so the certificate will not be verified")
	}
	return is
}

func (s *Spec) validateEndpoint(is *issues) {
	if !validHost(s.Server) {
		is.err("server", "invalid_server", "the server must be a domain or an IP address")
	}
	if s.Port < 1 || s.Port > 65535 {
		is.err("port", "invalid_port", "the port must be between 1 and 65535")
	}
	if s.Ports != "" {
		if first, _, err := parsePortList(s.Ports); err != nil {
			is.err("ports", "invalid_ports", err.Error())
		} else if first != s.Port {
			is.err("ports", "ports_mismatch", "the port list must start with the main port")
		}
		if s.Protocol != Hysteria2 && s.Protocol != Hysteria {
			is.err("ports", "ports_unsupported", "port hopping is only available for Hysteria")
		}
	}
}

func (s *Spec) validateID(is *issues) {
	switch {
	case s.UUID == "":
		is.err("uuid", "uuid_required", "a UUID is required")
	case uuidRe.MatchString(s.UUID):
	case len(s.UUID) <= 30:
		is.warn("uuid", "custom_id", "the ID is not a UUID; Xray turns such IDs into a UUID, sing-box does not accept them")
	default:
		is.err("uuid", "invalid_uuid", "the ID must be a UUID or at most 30 characters")
	}
}

func (s *Spec) validateShadowsocks(is *issues) {
	switch {
	case s.Method == "":
		is.err("method", "method_required", "a cipher is required")
	case !ssXrayMethods[s.Method] && !ssSingboxMethods[s.Method]:
		is.err("method", "unknown_cipher", "unknown Shadowsocks cipher "+s.Method)
	case ssLegacyMethods[s.Method]:
		is.warn("method", "legacy_cipher", "this is an old stream cipher without authentication; it is insecure")
	}
	if s.Method != "none" && s.Password == "" {
		is.err("password", "password_required", "a password is required")
	}
	if n, ok := ss2022KeyLen[s.Method]; ok {
		for _, key := range strings.Split(s.Password, ":") {
			b, err := base64.StdEncoding.DecodeString(key)
			if err != nil || len(b) != n {
				is.err("password", "invalid_2022_key", "2022 ciphers need a base64 key of the right length for "+s.Method)
				break
			}
		}
	}
}

func (s *Spec) validateWireGuard(is *issues) {
	w := s.WireGuard
	if w == nil {
		is.err("wireguard", "wireguard_required", "WireGuard settings are missing")
		return
	}
	if !isWGKey(w.PrivateKey) {
		is.err("wireguard.privateKey", "invalid_key", "the private key must be a 32-byte base64 key")
	}
	if !isWGKey(w.PeerPublicKey) {
		is.err("wireguard.peerPublicKey", "invalid_key", "the peer public key must be a 32-byte base64 key")
	}
	if w.PreSharedKey != "" && !isWGKey(w.PreSharedKey) {
		is.err("wireguard.preSharedKey", "invalid_key", "the pre-shared key must be a 32-byte base64 key")
	}
	if len(w.LocalAddress) == 0 {
		is.err("wireguard.localAddress", "address_required", "the interface address is required, such as 10.0.0.2/32")
	}
	for _, a := range append(append([]string{}, w.LocalAddress...), w.AllowedIPs...) {
		if !isIPOrCIDR(a) {
			is.err("wireguard", "invalid_cidr", a+" is not an IP address or range")
		}
	}
	if len(w.Reserved) != 0 && len(w.Reserved) != 3 {
		is.err("wireguard.reserved", "invalid_reserved", "reserved must be three bytes")
	}
	if w.MTU != 0 && (w.MTU < 576 || w.MTU > 9000) {
		is.err("wireguard.mtu", "invalid_mtu", "MTU must be between 576 and 9000")
	}
	if len(w.Amnezia) > 0 {
		is.err("wireguard.amnezia", "amnezia_unsupported", "AmneziaWG outbounds are not supported yet")
	}
}

func (s *Spec) validateTLS(is *issues) {
	t := s.TLS
	if t == nil {
		return
	}
	if t.Fingerprint != "" && !knownFingerprints[t.Fingerprint] {
		is.warn("tls.fingerprint", "unknown_fingerprint", "unknown TLS fingerprint "+t.Fingerprint)
	}
	if t.Reality {
		if t.PublicKey == "" {
			is.err("tls.publicKey", "reality_key_required", "REALITY needs the server's public key")
		} else if b, err := base64.RawURLEncoding.DecodeString(t.PublicKey); err != nil || len(b) != 32 {
			is.warn("tls.publicKey", "reality_key_format", "the REALITY public key is not a 32-byte base64url key")
		}
		if t.ServerName == "" {
			is.err("tls.serverName", "reality_sni_required", "REALITY needs a server name (SNI)")
		}
		if t.ShortID != "" {
			if _, err := hex.DecodeString(t.ShortID); err != nil || len(t.ShortID) > 16 {
				is.err("tls.shortId", "invalid_short_id", "the short ID must be hex, at most 16 characters")
			}
		}
		return
	}
	if t.Insecure && t.PinnedPeerCertSHA256 == "" {
		is.warn("tls.insecure", "insecure_tls", "the server certificate is not verified")
	}
	// Xray takes a comma-separated list of SHA-256 hashes in hex; colons
	// (OpenSSL style) are allowed.
	for _, pin := range splitList(t.PinnedPeerCertSHA256) {
		if b, err := hex.DecodeString(strings.ReplaceAll(pin, ":", "")); err != nil || len(b) != 32 {
			is.err("tls.pinnedPeerCertSha256", "invalid_pin", "the certificate pin must be a SHA-256 hash: 64 hex characters")
			break
		}
	}
}

func (s *Spec) validateTransport(is *issues) {
	t := s.Transport
	if t == nil {
		return
	}
	switch t.Type {
	case "tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp", "http", "quic":
	default:
		is.err("transport.type", "unknown_transport", "unknown transport "+t.Type)
	}
	if t.Type == "xhttp" && !xhttpModes[t.Mode] {
		is.err("transport.mode", "invalid_xhttp_mode", "XHTTP mode must be auto, packet-up, stream-up or stream-one")
	}
	if t.Type == "grpc" && t.ServiceName == "" {
		is.warn("transport.serviceName", "grpc_no_service", "the gRPC service name is empty")
	}
	if t.Type == "kcp" && (t.Seed != "" || t.HeaderType != "") && len(s.FinalMask) == 0 {
		is.warn("transport", "kcp_legacy", "mKCP seed and header were removed from Xray; they are converted to finalmask, check that the server matches")
	}
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func isWGKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

func isIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}
