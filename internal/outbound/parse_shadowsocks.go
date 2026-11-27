package outbound

import (
	"errors"
	"strings"
)

// parseShadowsocks parses SIP002 links (ss://userinfo@host:port/?plugin=...#remark),
// where userinfo is base64 of method:password or, for 2022 ciphers, the
// escaped method:password itself, and legacy links (ss://base64(method:password@host:port)#remark).
func parseShadowsocks(link string) (*Spec, error) {
	body := link[len("ss://"):]
	fragment := ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		fragment = unescape(body[i+1:])
		body = body[:i]
	}
	beforeQuery, _, _ := strings.Cut(body, "?")
	if !strings.Contains(beforeQuery, "@") {
		// Legacy form: the whole authority is base64.
		decoded, ok := decodeBase64Text(strings.TrimSuffix(beforeQuery, "/"))
		if !ok {
			return nil, errors.New("invalid base64")
		}
		rest := strings.TrimPrefix(body, beforeQuery)
		link = "ss://" + decoded + rest
		if fragment != "" {
			link += "#" + fragment
		}
		return parseSIP002(link, true)
	}
	return parseSIP002(link, false)
}

func parseSIP002(link string, legacy bool) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	if !l.hasUser {
		return nil, errors.New("missing method and password")
	}
	s := &Spec{Protocol: Shadowsocks, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(0); err != nil {
		return nil, err
	}

	userinfo := l.user
	if legacy {
		// The decoded legacy text was never escaped.
		userinfo = l.rawUser
	}
	if !strings.Contains(userinfo, ":") {
		decoded, ok := decodeBase64Text(l.user)
		if !ok || !strings.Contains(decoded, ":") {
			return nil, errors.New("invalid userinfo: expected base64 of method:password")
		}
		userinfo = decoded
	}
	method, password, _ := strings.Cut(userinfo, ":")
	s.Method = normalizeSSMethod(method)
	s.Password = password

	if plugin := l.q("plugin"); plugin != "" {
		name, opts, _ := strings.Cut(plugin, ";")
		s.Plugin = strings.TrimSpace(name)
		s.PluginOpts = strings.TrimSpace(opts)
	}
	s.UDPOverTCP = l.qBool("uot", "udp-over-tcp")
	return s, nil
}

func normalizeSSMethod(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "chacha20-poly1305":
		return "chacha20-ietf-poly1305"
	case "xchacha20-poly1305":
		return "xchacha20-ietf-poly1305"
	case "plain":
		return "none"
	}
	return m
}

// Shadowsocks ciphers by the cores that support them.
var (
	ssXrayMethods = map[string]bool{
		"aes-128-gcm": true, "aes-256-gcm": true,
		"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
		"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
		"2022-blake3-chacha20-poly1305": true, "none": true,
	}
	ssSingboxMethods = map[string]bool{
		"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
		"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
		"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
		"2022-blake3-chacha20-poly1305": true, "none": true,
		// Legacy stream ciphers: insecure, kept for old servers.
		"aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
		"aes-128-cfb": true, "aes-192-cfb": true, "aes-256-cfb": true,
		"rc4-md5": true, "chacha20-ietf": true, "xchacha20": true,
	}
	ssLegacyMethods = map[string]bool{
		"aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
		"aes-128-cfb": true, "aes-192-cfb": true, "aes-256-cfb": true,
		"rc4-md5": true, "chacha20-ietf": true, "xchacha20": true,
	}
	// ssSingboxPlugins maps SIP003 plugin names to sing-box plugin names.
	ssSingboxPlugins = map[string]string{
		"obfs-local":   "obfs-local",
		"simple-obfs":  "obfs-local",
		"v2ray-plugin": "v2ray-plugin",
	}
)

// ss2022KeyLen is the key length in bytes of each 2022 cipher.
var ss2022KeyLen = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}
