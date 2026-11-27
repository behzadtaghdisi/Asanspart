package outbound

import (
	"errors"
	"fmt"
	"strings"
)

// Kind says what an input was recognized as.
type Kind string

const (
	KindLink            Kind = "link"
	KindWireGuardConf   Kind = "wireguard-conf"
	KindXrayJSON        Kind = "xray-json"
	KindSingboxJSON     Kind = "singbox-json"
	KindSubscriptionURL Kind = "subscription-url"
	KindUnknown         Kind = "unknown"
)

// Item is one outbound found in an input.
type Item struct {
	Kind Kind `json:"kind"`
	// Source is the line or fragment the item came from.
	Source string `json:"source"`
	// Spec is nil when parsing failed, or for a subscription URL, which the
	// caller has to download and parse again.
	Spec  *Spec  `json:"spec,omitempty"`
	Error string `json:"error,omitempty"`
}

var (
	// ErrUnsupportedScheme is returned for links of unknown protocols.
	ErrUnsupportedScheme = errors.New("unsupported link type")
	// ErrNotSingle is returned by Parse when the input holds several outbounds.
	ErrNotSingle = errors.New("input holds more than one outbound")
	// ErrEmpty is returned by Parse when the input holds no outbound.
	ErrEmpty = errors.New("no outbound found")
)

// Parse parses an input that must hold exactly one outbound: a share link, a
// WireGuard .conf file or a single core JSON outbound.
func Parse(input string) (*Spec, error) {
	items := ParseAll(input)
	switch {
	case len(items) == 0:
		return nil, ErrEmpty
	case len(items) > 1:
		return nil, fmt.Errorf("%w (%d found)", ErrNotSingle, len(items))
	}
	it := items[0]
	if it.Error != "" {
		return nil, errors.New(it.Error)
	}
	if it.Spec == nil {
		return nil, fmt.Errorf("%s is a subscription address; download it and parse its content", it.Source)
	}
	return it.Spec, nil
}

// ParseAll parses everything in input: links one per line, a base64
// subscription, a WireGuard .conf file, or core JSON with one or more
// outbounds. Items that fail carry Error; the others are still returned.
func ParseAll(input string) []Item {
	return parseAll(input, 0)
}

func parseAll(input string, depth int) []Item {
	text := strings.TrimSpace(strings.TrimPrefix(input, "\ufeff"))
	if text == "" || depth > 2 {
		return nil
	}

	// A .conf file starts with "[Interface]", so check it before JSON arrays.
	if isWireGuardConf(text) {
		spec, err := parseWireGuardConf(text)
		return []Item{newItem(KindWireGuardConf, text, spec, err)}
	}
	if text[0] == '{' || text[0] == '[' {
		return parseJSONInput(text)
	}

	lines := strings.Split(text, "\n")
	if !strings.Contains(text, "://") {
		// A whole base64 subscription, possibly wrapped over several lines.
		if decoded, ok := decodeBase64Text(text); ok && looksLikeOutbounds(decoded) {
			return parseAll(decoded, depth+1)
		}
	}

	var items []Item
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		for _, token := range splitTokens(line) {
			items = append(items, parseToken(token, depth))
		}
	}
	return items
}

// splitTokens splits a line holding several links separated by spaces.
// A single link may itself contain spaces (in its remark), so the line is
// only split when every field is a link.
func splitTokens(line string) []string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return []string{line}
	}
	for _, f := range fields {
		if !strings.Contains(f, "://") {
			return []string{line}
		}
	}
	return fields
}

func parseToken(token string, depth int) Item {
	if strings.Contains(token, "://") {
		if isSubscriptionURL(token) {
			return Item{Kind: KindSubscriptionURL, Source: token}
		}
		spec, err := ParseLink(token)
		return newItem(KindLink, token, spec, err)
	}
	if decoded, ok := decodeBase64Text(token); ok && looksLikeOutbounds(decoded) {
		if inner := parseAll(decoded, depth+1); len(inner) == 1 {
			inner[0].Source = token
			return inner[0]
		}
	}
	return Item{Kind: KindUnknown, Source: token, Error: "not a recognized link or config"}
}

func newItem(kind Kind, source string, spec *Spec, err error) Item {
	it := Item{Kind: kind, Source: source, Spec: spec}
	if err != nil {
		it.Spec = nil
		it.Error = err.Error()
	}
	return it
}

func looksLikeOutbounds(s string) bool {
	s = strings.TrimSpace(s)
	return strings.Contains(s, "://") || isWireGuardConf(s) ||
		(s != "" && (s[0] == '{' || s[0] == '['))
}

// isSubscriptionURL tells an http(s) subscription address apart from an HTTP
// proxy link: a proxy has an explicit port and no path.
func isSubscriptionURL(s string) bool {
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	l, err := splitLink(s)
	if err != nil {
		return false
	}
	return l.port == "" || (l.path != "" && l.path != "/")
}

// ParseLink parses one share link.
func ParseLink(link string) (*Spec, error) {
	link = strings.TrimSpace(link)
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return nil, errors.New("not a link")
	}
	var (
		spec *Spec
		err  error
	)
	switch strings.ToLower(scheme) {
	case "vless":
		spec, err = parseV2rayLink(link, VLESS)
	case "vmess":
		spec, err = parseVMess(link)
	case "trojan":
		spec, err = parseV2rayLink(link, Trojan)
	case "ss":
		spec, err = parseShadowsocks(link)
	case "hysteria2", "hy2":
		spec, err = parseHysteria2(link)
	case "hysteria", "hy":
		spec, err = parseHysteria(link)
	case "tuic":
		spec, err = parseTUIC(link)
	case "anytls":
		spec, err = parseAnyTLS(link)
	case "wireguard", "wg":
		spec, err = parseWireGuardLink(link)
	case "socks", "socks5", "socks5h", "socks4", "socks4a":
		spec, err = parseSOCKS(link)
	case "http", "https":
		spec, err = parseHTTPProxy(link)
	case "naive+https", "naive+quic", "naive":
		spec, err = parseNaive(link)
	case "ssh":
		spec, err = parseSSH(link)
	case "ssr":
		return nil, fmt.Errorf("%w: ShadowsocksR is not supported by Xray or sing-box", ErrUnsupportedScheme)
	default:
		return nil, fmt.Errorf("%w: %s://", ErrUnsupportedScheme, scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", strings.ToLower(scheme), err)
	}
	return spec, nil
}
