package outbound

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// rawLink is a share link split into its parts. Share links are only roughly
// URLs: passwords often contain unescaped '/', '+' or '=', and Hysteria2 puts
// port ranges in the authority, so net/url cannot parse them reliably.
type rawLink struct {
	scheme   string
	hasUser  bool
	rawUser  string // userinfo as written, still escaped
	user     string // userinfo unescaped
	host     string // without IPv6 brackets
	port     string // port as written; may hold a range list
	path     string
	query    map[string]string // keys in lower case, values unescaped
	fragment string            // unescaped
}

func splitLink(s string) (*rawLink, error) {
	i := strings.Index(s, "://")
	if i <= 0 {
		return nil, errors.New("not a link")
	}
	l := &rawLink{scheme: strings.ToLower(s[:i]), query: map[string]string{}}
	rest := s[i+3:]

	if j := strings.IndexByte(rest, '#'); j >= 0 {
		l.fragment = unescape(rest[j+1:])
		rest = rest[:j]
	}
	if j := strings.IndexByte(rest, '?'); j >= 0 {
		l.query = parseQuery(rest[j+1:])
		rest = rest[:j]
	}
	// The userinfo ends at the last '@' so that passwords may hold '/' or '@'.
	if j := strings.LastIndexByte(rest, '@'); j >= 0 {
		l.hasUser = true
		l.rawUser = rest[:j]
		l.user = unescape(l.rawUser)
		rest = rest[j+1:]
	}
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		l.path = rest[j:]
		rest = rest[:j]
	}
	if strings.HasPrefix(rest, "[") {
		k := strings.IndexByte(rest, ']')
		if k < 0 {
			return nil, errors.New("missing ']' in IPv6 address")
		}
		l.host = rest[1:k]
		after := rest[k+1:]
		if after != "" {
			if !strings.HasPrefix(after, ":") {
				return nil, fmt.Errorf("unexpected %q after IPv6 address", after)
			}
			l.port = after[1:]
		}
	} else if k := strings.LastIndexByte(rest, ':'); k >= 0 {
		if strings.Count(rest, ":") > 1 && !strings.ContainsAny(rest[k+1:], ",-") {
			return nil, errors.New("IPv6 addresses must be written in brackets")
		}
		l.host = rest[:k]
		l.port = rest[k+1:]
	} else {
		l.host = rest
	}
	l.host = strings.TrimSpace(l.host)
	if l.host == "" {
		return nil, errors.New("missing server address")
	}
	return l, nil
}

// parseQuery splits a query string. Unlike url.ParseQuery it keeps '+' as is,
// because base64 keys and passwords in share links are rarely escaped.
func parseQuery(q string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		k = strings.ToLower(strings.TrimSpace(unescape(k)))
		if _, dup := m[k]; dup || k == "" {
			continue
		}
		m[k] = unescape(v)
	}
	return m
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// q returns the first non-empty query value among keys (lower case).
func (l *rawLink) q(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(l.query[k]); v != "" {
			return v
		}
	}
	return ""
}

func (l *rawLink) qBool(keys ...string) bool {
	switch strings.ToLower(l.q(keys...)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (l *rawLink) qInt(keys ...string) (int, error) {
	v := l.q(keys...)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a number", keys[0], v)
	}
	return n, nil
}

// portOrDefault parses a single port, using def when the link has none.
func (l *rawLink) portOrDefault(def int) (int, error) {
	if l.port == "" {
		if def == 0 {
			return 0, errors.New("missing port")
		}
		return def, nil
	}
	return parsePort(l.port)
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

// parsePortList parses "443", "443,20000-30000" or "20000-30000". It returns
// the first port and, if the list holds more than one port, the normalized list.
func parsePortList(s string) (first int, list string, err error) {
	s = strings.TrimSpace(s)
	var parts []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := parsePort(lo)
		if err != nil {
			return 0, "", err
		}
		if isRange {
			b, err := parsePort(hi)
			if err != nil {
				return 0, "", err
			}
			if b < a {
				return 0, "", fmt.Errorf("invalid port range %q", part)
			}
			part = strconv.Itoa(a) + "-" + strconv.Itoa(b)
		} else {
			part = strconv.Itoa(a)
		}
		if first == 0 {
			first = a
		}
		parts = append(parts, part)
	}
	if first == 0 {
		return 0, "", fmt.Errorf("invalid port %q", s)
	}
	if len(parts) == 1 && !strings.Contains(parts[0], "-") {
		return first, "", nil
	}
	return first, strings.Join(parts, ","), nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// decodeBase64 accepts standard and URL alphabets, with or without padding,
// and ignores whitespace.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.Join(strings.Fields(s), "")
	if s == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// decodeBase64Text decodes base64 that must hold UTF-8 text.
func decodeBase64Text(s string) (string, bool) {
	b, ok := decodeBase64(s)
	if !ok || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

// compactJSON validates a JSON value and returns it without whitespace,
// keeping the key order.
func compactJSON(field, s string) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %v", field, err)
	}
	return json.RawMessage(buf.Bytes()), nil
}
