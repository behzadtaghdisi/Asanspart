package outbound

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// parseV2rayLink parses vless:// and trojan:// links, which share the stream
// parameters of the Xray share-link format.
func parseV2rayLink(link string, proto Protocol) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: proto, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(0); err != nil {
		return nil, err
	}
	defaultSecurity := "none"
	switch proto {
	case VLESS:
		s.UUID = strings.TrimSpace(l.user)
		if s.UUID == "" {
			return nil, errors.New("missing UUID")
		}
		if enc := l.q("encryption"); enc != "none" {
			s.Encryption = enc
		}
	case Trojan:
		s.Password = l.user
		if s.Password == "" {
			return nil, errors.New("missing password")
		}
		defaultSecurity = "tls"
	}
	if err := parseStream(l, s, defaultSecurity); err != nil {
		return nil, err
	}
	return s, nil
}

// parseStream reads transport and security parameters shared by VLESS, VMess
// and Trojan links.
func parseStream(l *rawLink, s *Spec, defaultSecurity string) error {
	t := &Transport{}
	switch typ := strings.ToLower(l.q("type", "network", "net")); typ {
	case "", "tcp", "raw":
		t.Type = "tcp"
	case "ws", "websocket":
		t.Type = "ws"
	case "grpc", "gun":
		t.Type = "grpc"
	case "httpupgrade":
		t.Type = "httpupgrade"
	case "xhttp", "splithttp":
		t.Type = "xhttp"
	case "kcp", "mkcp":
		t.Type = "kcp"
	case "http", "h2":
		t.Type = "http"
	case "quic":
		t.Type = "quic"
	default:
		return fmt.Errorf("unknown transport %q", typ)
	}

	switch t.Type {
	case "tcp":
		if h := strings.ToLower(l.q("headertype")); h != "" && h != "none" {
			t.HeaderType = h
			t.Path = l.q("path")
			t.Host = l.q("host")
		}
	case "ws", "httpupgrade":
		t.Path = l.q("path")
		t.Host = l.q("host")
		if ed := l.q("ed"); ed != "" && !strings.Contains(t.Path, "ed=") {
			if t.Path == "" {
				t.Path = "/"
			}
			sep := "?"
			if strings.Contains(t.Path, "?") {
				sep = "&"
			}
			t.Path += sep + "ed=" + ed
		}
	case "grpc":
		t.ServiceName = l.q("servicename")
		if t.ServiceName == "" {
			t.ServiceName = strings.TrimPrefix(l.q("path"), "/")
		}
		t.Authority = l.q("authority")
		if m := strings.ToLower(l.q("mode")); m == "multi" {
			t.Mode = m
		}
	case "xhttp":
		t.Path = l.q("path")
		t.Host = l.q("host")
		t.Mode = l.q("mode")
		if extra := l.q("extra"); extra != "" {
			raw, err := compactJSON("extra", extra)
			if err != nil {
				return err
			}
			t.Extra = raw
		}
	case "kcp":
		if h := strings.ToLower(l.q("headertype")); h != "none" {
			t.HeaderType = h
		}
		t.Seed = l.q("seed")
		var err error
		if t.MTU, err = l.qInt("mtu"); err != nil {
			return err
		}
		if t.TTI, err = l.qInt("tti"); err != nil {
			return err
		}
	case "http":
		t.Path = l.q("path")
		t.Host = l.q("host")
	case "quic":
		if h := strings.ToLower(l.q("headertype")); h != "none" {
			t.HeaderType = h
		}
	}
	s.Transport = t

	if s.Protocol == VLESS {
		s.Flow = l.q("flow")
	}
	if fm := l.q("fm"); fm != "" {
		raw, err := compactJSON("fm", fm)
		if err != nil {
			return err
		}
		s.FinalMask = raw
	}

	security := strings.ToLower(l.q("security"))
	if security == "" {
		security = defaultSecurity
	}
	switch security {
	case "none":
		return nil
	case "tls", "xtls", "reality":
	default:
		return fmt.Errorf("unknown security %q", security)
	}
	tls := &TLS{
		Reality:              security == "reality",
		ServerName:           l.q("sni", "peer", "servername"),
		ALPN:                 splitList(l.q("alpn")),
		Fingerprint:          strings.ToLower(l.q("fp", "fingerprint")),
		Insecure:             l.qBool("allowinsecure", "insecure", "allow_insecure", "skip-cert-verify"),
		PinnedPeerCertSHA256: l.q("pcs", "pinsha256"),
		VerifyPeerCertByName: l.q("vcn"),
		ECHConfigList:        l.q("ech"),
	}
	if tls.Reality {
		tls.PublicKey = l.q("pbk", "publickey")
		tls.ShortID = l.q("sid", "shortid")
		tls.SpiderX = l.q("spx", "spiderx")
		tls.MLDSA65Verify = l.q("pqv")
		tls.ALPN = nil
	}
	s.TLS = tls
	return nil
}

// vmessJSON is the v2rayN form of a vmess:// link: base64 of this object.
type vmessJSON struct {
	V    any    `json:"v,omitempty"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy,omitempty"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni,omitempty"`
	ALPN string `json:"alpn,omitempty"`
	FP   string `json:"fp,omitempty"`

	// Fields that some clients add.
	AllowInsecure any    `json:"allowInsecure,omitempty"`
	PBK           string `json:"pbk,omitempty"`
	SID           string `json:"sid,omitempty"`
	SPX           string `json:"spx,omitempty"`
}

func parseVMess(link string) (*Spec, error) {
	body := link[len("vmess://"):]
	fragment := ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		fragment = unescape(body[i+1:])
		body = body[:i]
	}
	text, ok := decodeBase64Text(body)
	if !ok || !strings.HasPrefix(strings.TrimSpace(text), "{") {
		// The URL form: vmess://uuid@host:port?params#remark
		s, err := parseVMessURL(link)
		if err != nil {
			return nil, err
		}
		return s, nil
	}

	var j vmessJSON
	if err := json.Unmarshal([]byte(text), &j); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	port, err := anyInt(j.Port)
	if err != nil {
		return nil, fmt.Errorf("port: %v", err)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	aid, err := anyInt(j.Aid)
	if err != nil {
		return nil, fmt.Errorf("aid: %v", err)
	}
	s := &Spec{
		Protocol: VMess,
		Remark:   j.PS,
		Server:   strings.TrimSpace(j.Add),
		Port:     port,
		UUID:     strings.TrimSpace(j.ID),
		Method:   strings.ToLower(j.Scy),
		AlterID:  aid,
	}
	if fragment != "" && s.Remark == "" {
		s.Remark = fragment
	}
	if s.Server == "" {
		return nil, errors.New("missing server address")
	}
	if s.UUID == "" {
		return nil, errors.New("missing UUID")
	}
	if s.Method == "auto" {
		s.Method = ""
	}

	// Map the JSON onto link parameters and reuse parseStream.
	l := &rawLink{query: map[string]string{}}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			l.query[k] = v
		}
	}
	set("type", j.Net)
	set("host", j.Host)
	set("path", j.Path)
	switch strings.ToLower(j.Net) {
	case "grpc", "gun":
		set("servicename", j.Path)
		set("authority", j.Host)
		set("mode", j.Type)
	case "xhttp", "splithttp":
		set("mode", j.Type)
	default:
		set("headertype", j.Type)
	}
	set("security", j.TLS)
	set("sni", j.SNI)
	set("alpn", j.ALPN)
	set("fp", j.FP)
	set("pbk", j.PBK)
	set("sid", j.SID)
	set("spx", j.SPX)
	if b, _ := anyBool(j.AllowInsecure); b {
		l.query["allowinsecure"] = "1"
	}
	if err := parseStream(l, s, "none"); err != nil {
		return nil, err
	}
	return s, nil
}

func parseVMessURL(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	if !l.hasUser {
		return nil, errors.New("neither base64 JSON nor uuid@host:port")
	}
	s := &Spec{Protocol: VMess, Remark: l.fragment, Server: l.host, UUID: strings.TrimSpace(l.user)}
	if s.Port, err = l.portOrDefault(0); err != nil {
		return nil, err
	}
	s.Method = strings.ToLower(l.q("encryption", "security_cipher", "scy"))
	if s.Method == "auto" {
		s.Method = ""
	}
	if s.AlterID, err = l.qInt("aid", "alterid"); err != nil {
		return nil, err
	}
	if err := parseStream(l, s, "none"); err != nil {
		return nil, err
	}
	return s, nil
}

func anyInt(v any) (int, error) {
	switch x := v.(type) {
	case nil:
		return 0, nil
	case float64:
		return int(x), nil
	case string:
		x = strings.TrimSpace(x)
		if x == "" {
			return 0, nil
		}
		return strconv.Atoi(x)
	}
	return 0, fmt.Errorf("unexpected value %v", v)
}

func anyBool(v any) (bool, error) {
	switch x := v.(type) {
	case nil:
		return false, nil
	case bool:
		return x, nil
	case float64:
		return x != 0, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes":
			return true, nil
		}
		return false, nil
	}
	return false, fmt.Errorf("unexpected value %v", v)
}
