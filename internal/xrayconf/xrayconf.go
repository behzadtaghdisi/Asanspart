// Package xrayconf reads Xray server configs the way the panel and the node
// both need: which inbounds carry users, how each user appears in an
// inbound's client list, and how a client connects to an inbound. It works on
// JSON only and does not import Xray itself.
package xrayconf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Protocols the panel puts users on.
const (
	VLESS       = "vless"
	VMess       = "vmess"
	Trojan      = "trojan"
	Shadowsocks = "shadowsocks"
	Hysteria    = "hysteria"
	WireGuard   = "wireguard"
	// OpenVPN runs as its own program on nodes, not in Xray.
	OpenVPN = "openvpn"
)

// Inbound is one inbound of a profile.
type Inbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	// Network is the stream transport: tcp, ws, grpc, xhttp, httpupgrade,
	// kcp or hysteria.
	Network string `json:"network"`
	// Security is none, tls or reality.
	Security string `json:"security"`
	// Flow is the VLESS flow users get, such as "xtls-rprx-vision".
	Flow string `json:"flow,omitempty"`
	// SSMethod is the Shadowsocks cipher.
	SSMethod string `json:"ssMethod,omitempty"`
	// WGSubnet is the range WireGuard users get their tunnel addresses from.
	WGSubnet string `json:"wgSubnet,omitempty"`
	// Raw is the inbound object without its clients.
	Raw json.RawMessage `json:"raw"`
}

// Managed reports whether the panel puts users on the inbound.
func (in *Inbound) Managed() bool { return Managed(in.Protocol) }

// Managed reports whether the panel puts users on inbounds of a protocol.
func Managed(protocol string) bool {
	switch protocol {
	case VLESS, VMess, Trojan, Shadowsocks, Hysteria, WireGuard, OpenVPN, SingBox:
		return true
	}
	return false
}

// Client is a user as the node sees it. Email in Xray is the user ID, so
// renaming a user changes nothing on the node.
type Client struct {
	ID int64 `json:"id"`
	// Username is the login of protocols that use one (OpenVPN).
	Username string `json:"username,omitempty"`
	UUID     string `json:"uuid"`
	Password string `json:"password"`
	SSKey    string `json:"ssKey"`
}

// Email returns the Xray email of a user ID.
func Email(id int64) string { return strconv.FormatInt(id, 10) }

// ParseEmail reads a user ID from an Xray email.
func ParseEmail(email string) (int64, bool) {
	id, err := strconv.ParseInt(email, 10, 64)
	return id, err == nil && id > 0
}

type object = map[string]json.RawMessage

// Parse reads an Xray config. It returns the config with the client lists
// of managed inbounds removed, and every inbound.
func Parse(config []byte) (json.RawMessage, []Inbound, error) {
	return parse(config, true)
}

// ParseForPanel is Parse for storing a profile: clients are removed, but the
// panel's own keys (_asp…) and switched-off rules and outbounds stay, so the
// editor shows them again.
func ParseForPanel(config []byte) (json.RawMessage, []Inbound, error) {
	return parse(config, false)
}

func parse(config []byte, forXray bool) (json.RawMessage, []Inbound, error) {
	var root object
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, nil, fmt.Errorf("the config is not a JSON object: %v", err)
	}
	var raws []object
	if root["inbounds"] != nil {
		if err := json.Unmarshal(root["inbounds"], &raws); err != nil {
			return nil, nil, fmt.Errorf("inbounds: %v", err)
		}
	}
	if len(raws) == 0 {
		return nil, nil, errors.New("the config has no inbounds")
	}
	seen := map[string]bool{}
	var inbounds []Inbound
	for i, raw := range raws {
		in, err := parseInbound(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("inbound %d: %v", i+1, err)
		}
		if in.Tag != "" {
			if seen[in.Tag] {
				return nil, nil, fmt.Errorf("two inbounds have the tag %q", in.Tag)
			}
			seen[in.Tag] = true
		}
		// Stricter checks run only when the panel saves a profile, so a
		// node never refuses a config an older panel already sent it.
		if !forXray {
			if err := checkPanelHints(&in, raw); err != nil {
				return nil, nil, fmt.Errorf("inbound %d: %v", i+1, err)
			}
		}
		// The panel's own notes (client settings for links) stay in in.Raw
		// but never reach Xray.
		if forXray {
			stripPanelKeys(raw)
		}
		raws[i] = raw
		inbounds = append(inbounds, in)
	}
	b, _ := json.Marshal(raws)
	root["inbounds"] = b
	if forXray {
		if err := dropDisabled(root); err != nil {
			return nil, nil, err
		}
	}
	stripped, _ := json.Marshal(root)
	return stripped, inbounds, nil
}

// PanelKey is the prefix of keys the panel keeps in a config for itself, such
// as "_asp" (client settings for links) and "_aspDisabled".
const PanelKey = "_asp"

func stripPanelKeys(o object) {
	for k := range o {
		if strings.HasPrefix(k, PanelKey) {
			delete(o, k)
		}
	}
}

// dropDisabled removes outbounds and routing rules switched off in the panel
// ("_aspDisabled": true) and the panel's keys from the rest.
func dropDisabled(root object) error {
	keep := func(list []object) []object {
		out := list[:0]
		for _, o := range list {
			var off bool
			json.Unmarshal(o[PanelKey+"Disabled"], &off) //nolint:errcheck
			if off {
				continue
			}
			stripPanelKeys(o)
			out = append(out, o)
		}
		return out
	}
	if root["outbounds"] != nil {
		var list []object
		if err := json.Unmarshal(root["outbounds"], &list); err != nil {
			return fmt.Errorf("outbounds: %v", err)
		}
		root["outbounds"], _ = json.Marshal(keep(list))
	}
	if root["routing"] != nil {
		var routing object
		if err := json.Unmarshal(root["routing"], &routing); err != nil {
			return fmt.Errorf("routing: %v", err)
		}
		if routing["rules"] != nil {
			var rules []object
			if err := json.Unmarshal(routing["rules"], &rules); err != nil {
				return fmt.Errorf("routing rules: %v", err)
			}
			routing["rules"], _ = json.Marshal(keep(rules))
		}
		root["routing"], _ = json.Marshal(routing)
	}
	return nil
}

func parseInbound(raw object) (Inbound, error) {
	var in Inbound
	str := func(key string) string {
		var s string
		json.Unmarshal(raw[key], &s) //nolint:errcheck
		return s
	}
	in.Tag, in.Protocol = str("tag"), strings.ToLower(str("protocol"))
	if in.Protocol == "" {
		return in, errors.New("missing protocol")
	}
	if !in.Managed() {
		return in, nil
	}
	if in.Tag == "" {
		return in, fmt.Errorf("a %s inbound needs a tag", in.Protocol)
	}
	if strings.Contains(in.Tag, ">>>") {
		return in, errors.New(`a tag cannot contain ">>>"`)
	}
	port, err := parsePort(raw["port"])
	if err != nil {
		return in, fmt.Errorf("inbound %s: %v", in.Tag, err)
	}
	in.Port = port

	settings := object{}
	if raw["settings"] != nil {
		if err := json.Unmarshal(raw["settings"], &settings); err != nil {
			return in, fmt.Errorf("inbound %s: settings: %v", in.Tag, err)
		}
	}
	delete(settings, "clients")
	delete(settings, "users")
	if in.Protocol == OpenVPN {
		var proto, subnet string
		json.Unmarshal(settings["proto"], &proto)   //nolint:errcheck
		json.Unmarshal(settings["subnet"], &subnet) //nolint:errcheck
		if proto != "" && proto != "udp" && proto != "tcp" {
			return in, fmt.Errorf("inbound %s: OpenVPN proto is udp or tcp", in.Tag)
		}
		if subnet != "" {
			if p, err := netip.ParsePrefix(subnet); err != nil || !p.Addr().Is4() || p.Bits() > 29 {
				return in, fmt.Errorf("inbound %s: OpenVPN subnet must be an IPv4 range such as 10.8.0.0/16", in.Tag)
			}
		}
		in.Network, in.Security = "openvpn", "none"
		in.Raw, _ = json.Marshal(raw)
		return in, nil
	}
	if in.Protocol == SingBox {
		if err := parseSingBox(&in, raw, settings); err != nil {
			return in, err
		}
		return in, nil
	}
	if in.Protocol == WireGuard {
		delete(settings, "peers")
		var key string
		json.Unmarshal(settings["secretKey"], &key) //nolint:errcheck
		if _, err := wgPublic(key); err != nil {
			return in, fmt.Errorf("inbound %s: WireGuard needs settings.secretKey, a base64 private key", in.Tag)
		}
		var hints struct {
			Subnet string `json:"subnet"`
		}
		json.Unmarshal(raw[PanelKey], &hints) //nolint:errcheck
		in.WGSubnet = hints.Subnet
		if in.WGSubnet == "" {
			in.WGSubnet = DefaultWGSubnet
		}
		if _, err := netip.ParsePrefix(in.WGSubnet); err != nil {
			return in, fmt.Errorf("inbound %s: invalid WireGuard subnet %q", in.Tag, in.WGSubnet)
		}
		in.Network, in.Security = "wireguard", "none"
		sb, _ := json.Marshal(settings)
		raw["settings"] = sb
		in.Raw, _ = json.Marshal(raw)
		return in, nil
	}

	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	if raw["streamSettings"] != nil {
		if err := json.Unmarshal(raw["streamSettings"], &stream); err != nil {
			return in, fmt.Errorf("inbound %s: streamSettings: %v", in.Tag, err)
		}
	}
	in.Network = strings.ToLower(stream.Network)
	switch in.Network {
	case "", "raw":
		in.Network = "tcp"
	case "splithttp":
		in.Network = "xhttp"
	case "mkcp":
		in.Network = "kcp"
	}
	in.Security = strings.ToLower(stream.Security)
	if in.Security == "" {
		in.Security = "none"
	}
	if in.Protocol == Hysteria {
		in.Network, in.Security = "hysteria", "tls"
	}

	switch in.Protocol {
	case VLESS:
		// settings.flow is the panel's choice for every user ("none" turns
		// Vision off); Xray reads flow per user, so it is set on each client.
		if f, ok := settings["flow"]; ok {
			json.Unmarshal(f, &in.Flow) //nolint:errcheck
			if in.Flow == "none" {
				in.Flow = ""
			}
		} else if in.Network == "tcp" && (in.Security == "tls" || in.Security == "reality") {
			in.Flow = "xtls-rprx-vision"
		}
	case Shadowsocks:
		json.Unmarshal(settings["method"], &in.SSMethod) //nolint:errcheck
		if in.SSMethod == "" {
			return in, fmt.Errorf("inbound %s: Shadowsocks needs settings.method", in.Tag)
		}
		if n, ok := ss2022KeyLen[in.SSMethod]; ok {
			var key string
			json.Unmarshal(settings["password"], &key) //nolint:errcheck
			if b, err := base64.StdEncoding.DecodeString(key); err != nil || len(b) != n {
				return in, fmt.Errorf("inbound %s: %s needs settings.password, a %d-byte base64 server key", in.Tag, in.SSMethod, n)
			}
		}
	}

	sb, _ := json.Marshal(settings)
	raw["settings"] = sb
	in.Raw, _ = json.Marshal(raw)
	return in, nil
}

func parsePort(raw json.RawMessage) (int, error) {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port %d", n)
		}
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil || s == "" {
		return 0, errors.New("missing port")
	}
	first, _, _ := strings.Cut(strings.Split(s, ",")[0], "-")
	n, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

var ss2022KeyLen = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}

// SSUserKey returns the per-user Shadowsocks password for a cipher. 2022
// ciphers need a base64 key of a fixed length; it is cut from the user's
// 32-byte key, or derived from it if that is not base64.
func SSUserKey(method, key string) string {
	n, is2022 := ss2022KeyLen[method]
	if !is2022 {
		return key
	}
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) < n {
		sum := sha256.Sum256([]byte(key))
		b = sum[:]
	}
	return base64.StdEncoding.EncodeToString(b[:n])
}

// ClientJSON returns how a user appears in an inbound's client list.
func ClientJSON(in *Inbound, c Client) json.RawMessage {
	m := map[string]any{"email": Email(c.ID)}
	switch in.Protocol {
	case VLESS:
		m["id"] = c.UUID
		if in.Flow != "" {
			m["flow"] = in.Flow
		}
	case VMess:
		m["id"] = c.UUID
	case Trojan:
		m["password"] = c.Password
	case Hysteria:
		m["auth"] = c.Password
	case OpenVPN:
		return mustJSON(map[string]any{"username": c.Username, "password": c.Password})
	case SingBox:
		return singBoxUser(in.SingBoxType(), c)
	case WireGuard:
		// Xray's WireGuard peers take no email; the node maps the tunnel
		// address back to the user.
		_, pub := WGUserKeys(c)
		return mustJSON(map[string]any{"publicKey": pub, "allowedIPs": []string{in.WGPeerAddr(c.ID).String() + "/32"}})
	case Shadowsocks:
		m["password"] = SSUserKey(in.SSMethod, c.SSKey)
		if _, is2022 := ss2022KeyLen[in.SSMethod]; !is2022 {
			m["method"] = in.SSMethod
		}
	}
	b, _ := json.Marshal(m)
	return b
}

// WithClients returns the inbound object with its client list set.
func WithClients(in *Inbound, clients []json.RawMessage) (json.RawMessage, error) {
	var raw object
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return nil, err
	}
	settings := object{}
	if raw["settings"] != nil {
		if err := json.Unmarshal(raw["settings"], &settings); err != nil {
			return nil, err
		}
	}
	if clients == nil {
		clients = []json.RawMessage{}
	}
	if in.Protocol == WireGuard {
		settings["peers"], _ = json.Marshal(clients)
		raw["settings"], _ = json.Marshal(settings)
		return json.Marshal(raw)
	}
	if in.Protocol == SingBox {
		settings["users"], _ = json.Marshal(clients)
		raw["settings"], _ = json.Marshal(settings)
		return json.Marshal(raw)
	}
	settings["clients"], _ = json.Marshal(clients)
	raw["settings"], _ = json.Marshal(settings)
	return json.Marshal(raw)
}

// checkPanelHints checks the panel's own settings of an inbound ("_asp").
func checkPanelHints(in *Inbound, raw object) error {
	if !in.Managed() {
		return nil
	}
	var hints struct {
		Mult *float64 `json:"trafficMultiplier"`
	}
	if raw[PanelKey] != nil {
		if err := json.Unmarshal(raw[PanelKey], &hints); err != nil {
			return fmt.Errorf("inbound %s: _asp: %v", in.Tag, err)
		}
	}
	if m := hints.Mult; m != nil && (*m < 0 || *m > MaxTrafficMultiplier) {
		return fmt.Errorf("inbound %s: the traffic multiplier must be between 0 and %d", in.Tag, MaxTrafficMultiplier)
	}
	if in.Protocol == WireGuard {
		if _, err := checkWGSubnet(in.WGSubnet); err != nil {
			return fmt.Errorf("inbound %s: %v", in.Tag, err)
		}
		tmp := Inbound{Protocol: WireGuard}
		tmp.Raw, _ = json.Marshal(raw)
		if o := tmp.WGObfs(); o != nil {
			if err := o.check(); err != nil {
				return fmt.Errorf("inbound %s: obfuscation: %v", in.Tag, err)
			}
			if tmp.WantsSingBox() {
				return fmt.Errorf("inbound %s: AmneziaWG obfuscation runs only on the built-in WireGuard, not on sing-box", in.Tag)
			}
		}
	}
	return nil
}
