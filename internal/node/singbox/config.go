package singbox

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Types are the sing-box inbound types the panel runs on sing-box (besides
// WireGuard).
var Types = []string{"hysteria2", "tuic", "anytls", "naive"}

// KnownType reports whether t is one of Types.
func KnownType(t string) bool {
	for _, k := range Types {
		if k == t {
			return true
		}
	}
	return false
}

// User is one user of an inbound.
type User struct {
	// Name is how sing-box knows the user (its "name", or "username" for
	// NaiveProxy) and what routing rules match. Not used for WireGuard.
	Name string
	// JSON is the user (or, for WireGuard, peer) object of the inbound.
	JSON json.RawMessage
	// UUID is the user's UUID on the node's Xray (VLESS bridge).
	UUID string
	// Source is a WireGuard peer's tunnel address, such as "10.66.0.5".
	Source string
}

// WireGuard is a WireGuard server on sing-box.
type WireGuard struct {
	PrivateKey string // base64
	// Address is the server's own tunnel address with the subnet's size,
	// such as "10.66.0.1/16".
	Address string
	MTU     int
}

// Inbound is one inbound sing-box serves.
type Inbound struct {
	Tag  string
	Port int
	// Options are sing-box's own options of the inbound, with its "type";
	// tag, listen, listen_port and users are set here. Not used for
	// WireGuard.
	Options json.RawMessage
	// WireGuard is set for WireGuard on sing-box.
	WireGuard *WireGuard
	// Bridge is the port of the node's local Xray VLESS inbound (with this
	// inbound's tag) that users' connections go on to.
	Bridge int
	Users  []User
}

type obj = map[string]any

// BuildConfig makes sing-box's config for the inbounds. Each user's
// connections leave through a VLESS outbound with that user's UUID to the
// node's Xray, so Xray sees them as that user on an inbound of the same tag;
// anything else is refused.
func BuildConfig(list []Inbound) ([]byte, error) {
	sort.Slice(list, func(i, j int) bool { return list[i].Tag < list[j].Tag })
	var inbounds, endpoints, outbounds, rules []any
	var tags []string
	for _, in := range list {
		if in.Tag == "" || in.Port < 1 || in.Port > 65535 || in.Bridge < 1 || in.Bridge > 65535 {
			return nil, fmt.Errorf("sing-box inbound %q: bad tag or port", in.Tag)
		}
		tags = append(tags, in.Tag)
		users := append([]User(nil), in.Users...)
		sort.Slice(users, func(i, j int) bool { return users[i].Name+users[i].Source < users[j].Name+users[j].Source })
		route := func(u User, match obj) {
			tag := in.Tag + "|" + u.Name + u.Source
			outbounds = append(outbounds, obj{"type": "vless", "tag": tag, "server": "127.0.0.1",
				"server_port": in.Bridge, "uuid": u.UUID, "packet_encoding": "xudp"})
			match["inbound"] = []string{in.Tag}
			match["outbound"] = tag
			rules = append(rules, match)
		}
		if wg := in.WireGuard; wg != nil {
			mtu := wg.MTU
			if mtu == 0 {
				mtu = 1420
			}
			peers := []any{}
			for _, u := range users {
				if u.Source == "" || u.UUID == "" {
					continue
				}
				peers = append(peers, u.JSON)
				route(u, obj{"source_ip_cidr": []string{u.Source + "/32"}})
			}
			endpoints = append(endpoints, obj{"type": "wireguard", "tag": in.Tag, "system": false, "mtu": mtu,
				"address": []string{wg.Address}, "private_key": wg.PrivateKey, "listen_port": in.Port, "peers": peers})
			continue
		}
		var opts obj
		if err := json.Unmarshal(in.Options, &opts); err != nil || opts == nil {
			return nil, fmt.Errorf("sing-box inbound %s: invalid options", in.Tag)
		}
		typ, _ := opts["type"].(string)
		if !KnownType(typ) {
			return nil, fmt.Errorf("sing-box inbound %s: unknown type %q", in.Tag, typ)
		}
		stripPanelKeys(opts)
		opts["tag"], opts["listen"], opts["listen_port"] = in.Tag, "::", in.Port
		ulist := []any{}
		for _, u := range users {
			if u.Name == "" || u.UUID == "" {
				continue
			}
			ulist = append(ulist, u.JSON)
			route(u, obj{"auth_user": []string{u.Name}})
		}
		opts["users"] = ulist
		inbounds = append(inbounds, opts)
	}
	if len(tags) > 0 {
		rules = append(rules, obj{"inbound": tags, "action": "reject"})
	}
	cfg := obj{
		"log":       obj{"level": "warn", "timestamp": true},
		"inbounds":  nonNil(inbounds),
		"outbounds": nonNil(outbounds),
		"route":     obj{"rules": nonNil(rules)},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func nonNil(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}

// stripPanelKeys removes the panel's own keys ("_asp…") from the options
// and their TLS block.
func stripPanelKeys(o obj) {
	for k, v := range o {
		if strings.HasPrefix(k, "_asp") {
			delete(o, k)
			continue
		}
		if sub, ok := v.(map[string]any); ok && k == "tls" {
			stripPanelKeys(sub)
		}
	}
}
