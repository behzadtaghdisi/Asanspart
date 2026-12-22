package engine

import (
	"encoding/json"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// dnsOutTag is the Xray outbound that answers users' DNS queries on the node.
const dnsOutTag = "asp-dns-out"

// addDNSHijack makes the node's Xray answer users' DNS queries (UDP port 53)
// itself when the config has an outbound that cannot carry UDP, such as
// Psiphon (a local SOCKS proxy without UDP) or an HTTP proxy.
//
// OpenVPN and WireGuard/AmneziaWG apps send their DNS queries as UDP to the
// servers the inbound gives them (1.1.1.1 by default). Routed to Psiphon,
// those queries were lost, so nothing resolved and the tunnel looked broken
// although it was up. Xray now resolves them with DNS over HTTPS, which goes
// through the routing like any other TCP connection (so through Psiphon,
// WARP or whatever the rules choose).
//
// A config with its own "dns" section keeps it; one that already has an
// outbound of this tag is left alone.
func addDNSHijack(root map[string]json.RawMessage, inbounds []xrayconf.Inbound) {
	if root["outbounds"] == nil {
		return
	}
	var outs []map[string]json.RawMessage
	if err := json.Unmarshal(root["outbounds"], &outs); err != nil {
		return
	}
	need := false
	for _, o := range outs {
		var proto, tag string
		json.Unmarshal(o["protocol"], &proto) //nolint:errcheck
		json.Unmarshal(o["tag"], &tag)        //nolint:errcheck
		if tag == dnsOutTag {
			return
		}
		if proto == "socks" || proto == "http" {
			need = true
		}
	}
	if !need {
		return
	}
	var tags []string
	for i := range inbounds {
		if inbounds[i].Managed() && inbounds[i].Tag != "" {
			tags = append(tags, inbounds[i].Tag)
		}
	}
	if len(tags) == 0 {
		return
	}
	routing := map[string]json.RawMessage{}
	if root["routing"] != nil {
		if err := json.Unmarshal(root["routing"], &routing); err != nil || routing == nil {
			return
		}
	}
	var rules []json.RawMessage
	if routing["rules"] != nil {
		if err := json.Unmarshal(routing["rules"], &rules); err != nil {
			return
		}
	}
	rule, _ := json.Marshal(map[string]any{"type": "field", "ruleTag": "asp-dns", "inboundTag": tags,
		"network": "udp", "port": "53", "outboundTag": dnsOutTag})
	rules = append([]json.RawMessage{rule}, rules...)
	routing["rules"], _ = json.Marshal(rules)
	root["routing"], _ = json.Marshal(routing)

	dnsOut, _ := json.Marshal(map[string]any{"protocol": "dns", "tag": dnsOutTag})
	var list []json.RawMessage
	json.Unmarshal(root["outbounds"], &list) //nolint:errcheck
	root["outbounds"], _ = json.Marshal(append(list, dnsOut))

	if root["dns"] == nil {
		root["dns"], _ = json.Marshal(map[string]any{
			"servers": []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		})
	}
}
