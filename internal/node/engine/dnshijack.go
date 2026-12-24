package engine

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// dnsOutTag is the Xray outbound that answers users' DNS queries on the node.
const dnsOutTag = "asp-dns-out"

// dnsInTag is the inbound tag of the DNS queries Xray itself makes, so that
// routing rules can send them where the users' connections go.
const dnsInTag = "asp-dns-in"

// addDNSHijack makes the node's Xray answer users' DNS queries (UDP port 53)
// itself on inbounds that route to an outbound that cannot carry UDP, such
// as Psiphon (a local SOCKS proxy without UDP) or an HTTP proxy.
//
// OpenVPN and WireGuard/AmneziaWG apps send their DNS queries as UDP to the
// servers the inbound gives them (1.1.1.1 by default). Routed to Psiphon,
// those queries were lost, so nothing resolved and the tunnel looked broken
// although it was up. Xray now resolves them with DNS over HTTPS, a TCP
// connection, and the rules that send these inbounds to Psiphon send that
// connection there too: a node in a country that blocks public DNS servers
// could not reach them any other way.
//
// Inbounds whose DNS never meets such an outbound keep their own DNS, so
// they do not depend on Psiphon. A config with its own "dns" section keeps
// it, and its queries go where they went; one that already has an outbound
// of this tag is left alone.
func addDNSHijack(root map[string]json.RawMessage, inbounds []xrayconf.Inbound) {
	var outs []struct {
		Protocol string `json:"protocol"`
		Tag      string `json:"tag"`
	}
	if root["outbounds"] == nil || json.Unmarshal(root["outbounds"], &outs) != nil || len(outs) == 0 {
		return
	}
	tcpOnly := map[string]bool{}
	for _, o := range outs {
		if o.Tag == dnsOutTag {
			return
		}
		if o.Protocol == "socks" || o.Protocol == "http" {
			tcpOnly[o.Tag] = true
		}
	}
	first := outs[0].Protocol // Xray's default outbound
	if len(tcpOnly) == 0 {
		return
	}
	all := map[string]bool{}
	for i := range inbounds {
		if inbounds[i].Managed() && inbounds[i].Tag != "" {
			all[inbounds[i].Tag] = true
		}
	}
	routing := map[string]json.RawMessage{}
	if root["routing"] != nil {
		if err := json.Unmarshal(root["routing"], &routing); err != nil || routing == nil {
			return
		}
	}
	var rules []map[string]json.RawMessage
	if routing["rules"] != nil {
		if err := json.Unmarshal(routing["rules"], &rules); err != nil {
			return
		}
	}
	balancers := tcpOnlyBalancers(routing["balancers"], tcpOnly)

	hijack := map[string]bool{}
	if first == "socks" || first == "http" {
		hijack = all
	}
	var tagged []map[string]json.RawMessage // rules our own queries follow
	for _, r := range rules {
		if !tcpOnly[jsonString(r["outboundTag"])] && !balancers[jsonString(r["balancerTag"])] {
			continue
		}
		if !matchesDNS(r) {
			continue
		}
		tags := jsonStrings(r["inboundTag"])
		if len(tags) == 0 {
			hijack = all
			continue
		}
		for _, t := range tags {
			if all[t] {
				hijack[t] = true
			}
		}
		tagged = append(tagged, r)
	}
	if len(hijack) == 0 {
		return
	}

	if root["dns"] == nil {
		root["dns"], _ = json.Marshal(map[string]any{
			"servers": []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
			"tag":     dnsInTag,
		})
		for _, r := range tagged {
			r["inboundTag"], _ = json.Marshal(append(jsonStrings(r["inboundTag"]), dnsInTag))
		}
	}
	tags := make([]string, 0, len(hijack))
	for t := range hijack {
		tags = append(tags, t)
	}
	sort.Strings(tags) // the same config must give the same text: a change restarts Xray
	rule := map[string]json.RawMessage{}
	for k, v := range map[string]any{"type": "field", "ruleTag": "asp-dns", "inboundTag": tags,
		"network": "udp", "port": "53", "outboundTag": dnsOutTag} {
		rule[k], _ = json.Marshal(v)
	}
	routing["rules"], _ = json.Marshal(append([]map[string]json.RawMessage{rule}, rules...))
	root["routing"], _ = json.Marshal(routing)

	var list []json.RawMessage
	json.Unmarshal(root["outbounds"], &list) //nolint:errcheck
	dnsOut, _ := json.Marshal(map[string]any{"protocol": "dns", "tag": dnsOutTag})
	root["outbounds"], _ = json.Marshal(append(list, dnsOut))
}

// matchesDNS reports whether a rule can apply to a DNS query (UDP port 53)
// or to our own query over HTTPS. Rules about domains cannot: a query has
// no domain for the router to see.
func matchesDNS(r map[string]json.RawMessage) bool {
	for _, k := range []string{"domain", "domains", "protocol", "attrs"} {
		if v := string(r[k]); v != "" && v != "null" && v != "[]" && v != `""` {
			return false
		}
	}
	return true
}

// tcpOnlyBalancers returns the balancers that may pick one of the outbounds.
func tcpOnlyBalancers(raw json.RawMessage, tcpOnly map[string]bool) map[string]bool {
	var list []struct {
		Tag      string   `json:"tag"`
		Selector []string `json:"selector"`
		Fallback string   `json:"fallbackTag"`
	}
	json.Unmarshal(raw, &list) //nolint:errcheck
	out := map[string]bool{}
	for _, b := range list {
		for tag := range tcpOnly {
			if tag != "" && tag == b.Fallback {
				out[b.Tag] = true
			}
			for _, prefix := range b.Selector { // Xray selects by prefix
				if strings.HasPrefix(tag, prefix) {
					out[b.Tag] = true
				}
			}
		}
	}
	delete(out, "")
	return out
}

func jsonString(raw json.RawMessage) string {
	var s string
	json.Unmarshal(raw, &s) //nolint:errcheck
	return s
}

// jsonStrings reads a list of strings, or one string as Xray also accepts.
func jsonStrings(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	if s := jsonString(raw); s != "" {
		return strings.Split(s, ",")
	}
	return nil
}
