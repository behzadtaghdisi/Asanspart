package outbound

import (
	"encoding/json"
	"net"
	"strconv"
)

// Outbound types that are not proxies. They are skipped when they appear in
// a whole config, but kept when pasted alone (a freedom outbound with
// fragment settings is a useful routing target, for example).
var (
	xrayNonProxy    = map[string]bool{"freedom": true, "blackhole": true, "dns": true, "loopback": true}
	singboxNonProxy = map[string]bool{"direct": true, "block": true, "dns": true, "selector": true, "urltest": true}
)

type jsonCandidate struct {
	raw        json.RawMessage
	inConfig   bool
	inEndpoint bool
}

// parseJSONInput reads core JSON: one Xray or sing-box outbound, an array of
// them, or a whole config with "outbounds" (and sing-box "endpoints").
func parseJSONInput(text string) []Item {
	var candidates []jsonCandidate
	switch text[0] {
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal([]byte(text), &arr); err != nil {
			return []Item{{Kind: KindUnknown, Source: text, Error: "invalid JSON: " + err.Error()}}
		}
		for _, el := range arr {
			candidates = append(candidates, jsonCandidate{raw: el, inConfig: len(arr) > 1})
		}
	default:
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(text), &obj); err != nil {
			return []Item{{Kind: KindUnknown, Source: text, Error: "invalid JSON: " + err.Error()}}
		}
		_, hasOutbounds := obj["outbounds"]
		_, hasEndpoints := obj["endpoints"]
		if !hasOutbounds && !hasEndpoints {
			candidates = append(candidates, jsonCandidate{raw: json.RawMessage(text)})
			break
		}
		for _, key := range []string{"outbounds", "endpoints"} {
			var arr []json.RawMessage
			if obj[key] == nil {
				continue
			}
			if err := json.Unmarshal(obj[key], &arr); err != nil {
				return []Item{{Kind: KindUnknown, Source: text, Error: key + ": " + err.Error()}}
			}
			for _, el := range arr {
				candidates = append(candidates, jsonCandidate{raw: el, inConfig: true, inEndpoint: key == "endpoints"})
			}
		}
	}

	var items []Item
	for _, c := range candidates {
		if it, keep := parseJSONCandidate(c); keep {
			items = append(items, it)
		}
	}
	return items
}

type jsonProbe struct {
	Protocol   string          `json:"protocol"`
	Type       string          `json:"type"`
	Tag        string          `json:"tag"`
	Server     string          `json:"server"`
	ServerPort int             `json:"server_port"`
	Settings   json.RawMessage `json:"settings"`
	Peers      []struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
	} `json:"peers"`
}

func parseJSONCandidate(c jsonCandidate) (Item, bool) {
	compact, err := compactJSON("json", string(c.raw))
	source := string(c.raw)
	if err != nil {
		return Item{Kind: KindUnknown, Source: source, Error: err.Error()}, true
	}
	source = string(compact)
	var p jsonProbe
	if err := json.Unmarshal(compact, &p); err != nil {
		return Item{Kind: KindUnknown, Source: source, Error: "expected a JSON object"}, true
	}

	switch {
	case p.Protocol != "":
		if c.inConfig && xrayNonProxy[p.Protocol] {
			return Item{}, false
		}
		s := &Spec{Protocol: Raw, Remark: p.Tag, RawConfig: &RawConfig{Engine: EngineXray, Protocol: p.Protocol, JSON: compact}}
		s.Server, s.Port = xrayServer(p.Settings)
		return Item{Kind: KindXrayJSON, Source: source, Spec: s}, true
	case p.Type != "":
		if c.inConfig && singboxNonProxy[p.Type] {
			return Item{}, false
		}
		endpoint := c.inEndpoint || (p.Type == "wireguard" && len(p.Peers) > 0 && p.Server == "")
		s := &Spec{Protocol: Raw, Remark: p.Tag, Server: p.Server, Port: p.ServerPort,
			RawConfig: &RawConfig{Engine: EngineSingbox, Protocol: p.Type, Endpoint: endpoint, JSON: compact}}
		if endpoint && len(p.Peers) > 0 {
			s.Server, s.Port = p.Peers[0].Address, p.Peers[0].Port
		}
		return Item{Kind: KindSingboxJSON, Source: source, Spec: s}, true
	}
	return Item{Kind: KindUnknown, Source: source, Error: `JSON object has neither "protocol" (Xray) nor "type" (sing-box)`}, true
}

// xrayServer finds the server address in the common Xray settings layouts.
func xrayServer(settings json.RawMessage) (string, int) {
	var st struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		Vnext   []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
		} `json:"vnext"`
		Servers []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
		} `json:"servers"`
		Peers []struct {
			Endpoint string `json:"endpoint"`
		} `json:"peers"`
	}
	if len(settings) == 0 || json.Unmarshal(settings, &st) != nil {
		return "", 0
	}
	switch {
	case len(st.Vnext) > 0:
		return st.Vnext[0].Address, st.Vnext[0].Port
	case len(st.Servers) > 0:
		return st.Servers[0].Address, st.Servers[0].Port
	case len(st.Peers) > 0:
		host, port, err := net.SplitHostPort(st.Peers[0].Endpoint)
		if err != nil {
			return "", 0
		}
		p, _ := strconv.Atoi(port)
		return host, p
	}
	return st.Address, st.Port
}
