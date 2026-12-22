package xrayconf

import (
	"encoding/json"
	"sort"
)

// Cores a routing rule can be limited to ("_asp": {"cores": [...]}). Every
// user inbound belongs to one of them; a rule with cores applies to the
// inbounds of those cores only, so OpenVPN, AmneziaWG, WireGuard, sing-box
// and Xray users can each leave by their own route.
const (
	CoreXray      = "xray"
	CoreSingBox   = "singbox"
	CoreOpenVPN   = "openvpn"
	CoreWireGuard = "wireguard"
	CoreAmnezia   = "amnezia"
)

// InboundCore returns the core an inbound's users connect through.
func InboundCore(protocol string, raw []byte) string {
	switch protocol {
	case OpenVPN:
		return CoreOpenVPN
	case SingBox:
		return CoreSingBox
	case WireGuard:
		var h struct {
			Hints struct {
				Obfs *struct {
					Enabled bool `json:"enabled"`
				} `json:"obfs"`
			} `json:"_asp"`
		}
		json.Unmarshal(raw, &h) //nolint:errcheck
		if h.Hints.Obfs != nil && h.Hints.Obfs.Enabled {
			return CoreAmnezia
		}
		return CoreWireGuard
	}
	return CoreXray
}

// ExpandCoreRules gives every routing rule that names cores the tags of the
// config's inbounds of those cores. A rule whose cores have no inbound in
// the config is switched off: without inbound tags it would match everyone.
// The panel runs it on each node's config, after the inbounds the node does
// not run are gone.
func ExpandCoreRules(config []byte) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	if root["routing"] == nil {
		return config, nil
	}
	var routing map[string]json.RawMessage
	if err := json.Unmarshal(root["routing"], &routing); err != nil || routing["rules"] == nil {
		return config, nil //nolint:nilerr // not ours to judge; Xray will
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(routing["rules"], &rules); err != nil {
		return config, nil //nolint:nilerr
	}
	var inbounds []map[string]json.RawMessage
	json.Unmarshal(root["inbounds"], &inbounds) //nolint:errcheck
	byCore := map[string][]string{}
	for _, in := range inbounds {
		var tag, proto string
		json.Unmarshal(in["tag"], &tag)        //nolint:errcheck
		json.Unmarshal(in["protocol"], &proto) //nolint:errcheck
		if tag == "" || !Managed(proto) {
			continue
		}
		raw, _ := json.Marshal(in)
		c := InboundCore(proto, raw)
		byCore[c] = append(byCore[c], tag)
	}
	changed := false
	for _, r := range rules {
		var hints struct {
			Cores []string `json:"cores"`
		}
		if r[PanelKey] == nil || json.Unmarshal(r[PanelKey], &hints) != nil || len(hints.Cores) == 0 {
			continue
		}
		changed = true
		set := map[string]bool{}
		var own []string
		json.Unmarshal(r["inboundTag"], &own) //nolint:errcheck
		for _, t := range own {
			set[t] = true
		}
		for _, c := range hints.Cores {
			for _, t := range byCore[c] {
				set[t] = true
			}
		}
		if len(set) == 0 {
			r[PanelKey+"Disabled"] = json.RawMessage("true")
			continue
		}
		tags := make([]string, 0, len(set))
		for t := range set {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		r["inboundTag"], _ = json.Marshal(tags)
	}
	if !changed {
		return config, nil
	}
	routing["rules"], _ = json.Marshal(rules)
	root["routing"], _ = json.Marshal(routing)
	return json.Marshal(root)
}
