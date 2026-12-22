package xrayconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/behzadtaghdisi/asanspart/internal/outbound"
)

// SingBox inbounds run on a node's sing-box instead of Xray, for protocols
// Xray does not serve. They look like this in a profile:
//
//	{"tag": "hy2", "protocol": "singbox", "port": 8443,
//	 "settings": {"type": "hysteria2", "tls": {...}, "obfs": {...}, ...}}
//
// settings are sing-box's own options of the inbound (its "type" and the
// rest, without users, which the panel adds). WireGuard can run on sing-box
// too: a WireGuard inbound with "_asp": {"engine": "singbox"}.
const SingBox = "singbox"

// singBoxTypes are the sing-box inbound types the panel runs.
var singBoxTypes = map[string]bool{"hysteria2": true, "tuic": true, "anytls": true, "naive": true}

// SingBoxTypes lists the sing-box inbound types the panel runs.
func SingBoxTypes() []string { return []string{"hysteria2", "tuic", "anytls", "naive"} }

// SingBoxType returns the sing-box type of a sing-box inbound.
func (in *Inbound) SingBoxType() string {
	if in.Protocol != SingBox {
		return ""
	}
	var raw struct {
		Settings struct {
			Type string `json:"type"`
		} `json:"settings"`
	}
	json.Unmarshal(in.Raw, &raw) //nolint:errcheck
	return strings.ToLower(raw.Settings.Type)
}

// WantsSingBox reports whether the inbound runs on sing-box when the node
// has it: sing-box inbounds always, WireGuard when chosen
// ("_asp.engine": "singbox").
func (in *Inbound) WantsSingBox() bool {
	switch in.Protocol {
	case SingBox:
		return true
	case WireGuard:
		var raw struct {
			Hints struct {
				Engine string `json:"engine"`
			} `json:"_asp"`
		}
		json.Unmarshal(in.Raw, &raw) //nolint:errcheck
		return raw.Hints.Engine == "singbox"
	}
	return false
}

// parseSingBox reads a sing-box inbound's settings.
func parseSingBox(in *Inbound, raw, settings object) error {
	var typ string
	json.Unmarshal(settings["type"], &typ) //nolint:errcheck
	typ = strings.ToLower(typ)
	if !singBoxTypes[typ] {
		return fmt.Errorf("inbound %s: sing-box type must be one of hysteria2, tuic, anytls or naive", in.Tag)
	}
	settings["type"], _ = json.Marshal(typ)
	var tls struct {
		Enabled bool `json:"enabled"`
		Reality struct {
			Enabled bool `json:"enabled"`
		} `json:"reality"`
	}
	if settings["tls"] != nil {
		if err := json.Unmarshal(settings["tls"], &tls); err != nil {
			return fmt.Errorf("inbound %s: tls: %v", in.Tag, err)
		}
	}
	if tls.Reality.Enabled {
		return fmt.Errorf("inbound %s: REALITY is not offered on sing-box inbounds; use Xray's VLESS for it", in.Tag)
	}
	if !tls.Enabled && typ != "naive" {
		return fmt.Errorf("inbound %s: %s needs TLS (choose a certificate)", in.Tag, typ)
	}
	in.Network, in.Security = typ, "none"
	if tls.Enabled {
		in.Security = "tls"
	}
	for _, k := range []string{"users", "tag", "listen", "listen_port"} {
		delete(settings, k)
	}
	raw["settings"], _ = json.Marshal(settings)
	in.Raw, _ = json.Marshal(raw)
	return nil
}

// singBoxUser is how a user appears in a sing-box inbound: the name is the
// user's ID, as Xray's email is.
func singBoxUser(typ string, c Client) json.RawMessage {
	name := Email(c.ID)
	switch typ {
	case "tuic":
		return mustJSON(map[string]string{"name": name, "uuid": c.UUID, "password": c.Password})
	case "naive":
		return mustJSON(map[string]string{"username": name, "password": c.Password})
	}
	return mustJSON(map[string]string{"name": name, "password": c.Password})
}

// SingBoxPeer is a user's peer on WireGuard that runs on sing-box.
func SingBoxPeer(in *Inbound, c Client) json.RawMessage {
	_, pub := WGUserKeys(c)
	return mustJSON(map[string]any{"public_key": pub, "allowed_ips": []string{in.WGPeerAddr(c.ID).String() + "/32"}})
}

// singBoxSpec is how a user's app connects to a sing-box inbound.
func singBoxSpec(in *Inbound, c Client, s *outbound.Spec) (*outbound.Spec, error) {
	var raw struct {
		Settings struct {
			Type string `json:"type"`
			TLS  struct {
				Enabled    bool     `json:"enabled"`
				ServerName string   `json:"server_name"`
				ALPN       []string `json:"alpn"`
			} `json:"tls"`
			Obfs *struct {
				Type     string `json:"type"`
				Password string `json:"password"`
			} `json:"obfs"`
			UpMbps            int    `json:"up_mbps"`
			DownMbps          int    `json:"down_mbps"`
			CongestionControl string `json:"congestion_control"`
			ZeroRTT           bool   `json:"zero_rtt_handshake"`
			Network           string `json:"network"`
		} `json:"settings"`
		Hints Hints `json:"_asp"`
	}
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return nil, err
	}
	st := raw.Settings
	if st.TLS.Enabled {
		s.TLS = &outbound.TLS{ServerName: st.TLS.ServerName, ALPN: st.TLS.ALPN, Insecure: raw.Hints.AllowInsecure,
			Fingerprint: raw.Hints.Fingerprint}
		if raw.Hints.SNI != "" {
			s.TLS.ServerName = raw.Hints.SNI
		}
		s.TLS.PinnedPeerCertSHA256 = raw.Hints.PinnedPeerCertSHA256
		s.TLS.ECHConfigList = raw.Hints.ECHConfigList
	}
	switch strings.ToLower(st.Type) {
	case "hysteria2":
		s.Protocol, s.Password = outbound.Hysteria2, c.Password
		h := &outbound.HysteriaOptions{UpMbps: st.DownMbps, DownMbps: st.UpMbps}
		if st.Obfs != nil && st.Obfs.Type == "salamander" {
			h.Obfs, h.ObfsPassword = "salamander", st.Obfs.Password
		}
		// Port hopping reaches the node's own ports only: a relay (a host
		// with another port) forwards just the one port.
		if hop := strings.TrimSpace(raw.Hints.PortHop); hop != "" && s.Port == in.Port {
			s.Ports = strconv.Itoa(s.Port) + "," + hop
			h.HopInterval = raw.Hints.HopInterval
		}
		s.Hysteria = h
		if s.TLS != nil {
			s.TLS.Fingerprint = ""
		}
	case "tuic":
		s.Protocol, s.UUID, s.Password = outbound.TUIC, c.UUID, c.Password
		s.TUIC = &outbound.TUICOptions{CongestionControl: st.CongestionControl, ZeroRTT: st.ZeroRTT, UDPRelayMode: raw.Hints.UDPRelayMode}
		if s.TLS != nil {
			s.TLS.Fingerprint = ""
			if len(s.TLS.ALPN) == 0 {
				s.TLS.ALPN = []string{"h3"}
			}
		}
	case "anytls":
		s.Protocol, s.Password = outbound.AnyTLS, c.Password
	case "naive":
		s.Protocol, s.Username, s.Password = outbound.Naive, Email(c.ID), c.Password
		if st.Network == "udp" {
			s.Transport = &outbound.Transport{Type: "quic"}
		}
	default:
		return nil, errors.New("sing-box type " + st.Type + " has no client link")
	}
	return s, nil
}
