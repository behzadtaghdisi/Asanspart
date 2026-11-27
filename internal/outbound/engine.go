package outbound

import (
	"errors"
	"fmt"
)

// ErrUnsupportedByCore is returned when a core cannot run an outbound.
var ErrUnsupportedByCore = errors.New("not supported by this core")

// xrayLimit returns why Xray cannot run the outbound, or "" if it can.
func (s *Spec) xrayLimit() string {
	switch s.Protocol {
	case Hysteria, TUIC, AnyTLS, Naive, SSH:
		return "Xray has no " + string(s.Protocol) + " outbound"
	case Psiphon:
		return "Psiphon runs as its own process"
	case Raw:
		if s.RawConfig == nil || s.RawConfig.Engine != EngineXray {
			return "the JSON is a sing-box config"
		}
		return ""
	case SOCKS:
		if s.SocksVersion == "4" || s.SocksVersion == "4a" {
			return "Xray has no SOCKS4 client"
		}
	case Shadowsocks:
		if s.Plugin != "" {
			return "Xray does not run Shadowsocks plugins"
		}
		if !ssXrayMethods[s.Method] {
			return "Xray does not support the " + s.Method + " cipher"
		}
	case WireGuard, WARP:
		if s.WireGuard != nil && len(s.WireGuard.Amnezia) > 0 {
			return "Xray does not support AmneziaWG"
		}
	}
	if s.Transport != nil && (s.Transport.Type == "http" || s.Transport.Type == "quic") {
		return "current Xray has removed the " + s.Transport.Type + " transport"
	}
	return ""
}

// singboxLimit returns why sing-box cannot run the outbound, or "" if it can.
func (s *Spec) singboxLimit() string {
	switch s.Protocol {
	case Psiphon:
		return "Psiphon runs as its own process"
	case Raw:
		if s.RawConfig == nil || s.RawConfig.Engine != EngineSingbox {
			return "the JSON is an Xray config"
		}
		return ""
	case Shadowsocks:
		if !ssSingboxMethods[s.Method] {
			return "sing-box does not support the " + s.Method + " cipher"
		}
		if _, ok := ssSingboxPlugins[s.Plugin]; s.Plugin != "" && !ok {
			return "sing-box does not support the " + s.Plugin + " plugin"
		}
	case WireGuard, WARP:
		if s.WireGuard != nil && len(s.WireGuard.Amnezia) > 0 {
			return "sing-box does not support AmneziaWG"
		}
	}
	if t := s.Transport; t != nil && s.Protocol != Naive {
		switch {
		case t.Type == "xhttp" || t.Type == "kcp":
			return "sing-box has no " + t.Type + " transport"
		case t.Type == "tcp" && t.HeaderType != "":
			return "sing-box does not support TCP header disguise"
		}
	}
	if s.Encryption != "" {
		return "sing-box does not support VLESS encryption"
	}
	if s.TLS != nil && s.TLS.MLDSA65Verify != "" {
		return "sing-box does not support REALITY ML-DSA-65 verification"
	}
	if s.TLS != nil && s.TLS.ECHConfigList != "" {
		return "the ECH config is in Xray's format"
	}
	if len(s.FinalMask) > 0 && s.Protocol != Hysteria2 {
		return "sing-box does not support Xray finalmask"
	}
	if s.Mux != nil && s.Mux.Enabled {
		return "Xray mux is not compatible with sing-box multiplex"
	}
	return ""
}

// SelectEngine returns the core that runs the outbound: the one forced in
// Spec.Engine, or Xray when it can, or sing-box. Outbounds that skip
// certificate checks prefer sing-box, because current Xray no longer offers
// that option.
func (s *Spec) SelectEngine() (Engine, error) {
	if s.Protocol == Psiphon {
		if s.Engine != EngineAuto && s.Engine != EnginePsiphon {
			return "", fmt.Errorf("%w: Psiphon runs as its own process", ErrUnsupportedByCore)
		}
		return EnginePsiphon, nil
	}
	xr, sb := s.xrayLimit(), s.singboxLimit()
	switch s.Engine {
	case EngineXray:
		if xr != "" {
			return "", fmt.Errorf("%w: %s", ErrUnsupportedByCore, xr)
		}
		return EngineXray, nil
	case EngineSingbox:
		if sb != "" {
			return "", fmt.Errorf("%w: %s", ErrUnsupportedByCore, sb)
		}
		return EngineSingbox, nil
	case EngineAuto:
	default:
		return "", fmt.Errorf("unknown engine %q", s.Engine)
	}
	insecure := s.TLS != nil && s.TLS.Insecure && s.TLS.PinnedPeerCertSHA256 == ""
	switch {
	case xr == "" && sb == "" && insecure:
		return EngineSingbox, nil
	case xr == "":
		return EngineXray, nil
	case sb == "":
		return EngineSingbox, nil
	}
	return "", fmt.Errorf("%w: no core can run it (Xray: %s; sing-box: %s)", ErrUnsupportedByCore, xr, sb)
}
