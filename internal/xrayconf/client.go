package xrayconf

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/crypto/curve25519"

	"github.com/behzadtaghdisi/asanspart/internal/outbound"
)

// serverStream is the part of an inbound's streamSettings a client needs.
type serverStream struct {
	Network     string `json:"network"`
	Security    string `json:"security"`
	TLSSettings struct {
		ServerName string   `json:"serverName"`
		ALPN       []string `json:"alpn"`
	} `json:"tlsSettings"`
	RealitySettings struct {
		ServerNames []string `json:"serverNames"`
		PrivateKey  string   `json:"privateKey"`
		ShortIDs    []string `json:"shortIds"`
	} `json:"realitySettings"`
	RawSettings *struct {
		Header *struct {
			Type    string `json:"type"`
			Request *struct {
				Path    []string            `json:"path"`
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		} `json:"header"`
	} `json:"rawSettings"`
	TCPSettings *struct {
		Header *struct {
			Type    string `json:"type"`
			Request *struct {
				Path    []string            `json:"path"`
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		} `json:"header"`
	} `json:"tcpSettings"`
	WSSettings struct {
		Path    string            `json:"path"`
		Host    string            `json:"host"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	HTTPUpgradeSettings struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"httpupgradeSettings"`
	XHTTPSettings struct {
		Path string `json:"path"`
		Host string `json:"host"`
		Mode string `json:"mode"`
	} `json:"xhttpSettings"`
	GRPCSettings struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
	FinalMask json.RawMessage `json:"finalmask"`
}

// RealityPublicKey derives the public key clients need from a REALITY
// private key.
func RealityPublicKey(privateKey string) (string, error) {
	priv, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(privateKey, "="))
	if err != nil || len(priv) != 32 {
		return "", errors.New("invalid REALITY private key")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(pub), nil
}

// Hints are client settings the panel keeps in an inbound under "_asp": they
// go into share links but not to Xray, which has no use for them.
type Hints struct {
	// Fingerprint is the uTLS fingerprint clients use; default chrome.
	Fingerprint string `json:"fingerprint,omitempty"`
	// SNI replaces the server name clients send with TLS.
	SNI string `json:"sni,omitempty"`
	// Encryption is the client half of VLESS Encryption.
	Encryption           string `json:"encryption,omitempty"`
	PinnedPeerCertSHA256 string `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName,omitempty"`
	ECHConfigList        string `json:"echConfigList,omitempty"`
	AllowInsecure        bool   `json:"allowInsecure,omitempty"`
	// SpiderX and MLDSA65Verify are REALITY client settings.
	SpiderX       string `json:"spiderX,omitempty"`
	MLDSA65Verify string `json:"mldsa65Verify,omitempty"`
	// PortHop is a Hysteria2 inbound's port-hopping range, such as
	// "20000-40000"; the node sends those UDP ports to the inbound.
	PortHop string `json:"portHop,omitempty"`
	// HopInterval is how often apps change port, in seconds.
	HopInterval int `json:"hopInterval,omitempty"`
	// UDPRelayMode is the TUIC UDP relay mode apps use: native or quic.
	UDPRelayMode string `json:"udpRelayMode,omitempty"`
}

// ClientSpec returns how a user connects to an inbound at address:port: the
// outbound a client app needs, which the subscription turns into a link.
func ClientSpec(in *Inbound, c Client, address string, port int) (*outbound.Spec, error) {
	var raw struct {
		Settings struct {
			Decryption string `json:"decryption"`
			Password   string `json:"password"`
		} `json:"settings"`
		StreamSettings serverStream `json:"streamSettings"`
		Hints          Hints        `json:"_asp"`
	}
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return nil, err
	}
	st := raw.StreamSettings
	s := &outbound.Spec{Server: address, Port: port}
	if in.Protocol == WireGuard {
		return wireGuardSpec(in, c, s)
	}
	if in.Protocol == SingBox {
		return singBoxSpec(in, c, s)
	}

	switch in.Protocol {
	case VLESS:
		if d := raw.Settings.Decryption; d != "" && d != "none" {
			if raw.Hints.Encryption == "" {
				return nil, errors.New("VLESS encryption needs the client key; generate it in the inbound form")
			}
			s.Encryption = raw.Hints.Encryption
		}
		s.Protocol, s.UUID, s.Flow = outbound.VLESS, c.UUID, in.Flow
	case VMess:
		s.Protocol, s.UUID = outbound.VMess, c.UUID
	case Trojan:
		s.Protocol, s.Password = outbound.Trojan, c.Password
	case Shadowsocks:
		s.Protocol, s.Method = outbound.Shadowsocks, in.SSMethod
		s.Password = SSUserKey(in.SSMethod, c.SSKey)
		if _, is2022 := ss2022KeyLen[in.SSMethod]; is2022 {
			// Multi-user 2022: the client sends the server key and its own.
			s.Password = raw.Settings.Password + ":" + s.Password
		}
		return s, nil
	case Hysteria:
		s.Protocol, s.Password = outbound.Hysteria2, c.Password
		s.TLS = &outbound.TLS{ServerName: st.TLSSettings.ServerName, ALPN: st.TLSSettings.ALPN}
		s.FinalMask = st.FinalMask
		return s, nil
	default:
		return nil, errors.New("protocol " + in.Protocol + " has no client link")
	}

	t := &outbound.Transport{Type: in.Network}
	switch in.Network {
	case "tcp":
		hdr := st.RawSettings
		if hdr == nil {
			hdr = st.TCPSettings
		}
		if hdr != nil && hdr.Header != nil && hdr.Header.Type == "http" {
			t.HeaderType = "http"
			if req := hdr.Header.Request; req != nil {
				t.Path = strings.Join(req.Path, ",")
				t.Host = strings.Join(req.Headers["Host"], ",")
			}
		}
	case "ws":
		t.Path, t.Host = st.WSSettings.Path, st.WSSettings.Host
		if t.Host == "" {
			t.Host = st.WSSettings.Headers["Host"]
		}
	case "httpupgrade":
		t.Path, t.Host = st.HTTPUpgradeSettings.Path, st.HTTPUpgradeSettings.Host
	case "xhttp":
		t.Path, t.Host, t.Mode = st.XHTTPSettings.Path, st.XHTTPSettings.Host, st.XHTTPSettings.Mode
	case "grpc":
		t.ServiceName = st.GRPCSettings.ServiceName
	case "kcp":
	default:
		return nil, errors.New("transport " + in.Network + " has no client link")
	}
	s.Transport = t
	s.FinalMask = st.FinalMask

	h := raw.Hints
	fp := h.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	switch in.Security {
	case "tls":
		s.TLS = &outbound.TLS{ServerName: st.TLSSettings.ServerName, ALPN: st.TLSSettings.ALPN, Fingerprint: fp,
			PinnedPeerCertSHA256: h.PinnedPeerCertSHA256, VerifyPeerCertByName: h.VerifyPeerCertByName,
			ECHConfigList: h.ECHConfigList, Insecure: h.AllowInsecure}
		if h.SNI != "" {
			s.TLS.ServerName = h.SNI
		}
	case "reality":
		pub, err := RealityPublicKey(st.RealitySettings.PrivateKey)
		if err != nil {
			return nil, err
		}
		r := &outbound.TLS{Reality: true, PublicKey: pub, Fingerprint: fp, SpiderX: h.SpiderX, MLDSA65Verify: h.MLDSA65Verify}
		if len(st.RealitySettings.ServerNames) > 0 {
			r.ServerName = st.RealitySettings.ServerNames[0]
		}
		for _, id := range st.RealitySettings.ShortIDs {
			if id != "" {
				r.ShortID = id
				break
			}
		}
		s.TLS = r
	}
	return s, nil
}

// NewRealityKeys returns a new REALITY key pair: the private key goes in the
// inbound, the public key in client links.
func NewRealityKeys() (privateKey, publicKey string, err error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return "", "", err
	}
	// Clamp as X25519 private keys are, so the key matches what xray x25519 prints.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	privateKey = base64.RawURLEncoding.EncodeToString(priv)
	publicKey, err = RealityPublicKey(privateKey)
	return privateKey, publicKey, err
}

// wireGuardSpec is the user's WireGuard peer: their own key and tunnel
// address, the server's public key, and the address and port they connect
// to (which a host can point at a relay).
func wireGuardSpec(in *Inbound, c Client, s *outbound.Spec) (*outbound.Spec, error) {
	var raw struct {
		Settings struct {
			SecretKey string `json:"secretKey"`
			MTU       int    `json:"mtu"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(in.Raw, &raw); err != nil {
		return nil, err
	}
	pub, err := wgPublic(raw.Settings.SecretKey)
	if err != nil {
		return nil, err
	}
	priv, _ := WGUserKeys(c)
	mtu := raw.Settings.MTU
	if mtu == 0 {
		mtu = 1420
		if in.WGObfs() != nil {
			mtu = AmneziaMTU
		}
	}
	s.Protocol = outbound.WireGuard
	s.WireGuard = &outbound.WireGuardOptions{PrivateKey: priv, PeerPublicKey: pub, MTU: mtu, KeepAlive: 25,
		LocalAddress: []string{in.WGPeerAddr(c.ID).String() + "/32"}, AllowedIPs: []string{"0.0.0.0/0", "::/0"}}
	return s, nil
}
