// Package outbound turns proxy share links, WireGuard configs and raw core JSON
// into one normalized Spec, validates it, picks the core that can run it, and
// renders it as an Xray outbound, a sing-box outbound or endpoint, or a share
// link again.
//
// The panel uses it for the "add outbound" box: the admin pastes a link, the
// panel shows the parsed Spec in a form, the admin edits or confirms it, and
// the node runs it through the chosen core.
package outbound

import "encoding/json"

// Protocol identifies the proxy protocol of an outbound.
type Protocol string

const (
	VLESS       Protocol = "vless"
	VMess       Protocol = "vmess"
	Trojan      Protocol = "trojan"
	Shadowsocks Protocol = "shadowsocks"
	Hysteria2   Protocol = "hysteria2"
	Hysteria    Protocol = "hysteria" // Hysteria version 1
	TUIC        Protocol = "tuic"
	AnyTLS      Protocol = "anytls"
	Naive       Protocol = "naive"
	WireGuard   Protocol = "wireguard"
	SOCKS       Protocol = "socks"
	HTTP        Protocol = "http"
	SSH         Protocol = "ssh"

	// WARP is a Cloudflare WARP device registered by the panel. Once
	// registered it is a WireGuard outbound.
	WARP Protocol = "warp"
	// Psiphon is an exit through the Psiphon network, run by the node as a
	// separate process per region.
	Psiphon Protocol = "psiphon"
	// Raw is core JSON that is passed through unchanged.
	Raw Protocol = "raw"
)

// Engine is the core that runs an outbound on a node.
type Engine string

const (
	EngineAuto    Engine = ""
	EngineXray    Engine = "xray"
	EngineSingbox Engine = "singbox"
	EnginePsiphon Engine = "psiphon"
)

// Spec is one outbound in a core-independent form. It is what the panel
// stores and what the edit form shows.
type Spec struct {
	Protocol Protocol `json:"protocol"`
	Remark   string   `json:"remark,omitempty"`
	Server   string   `json:"server,omitempty"`
	Port     int      `json:"port,omitempty"`
	// Ports is a multi-port list for port hopping, such as "443,20000-30000".
	// When set, its first entry is Port.
	Ports string `json:"ports,omitempty"`

	UUID     string `json:"uuid,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Method is the Shadowsocks cipher or the VMess security.
	Method string `json:"method,omitempty"`

	// Flow is the VLESS flow, such as "xtls-rprx-vision".
	Flow string `json:"flow,omitempty"`
	// Encryption is the VLESS encryption; empty means "none".
	Encryption string `json:"encryption,omitempty"`
	// AlterID is the legacy VMess alterId; 0 means AEAD.
	AlterID int `json:"alterId,omitempty"`
	// SocksVersion is "5" (the default when empty), "4" or "4a".
	SocksVersion string `json:"socksVersion,omitempty"`
	UDPOverTCP   bool   `json:"udpOverTcp,omitempty"`
	// Plugin and PluginOpts are a Shadowsocks SIP003 plugin.
	Plugin     string `json:"plugin,omitempty"`
	PluginOpts string `json:"pluginOpts,omitempty"`

	Transport *Transport `json:"transport,omitempty"`
	// TLS is nil when the stream has no security layer.
	TLS *TLS `json:"tls,omitempty"`
	Mux *Mux `json:"mux,omitempty"`
	// FinalMask is Xray's finalmask object, kept as given.
	FinalMask json.RawMessage `json:"finalMask,omitempty"`

	Hysteria  *HysteriaOptions  `json:"hysteria,omitempty"`
	TUIC      *TUICOptions      `json:"tuic,omitempty"`
	WireGuard *WireGuardOptions `json:"wireguard,omitempty"`
	SSH       *SSHOptions       `json:"ssh,omitempty"`
	Psiphon   *PsiphonOptions   `json:"psiphon,omitempty"`
	WARP      *WARPOptions      `json:"warp,omitempty"`
	RawConfig *RawConfig        `json:"raw,omitempty"`

	// Via is the tag of another outbound this one dials through (a chain).
	Via string `json:"via,omitempty"`
	// Engine forces a core. Empty lets SelectEngine choose.
	Engine Engine `json:"engine,omitempty"`
}

// Transport is the stream transport of VLESS, VMess and Trojan.
type Transport struct {
	// Type is tcp, ws, grpc, httpupgrade, xhttp, kcp, http (HTTP/2) or quic.
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
	// HeaderType is the TCP or mKCP header disguise, such as "http".
	HeaderType  string `json:"headerType,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	Authority   string `json:"authority,omitempty"`
	// Mode is the gRPC mode ("gun" or "multi") or the XHTTP mode.
	Mode string `json:"mode,omitempty"`
	// Extra is the XHTTP "extra" object.
	Extra json.RawMessage `json:"extra,omitempty"`
	// Seed, MTU and TTI are mKCP settings.
	Seed string `json:"seed,omitempty"`
	MTU  int    `json:"mtu,omitempty"`
	TTI  int    `json:"tti,omitempty"`
}

// TLS is the TLS or REALITY layer of a stream.
type TLS struct {
	Reality     bool     `json:"reality,omitempty"`
	ServerName  string   `json:"serverName,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	// Insecure skips certificate verification. Current Xray no longer
	// supports it, so such outbounds prefer the sing-box engine.
	Insecure             bool   `json:"insecure,omitempty"`
	PinnedPeerCertSHA256 string `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName,omitempty"`
	ECHConfigList        string `json:"echConfigList,omitempty"`
	// DisableSNI omits the server name (TUIC).
	DisableSNI bool `json:"disableSni,omitempty"`

	// REALITY settings.
	PublicKey     string `json:"publicKey,omitempty"`
	ShortID       string `json:"shortId,omitempty"`
	SpiderX       string `json:"spiderX,omitempty"`
	MLDSA65Verify string `json:"mldsa65Verify,omitempty"`
}

// Mux is Xray's mux.cool multiplexing.
type Mux struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int    `json:"concurrency,omitempty"`
	XUDPConcurrency int    `json:"xudpConcurrency,omitempty"`
	XUDPProxyUDP443 string `json:"xudpProxyUDP443,omitempty"`
}

// HysteriaOptions holds Hysteria and Hysteria2 settings.
type HysteriaOptions struct {
	UpMbps   int `json:"upMbps,omitempty"`
	DownMbps int `json:"downMbps,omitempty"`
	// Obfs is "salamander" for Hysteria2 or "xplus" for Hysteria.
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfsPassword,omitempty"`
	// HopInterval is the port-hopping interval in seconds.
	HopInterval int `json:"hopInterval,omitempty"`
	// Protocol is the Hysteria (version 1) transport: udp, wechat-video or faketcp.
	Protocol       string `json:"protocol,omitempty"`
	RecvWindowConn int    `json:"recvWindowConn,omitempty"`
	RecvWindow     int    `json:"recvWindow,omitempty"`
}

// TUICOptions holds TUIC version 5 settings.
type TUICOptions struct {
	CongestionControl string `json:"congestionControl,omitempty"`
	UDPRelayMode      string `json:"udpRelayMode,omitempty"`
	ZeroRTT           bool   `json:"zeroRtt,omitempty"`
	Heartbeat         string `json:"heartbeat,omitempty"`
}

// WireGuardOptions holds the local interface and the single peer.
type WireGuardOptions struct {
	PrivateKey    string   `json:"privateKey"`
	PeerPublicKey string   `json:"peerPublicKey"`
	PreSharedKey  string   `json:"preSharedKey,omitempty"`
	LocalAddress  []string `json:"localAddress"`
	AllowedIPs    []string `json:"allowedIps,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	Reserved      []int    `json:"reserved,omitempty"`
	KeepAlive     int      `json:"keepAlive,omitempty"`
	// Amnezia holds AmneziaWG parameters (Jc, Jmin, S1, H1, ...), keyed in
	// lower case.
	Amnezia map[string]string `json:"amnezia,omitempty"`
}

// SSHOptions holds SSH settings beyond the user name and password.
type SSHOptions struct {
	PrivateKey string   `json:"privateKey,omitempty"`
	HostKey    []string `json:"hostKey,omitempty"`
}

// PsiphonOptions selects the Psiphon exit.
type PsiphonOptions struct {
	// Region is a two-letter country code; empty lets Psiphon choose.
	Region string `json:"region,omitempty"`
}

// WARPOptions holds the WARP account behind a WARP outbound. Its WireGuard
// keys and addresses live in Spec.WireGuard.
type WARPOptions struct {
	DeviceID   string `json:"deviceId,omitempty"`
	LicenseKey string `json:"licenseKey,omitempty"`
}

// RawConfig is core JSON kept as given.
type RawConfig struct {
	Engine Engine `json:"engine"`
	// Protocol is the protocol or type field of the JSON, for display.
	Protocol string `json:"protocol,omitempty"`
	// Endpoint is true for a sing-box endpoint (such as WireGuard) rather than
	// an outbound.
	Endpoint bool            `json:"endpoint,omitempty"`
	JSON     json.RawMessage `json:"json"`
}
