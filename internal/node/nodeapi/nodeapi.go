// Package nodeapi holds what the panel and a node exchange: the node key and
// the request and response bodies of the node's API.
package nodeapi

import (
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"

	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/ovpn"
	"github.com/behzadtaghdisi/asanspart/internal/node/psiphon"
	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
)

// DefaultPort is the port a node's API listens on.
const DefaultPort = 62050

// Key is what the panel needs to reach a node and trust it: the API port, the
// SHA-256 of the node's certificate in hex, and the shared secret. The node
// prints it at install; the admin pastes it into the panel.
type Key struct {
	Port       int    `json:"p"`
	CertSHA256 string `json:"c"`
	Secret     string `json:"s"`
}

const keyPrefix = "asnode1."

// setupPrefix starts a setup key: everything a new node needs, made by the
// panel when a node is created there first.
const setupPrefix = "asnode-setup1."

// Setup is what the panel hands a new node: its certificate and key, the
// secret, the API port and the panel addresses allowed to call it.
type Setup struct {
	Port     int      `json:"p"`
	CertPEM  string   `json:"c"`
	KeyPEM   string   `json:"k"`
	Secret   string   `json:"s"`
	PanelIPs []string `json:"i,omitempty"`
}

// Encode returns the setup key.
func (s Setup) Encode() string {
	b, _ := json.Marshal(s)
	return setupPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseSetup reads a setup key.
func ParseSetup(text string) (Setup, error) {
	var s Setup
	body, ok := strings.CutPrefix(strings.TrimSpace(text), setupPrefix)
	if !ok {
		return s, errors.New(`a setup key starts with "` + setupPrefix + `"`)
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, errors.New("the setup key is damaged")
	}
	if s.Port < 1 || s.Port > 65535 || s.CertPEM == "" || s.KeyPEM == "" || len(s.Secret) < 32 {
		return s, errors.New("the setup key is incomplete")
	}
	return s, nil
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Encode returns the key as one line of text.
func (k Key) Encode() string {
	b, _ := json.Marshal(k)
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseKey reads a key printed by a node.
func ParseKey(s string) (Key, error) {
	var k Key
	body, ok := strings.CutPrefix(strings.TrimSpace(s), keyPrefix)
	if !ok {
		return k, errors.New(`a node key starts with "` + keyPrefix + `"`)
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return k, errors.New("the node key is damaged")
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return k, errors.New("the node key is damaged")
	}
	if k.Port < 1 || k.Port > 65535 || !hexRe.MatchString(k.CertSHA256) || len(k.Secret) < 32 {
		return k, errors.New("the node key is incomplete")
	}
	return k, nil
}

// Status is the node's answer to GET /v1/status.
type Status struct {
	Version     string    `json:"version"`
	XrayVersion string    `json:"xrayVersion"`
	Running     bool      `json:"running"`
	StateHash   string    `json:"stateHash"`
	StartedAt   time.Time `json:"startedAt"`
	LastApplyAt time.Time `json:"lastApplyAt,omitempty"`
	LastError   string    `json:"lastError,omitempty"`
	CPUs        int       `json:"cpus"`
	Goroutines  int       `json:"goroutines"`
	MemoryBytes uint64    `json:"memoryBytes"`
	// System describes the server the node runs on.
	System *sysinfo.Info `json:"system,omitempty"`
	// Stopped is true when the panel switched the node off: Xray does not run.
	Stopped bool `json:"stopped,omitempty"`
	// Assets maps the files in the node's asset folder to their SHA-256.
	Assets map[string]string `json:"assets,omitempty"`
	// Psiphon is the state of the node's Psiphon tunnels.
	Psiphon []psiphon.Status `json:"psiphon,omitempty"`
	// Cores are the optional VPN programs and their state.
	Cores *Cores `json:"cores,omitempty"`
}

// Cores is the state of a node's VPN cores. WireGuard is built into the
// node; OpenVPN is installed on the server only when asked.
type Cores struct {
	WireGuard WireGuardCore  `json:"wireguard"`
	OpenVPN   ovpn.Status    `json:"openvpn"`
	SingBox   singbox.Status `json:"singbox"`
}

// WireGuardCore is the state of the node's built-in WireGuard.
type WireGuardCore struct {
	BuiltIn bool     `json:"builtIn"`
	Running []string `json:"running,omitempty"`
}

// ProbeRequest is the body of POST /v1/probe: test an outbound from the
// node, or a Psiphon tunnel to a country.
type ProbeRequest struct {
	Outbound json.RawMessage `json:"outbound,omitempty"`
	// Psiphon tests a tunnel to this country ("" with PsiphonAny for any).
	Psiphon    string `json:"psiphon,omitempty"`
	PsiphonAny bool   `json:"psiphonAny,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}

// ACMERequest is the body of POST /v1/acme: answer an ACME HTTP-01
// challenge on the node's port 80 (an empty KeyAuth stops answering it).
type ACMERequest struct {
	Token   string `json:"token"`
	KeyAuth string `json:"keyAuth"`
}

// WarpRequest is the body of POST /v1/warp: register a WARP device from the
// node's network.
type WarpRequest struct {
	License string `json:"license,omitempty"`
}

// ApplyRequest is the body of POST /v1/apply.
type ApplyRequest struct {
	State engine.State `json:"state"`
	// Hash identifies the state; the node reports it back in Status.
	Hash string `json:"hash"`
}

// RestartRequest is the body of POST /v1/restart.
type RestartRequest struct {
	// What is "xray" (restart Xray with the current state) or "service"
	// (exit, for systemd to start the node again).
	What string `json:"what"`
}

// ApplyResponse is the answer to POST /v1/apply.
type ApplyResponse struct {
	engine.Result
	Hash string `json:"hash"`
}

// TrafficRequest is the body of POST /v1/traffic. Ack is the newest batch
// the panel has saved from this node's traffic log, AckEpoch names that log;
// the node forgets every batch up to Ack and returns what came since.
type TrafficRequest struct {
	Ack      uint64 `json:"ack"`
	AckEpoch string `json:"ackEpoch,omitempty"`
	// Limits updates the limits the node enforces on its own.
	Limits *LimitsUpdate `json:"limits,omitempty"`
}

// TrafficBatch is traffic counted between two reports. A batch never
// changes: the panel saves each number once, so a batch sent twice is
// counted once.
type TrafficBatch struct {
	N     uint64                   `json:"n"`
	Users map[int64]engine.Traffic `json:"users"`
}

// TrafficResponse is the traffic the panel has not saved yet.
type TrafficResponse struct {
	// Batch and Users are for panels before batches: the newest batch
	// number and the sum of all unsaved batches.
	Batch  uint64                   `json:"batch"`
	Users  map[int64]engine.Traffic `json:"users"`
	Online map[int64][]string       `json:"online"`
	// Epoch names the node's traffic log; it changes when the log starts
	// again, for example on a reinstalled node.
	Epoch   string         `json:"epoch,omitempty"`
	Batches []TrafficBatch `json:"batches,omitempty"`
	// LimitsVersion is the version of the limits the node now enforces;
	// 0 means it has none.
	LimitsVersion uint64 `json:"limitsVersion,omitempty"`
	// Guard counts what the node refused since the last report.
	Guard *GuardReport `json:"guard,omitempty"`
}

// UserLimit is what the node enforces for one user, on top of the users
// list. Zero values mean no limit.
type UserLimit struct {
	// SpeedUp and SpeedDown are bytes per second for all of the user's
	// connections on this node together.
	SpeedUp   int64 `json:"su,omitempty"`
	SpeedDown int64 `json:"sd,omitempty"`
	// IPs is how many addresses may connect at once, across all nodes.
	IPs int `json:"ips,omitempty"`
	// RemoteIPs are addresses the user is connected from on other nodes.
	RemoteIPs []string `json:"rips,omitempty"`
	// Quota is how many more bytes the user may move through this node,
	// counted from the traffic after the acknowledged batch. Nil means no
	// limit.
	Quota *int64 `json:"q,omitempty"`
	// Expire is when the user's time ends, in Unix seconds; 0 means never.
	Expire int64 `json:"e,omitempty"`
}

// LimitsUpdate changes the node's limits. Full replaces them all; otherwise
// it applies to version Base and is ignored by a node holding another one,
// which then reports its version so the panel sends everything.
type LimitsUpdate struct {
	Version uint64 `json:"v"`
	Base    uint64 `json:"base,omitempty"`
	Full    bool   `json:"full,omitempty"`
	// Exact stops splice for users with a traffic limit, so their traffic
	// is counted as it moves; spliced traffic is counted only when the
	// connection closes.
	Exact  bool                `json:"exact,omitempty"`
	Users  map[int64]UserLimit `json:"users,omitempty"`
	Remove []int64             `json:"remove,omitempty"`
}

// GuardReport counts the connections a node refused per user.
type GuardReport struct {
	// IPRejected counts connections refused for coming from one address
	// too many.
	IPRejected map[int64]int `json:"ipRejected,omitempty"`
	// Cut lists users the node cut off on its own: out of traffic or time.
	Cut []int64 `json:"cut,omitempty"`
}

// Error is the body of an error answer.
type Error struct {
	Error string `json:"error"`
}
