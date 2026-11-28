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

// TrafficRequest is the body of POST /v1/traffic. Ack is the last batch the
// panel has saved; the node forgets it and returns what came since.
type TrafficRequest struct {
	Ack uint64 `json:"ack"`
}

// TrafficResponse is a batch of traffic the panel has not saved yet. It is
// sent again, with newer traffic added, until the panel acknowledges it.
type TrafficResponse struct {
	Batch  uint64                   `json:"batch"`
	Users  map[int64]engine.Traffic `json:"users"`
	Online map[int64][]string       `json:"online"`
}

// Error is the body of an error answer.
type Error struct {
	Error string `json:"error"`
}
