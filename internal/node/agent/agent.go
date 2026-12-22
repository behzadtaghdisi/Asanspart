// Package agent is the node service: an HTTPS API the panel calls to push the
// desired state and collect traffic, in front of the embedded Xray engine.
package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/certs"
	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/node/ovpn"
	"github.com/behzadtaghdisi/asanspart/internal/node/psiphon"
	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
	"github.com/behzadtaghdisi/asanspart/internal/snitest"
	"github.com/behzadtaghdisi/asanspart/internal/sysinfo"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// Files in the data directory.
const (
	certFile    = "node.crt"
	keyFile     = "node.key"
	secretFile  = "secret"
	stateFile   = "state.json"
	trafficFile = "traffic.json"
	limitsFile  = "limits.json"
)

// Config configures the node service.
type Config struct {
	// Listen is the API address, such as ":62050".
	Listen string
	// DataDir holds the certificate, secret, last state and unsaved traffic.
	DataDir string
	// PanelIPs, when set, are the only addresses allowed to call the API.
	PanelIPs []string
	Logger   *slog.Logger
	// ACMEAddr is where certificate challenges are answered; empty is ":80".
	ACMEAddr string
}

// Init creates the node's certificate and secret if they do not exist and
// returns the node key for a given API port.
func Init(dataDir string, port int) (nodeapi.Key, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nodeapi.Key{}, err
	}
	certPath := filepath.Join(dataDir, certFile)
	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := writeCert(dataDir); err != nil {
			return nodeapi.Key{}, err
		}
	}
	secretPath := filepath.Join(dataDir, secretFile)
	if _, err := os.Stat(secretPath); errors.Is(err, os.ErrNotExist) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nodeapi.Key{}, err
		}
		if err := os.WriteFile(secretPath, []byte(base64.RawURLEncoding.EncodeToString(b)), 0o600); err != nil {
			return nodeapi.Key{}, err
		}
	}
	return LoadKey(dataDir, port)
}

// LoadKey returns the node key of an initialized data directory.
func LoadKey(dataDir string, port int) (nodeapi.Key, error) {
	certPEM, err := os.ReadFile(filepath.Join(dataDir, certFile))
	if err != nil {
		return nodeapi.Key{}, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nodeapi.Key{}, errors.New("node.crt is not a PEM certificate")
	}
	secret, err := os.ReadFile(filepath.Join(dataDir, secretFile))
	if err != nil {
		return nodeapi.Key{}, err
	}
	sum := sha256.Sum256(block.Bytes)
	return nodeapi.Key{Port: port, CertSHA256: hex.EncodeToString(sum[:]), Secret: strings.TrimSpace(string(secret))}, nil
}

func writeCert(dataDir string) error {
	id, err := NewIdentity()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dataDir, keyFile), []byte(id.KeyPEM), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataDir, certFile), []byte(id.CertPEM), 0o644)
}

// Identity is a node's certificate, private key and secret. The node makes its
// own with Init; the panel makes one when a node is created there first.
type Identity struct {
	CertPEM string `json:"cert"`
	KeyPEM  string `json:"key"`
	Secret  string `json:"secret"`
}

// NewIdentity returns a new self-signed certificate valid for 30 years and a
// random secret.
func NewIdentity() (Identity, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "asanspart-node"},
		DNSNames:     []string{"asanspart-node"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return Identity{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return Identity{}, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return Identity{}, err
	}
	return Identity{
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		Secret:  base64.RawURLEncoding.EncodeToString(secret),
	}, nil
}

// Key returns the node key the panel stores for this identity.
func (id Identity) Key(port int) (nodeapi.Key, error) {
	block, _ := pem.Decode([]byte(id.CertPEM))
	if block == nil {
		return nodeapi.Key{}, errors.New("invalid certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return nodeapi.Key{Port: port, CertSHA256: hex.EncodeToString(sum[:]), Secret: id.Secret}, nil
}

// Setup writes an identity the panel made into a data directory, replacing
// any earlier one, and returns the node key.
func Setup(dataDir string, s nodeapi.Setup) (nodeapi.Key, error) {
	if _, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM)); err != nil {
		return nodeapi.Key{}, errors.New("the setup key holds an invalid certificate")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nodeapi.Key{}, err
	}
	files := []struct {
		name string
		data string
		mode os.FileMode
	}{{keyFile, s.KeyPEM, 0o600}, {certFile, s.CertPEM, 0o644}, {secretFile, s.Secret, 0o600}}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dataDir, f.name), []byte(f.data), f.mode); err != nil {
			return nodeapi.Key{}, err
		}
	}
	return LoadKey(dataDir, s.Port)
}

// Agent is a running node service.
type Agent struct {
	cfg     Config
	log     *slog.Logger
	engine  *engine.Engine
	secret  []byte
	allowed []netip.Prefix
	started time.Time

	mu        sync.Mutex
	stateHash string
	lastApply time.Time
	lastError string
	// Traffic is kept as a log of batches. epoch names the log, batch is
	// the newest batch number, batches are those the panel has not
	// acknowledged and pending is what came in after the newest.
	epoch   string
	batch   uint64
	batches []nodeapi.TrafficBatch
	pending map[int64]engine.Traffic

	assetMu    sync.Mutex
	assetCache map[string]assetHash

	// last is the state the panel last pushed; stopped is set when the panel
	// switched the node off.
	last    savedState
	stopped bool

	// guard enforces limits inside Xray; limits are those the panel sent.
	guard         *guard.Guard
	limits        map[int64]nodeapi.UserLimit
	limitsVersion uint64

	psiphon *psiphon.Manager
	vpn     *ovpn.Manager
	sb      *singbox.Manager

	// acme answers certificate challenges on port 80 while the panel
	// issues a certificate for this node's domain.
	acmeMu   sync.Mutex
	acme     *certs.Challenges
	acmeStop func() error
}

// stoppedHash is the state hash a switched-off node reports.
const stoppedHash = "stopped"

type savedTraffic struct {
	Epoch   string                   `json:"epoch,omitempty"`
	Batch   uint64                   `json:"batch"`
	Batches []nodeapi.TrafficBatch   `json:"batches,omitempty"`
	Pending map[int64]engine.Traffic `json:"pending"`
	// Sent is the unacknowledged report of nodes before batches.
	Sent map[int64]engine.Traffic `json:"sent,omitempty"`
}

type savedLimits struct {
	Version uint64                      `json:"version"`
	Exact   bool                        `json:"exact"`
	Users   map[int64]nodeapi.UserLimit `json:"users"`
}

type savedState struct {
	Hash    string       `json:"hash"`
	State   engine.State `json:"state"`
	Stopped bool         `json:"stopped,omitempty"`
}

// New loads the node's files and, if the panel pushed a state before, starts
// Xray with it, so users keep working while the panel is away.
func New(cfg Config) (*Agent, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	secret, err := os.ReadFile(filepath.Join(cfg.DataDir, secretFile))
	if err != nil {
		return nil, errors.New("the node is not initialized; run: asanspart node init")
	}
	a := &Agent{cfg: cfg, log: cfg.Logger, engine: engine.New(), secret: []byte(strings.TrimSpace(string(secret))),
		started: time.Now(), pending: map[int64]engine.Traffic{}, assetCache: map[string]assetHash{},
		guard: guard.New(), limits: map[int64]nodeapi.UserLimit{}, psiphon: psiphon.New(cfg.DataDir, cfg.Logger)}
	a.engine.SetGuard(a.guard)
	a.vpn = ovpn.New(cfg.DataDir, a.guard, cfg.Logger)
	a.vpn.Installed = a.engine.ResyncOpenVPN
	a.engine.SetOpenVPN(a.vpn)
	a.sb = singbox.New(cfg.DataDir, cfg.Logger)
	a.sb.Installed = a.reapply
	a.engine.SetSingBox(a.sb)
	// Xray looks up files such as geoip.dat by name in this folder.
	if err := os.MkdirAll(a.assetDir(), 0o755); err == nil {
		os.Setenv("XRAY_LOCATION_ASSET", a.assetDir()) //nolint:errcheck
	}
	for _, s := range cfg.PanelIPs {
		p, err := netip.ParsePrefix(s)
		if err == nil {
			a.allowed = append(a.allowed, p)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			a.allowed = append(a.allowed, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			continue
		}
		// A name: allow the addresses it has now. A panel behind a CDN
		// connects from its own address, so an IP is better.
		ips, err := net.LookupIP(s)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("invalid panel address " + s + ": use the panel server's IP")
		}
		for _, ip := range ips {
			addr, _ := netip.AddrFromSlice(ip)
			addr = addr.Unmap()
			a.allowed = append(a.allowed, netip.PrefixFrom(addr, addr.BitLen()))
		}
		cfg.Logger.Warn("panel address given as a name; using its current addresses", "name", s, "addresses", ips)
	}
	var st savedTraffic
	if readJSON(filepath.Join(cfg.DataDir, trafficFile), &st) == nil {
		a.epoch, a.batch, a.batches = st.Epoch, st.Batch, st.Batches
		if st.Pending != nil {
			a.pending = st.Pending
		}
		if len(st.Sent) > 0 {
			// Saved by a node before batches: the report it sent last.
			a.batches = append(a.batches, nodeapi.TrafficBatch{N: st.Batch, Users: st.Sent})
		}
	} else {
		// A node without saved traffic starts its report numbers at a random
		// point, so even a panel that does not know epochs never skips its
		// reports as already counted.
		var b [4]byte
		rand.Read(b[:]) //nolint:errcheck
		a.batch = uint64(binary.BigEndian.Uint32(b[:])) << 16
	}
	if a.epoch == "" {
		var b [8]byte
		rand.Read(b[:]) //nolint:errcheck
		a.epoch = hex.EncodeToString(b[:])
	}
	var lim savedLimits
	if readJSON(filepath.Join(cfg.DataDir, limitsFile), &lim) == nil && lim.Users != nil {
		a.limits, a.limitsVersion = lim.Users, lim.Version
		a.guard.SetExact(lim.Exact)
		a.guard.SetLimits(guardLimits(a.limits))
	}
	var saved savedState
	if readJSON(filepath.Join(cfg.DataDir, stateFile), &saved) == nil {
		a.last, a.stopped = saved, saved.Stopped
	}
	if a.stopped {
		a.stateHash = stoppedHash
		a.log.Info("the panel switched this node off; Xray stays stopped")
	} else if len(saved.State.Config) > 0 {
		a.psiphon.Sync(psiphon.Specs(saved.State.Config))
		if _, err := a.engine.Apply(context.Background(), saved.State); err != nil {
			a.lastError = "restoring the last state: " + err.Error()
			a.log.Error("restore last state", "error", err)
		} else {
			a.stateHash = saved.Hash
		}
	}
	return a, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSONFile writes atomically, so a crash never leaves half a file.
func writeJSONFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Handler returns the API handler.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", a.status)
	mux.HandleFunc("POST /v1/apply", a.apply)
	mux.HandleFunc("POST /v1/traffic", a.traffic)
	mux.HandleFunc("POST /v1/stop", a.stop)
	mux.HandleFunc("POST /v1/restart", a.restart)
	mux.HandleFunc("POST /v1/probe", a.probe)
	mux.HandleFunc("POST /v1/sni", a.sni)
	mux.HandleFunc("POST /v1/warp", a.warp)
	mux.HandleFunc("POST /v1/cores/openvpn/{action}", a.openVPNCore)
	mux.HandleFunc("POST /v1/cores/singbox/{action}", a.singBoxCore)
	mux.HandleFunc("PUT /v1/program", a.putProgram)
	mux.HandleFunc("POST /v1/acme", a.acmeChallenge)
	mux.HandleFunc("PUT /v1/assets/{name}", a.putAsset)
	mux.HandleFunc("DELETE /v1/assets/{name}", a.deleteAsset)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.allowedIP(r.RemoteAddr) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			a.log.Warn("panel call refused: its address is not in the node's panel addresses", "address", host)
			writeJSON(w, http.StatusForbidden, nodeapi.Error{Error: "address not allowed: the panel connected from " + host +
				", which is not one of the node's panel addresses; give the node's IPv4 address in the panel, or reinstall the node with --panel-ip including " + host})
			return
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), a.secret) != 1 {
			writeJSON(w, http.StatusUnauthorized, nodeapi.Error{Error: "wrong node secret"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *Agent) allowedIP(remote string) bool {
	if len(a.allowed) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, p := range a.allowed {
		if p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func (a *Agent) status(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	a.mu.Lock()
	st := nodeapi.Status{Version: buildinfo.Version, XrayVersion: engine.Version(), Running: a.engine.Running(),
		StateHash: a.stateHash, StartedAt: a.started, LastApplyAt: a.lastApply, LastError: a.lastError, Stopped: a.stopped,
		CPUs: runtime.NumCPU(), Goroutines: runtime.NumGoroutine(), MemoryBytes: mem.Sys}
	a.mu.Unlock()
	info := sysinfo.Default.Read()
	st.System = &info
	st.Assets = a.assetHashes()
	st.Psiphon = a.psiphon.Status()
	sb := a.sb.Status()
	if sb.Error == "" {
		sb.Error = a.engine.SingBoxError()
	}
	st.Cores = &nodeapi.Cores{WireGuard: nodeapi.WireGuardCore{BuiltIn: true, Running: a.engine.WireGuardTags()},
		OpenVPN: a.vpn.Status(), SingBox: sb}
	writeJSON(w, http.StatusOK, st)
}

func (a *Agent) apply(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.ApplyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body: " + err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Psiphon tunnels start first: Xray's outbounds point at them.
	a.psiphon.Sync(psiphon.Specs(req.State.Config))
	res, err := a.engine.Apply(r.Context(), req.State)
	a.lastApply = time.Now()
	if err != nil {
		a.lastError = err.Error()
		a.log.Error("apply", "error", err)
		writeJSON(w, http.StatusUnprocessableEntity, nodeapi.Error{Error: err.Error()})
		return
	}
	a.lastError, a.stateHash, a.stopped = "", req.Hash, false
	a.last = savedState{Hash: req.Hash, State: req.State}
	if err := writeJSONFile(filepath.Join(a.cfg.DataDir, stateFile), a.last); err != nil {
		a.log.Error("save state", "error", err)
	}
	if res.Restarted {
		a.log.Info("xray started", "hash", req.Hash)
	}
	writeJSON(w, http.StatusOK, nodeapi.ApplyResponse{Result: res, Hash: req.Hash})
}

// stop shuts Xray down and keeps it down, even across restarts, until the
// panel pushes a state again.
func (a *Agent) stop(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.collect()
	a.save()
	if err := a.engine.Close(); err != nil {
		a.log.Warn("stop xray", "error", err)
	}
	a.engine.Invalidate()
	a.psiphon.Close()
	a.stopped, a.stateHash = true, stoppedHash
	a.last.Stopped = true
	if err := writeJSONFile(filepath.Join(a.cfg.DataDir, stateFile), a.last); err != nil {
		a.log.Error("save state", "error", err)
	}
	a.log.Info("stopped by the panel")
	writeJSON(w, http.StatusOK, map[string]string{})
}

// restart restarts Xray with the current state, or the whole node service.
func (a *Agent) restart(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.RestartRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body"})
		return
	}
	switch req.What {
	case "xray":
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.stopped || len(a.last.State.Config) == 0 {
			writeJSON(w, http.StatusConflict, nodeapi.Error{Error: "Xray has no state to run"})
			return
		}
		a.engine.Invalidate()
		if _, err := a.engine.Apply(r.Context(), a.last.State); err != nil {
			a.lastError = err.Error()
			writeJSON(w, http.StatusUnprocessableEntity, nodeapi.Error{Error: err.Error()})
			return
		}
		a.lastError = ""
		a.log.Info("xray restarted by the panel")
		writeJSON(w, http.StatusOK, map[string]string{})
	case "service":
		a.mu.Lock()
		a.collect()
		a.save()
		a.mu.Unlock()
		a.log.Info("restarting the node service at the panel's request")
		writeJSON(w, http.StatusOK, map[string]string{})
		go func() {
			time.Sleep(300 * time.Millisecond)
			os.Exit(0) // systemd starts the service again (Restart=always)
		}()
	case "update":
		// The installer's root-owned updater (asanspart-update.path) watches
		// this file and installs the newest version, then restarts us.
		const dir = "/var/lib/asanspart-update"
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			writeJSON(w, http.StatusConflict, nodeapi.Error{Error: "the updater is not installed on this server; run the installer's update once"})
			return
		}
		if err := os.WriteFile(dir+"/request", []byte("node\n"), 0o600); err != nil {
			writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
			return
		}
		a.mu.Lock()
		a.collect()
		a.save()
		a.mu.Unlock()
		a.log.Info("update requested by the panel")
		writeJSON(w, http.StatusOK, map[string]string{})
	default:
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "restart xray or service, or update"})
	}
}

// collect moves the engine's new traffic into pending. save writes it to
// disk, so it survives a restart of the node.
func (a *Agent) collect() {
	merge(a.pending, a.engine.TakeTraffic())
}

func merge(dst, src map[int64]engine.Traffic) {
	for id, t := range src {
		u := dst[id]
		u.Up += t.Up
		u.Down += t.Down
		dst[id] = u
	}
}

func (a *Agent) save() {
	if err := writeJSONFile(filepath.Join(a.cfg.DataDir, trafficFile), savedTraffic{Epoch: a.epoch, Batch: a.batch,
		Batches: a.batches, Pending: a.pending}); err != nil {
		a.log.Error("save traffic", "error", err)
	}
}

// maxBatches bounds the log while the panel cannot save. Batches older than
// the last request were never saved (the panel acknowledges all it saved in
// its next request, and it calls one node at a time), so merging them is safe.
const maxBatches = 20

func (a *Agent) traffic(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.TrafficRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body: " + err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// The panel saves batches and their numbers together. Every batch up to
	// the acknowledged number is counted; the rest go again. An ack from
	// another log (a reinstalled node) acknowledges nothing here. A panel
	// before epochs sends none.
	if req.AckEpoch == "" || req.AckEpoch == a.epoch {
		kept := a.batches[:0]
		for _, b := range a.batches {
			if b.N > req.Ack {
				kept = append(kept, b)
			}
		}
		a.batches = kept
	}
	if len(a.batches) > maxBatches {
		merged := nodeapi.TrafficBatch{Users: map[int64]engine.Traffic{}}
		for _, b := range a.batches {
			merge(merged.Users, b.Users)
			merged.N = b.N
		}
		a.batches = []nodeapi.TrafficBatch{merged}
	}
	a.collect()
	if len(a.pending) > 0 {
		a.batch++
		a.batches = append(a.batches, nodeapi.TrafficBatch{N: a.batch, Users: a.pending})
		a.pending = map[int64]engine.Traffic{}
	}
	if req.Limits != nil {
		a.applyLimits(req.Limits)
	}
	a.enforce()
	a.save()

	res := nodeapi.TrafficResponse{Batch: a.batch, Users: map[int64]engine.Traffic{}, Online: a.engine.Online(),
		Epoch: a.epoch, Batches: append([]nodeapi.TrafficBatch{}, a.batches...), LimitsVersion: a.limitsVersion}
	for _, b := range a.batches {
		merge(res.Users, b.Users)
	}
	if rejected, cut := a.guard.Report(); len(rejected) > 0 || len(cut) > 0 {
		g := &nodeapi.GuardReport{IPRejected: map[int64]int{}}
		for email, n := range rejected {
			if id, ok := xrayconf.ParseEmail(email); ok {
				g.IPRejected[id] = n
			}
		}
		for _, email := range cut {
			if id, ok := xrayconf.ParseEmail(email); ok {
				g.Cut = append(g.Cut, id)
			}
		}
		res.Guard = g
	}
	writeJSON(w, http.StatusOK, res)
}

// applyLimits takes the limits the panel sent. An update made for another
// version than the node holds is ignored; the node's version in the answer
// makes the panel send them all.
func (a *Agent) applyLimits(u *nodeapi.LimitsUpdate) {
	if !u.Full && u.Base != a.limitsVersion {
		return
	}
	a.guard.SetExact(u.Exact)
	if u.Full {
		a.limits = map[int64]nodeapi.UserLimit{}
		for id, l := range u.Users {
			a.limits[id] = l
		}
		a.guard.SetLimits(guardLimits(a.limits))
	} else {
		set := map[string]guard.Limit{}
		for id, l := range u.Users {
			a.limits[id] = l
			set[xrayconf.Email(id)] = guardLimit(l)
		}
		var remove []string
		for _, id := range u.Remove {
			delete(a.limits, id)
			remove = append(remove, xrayconf.Email(id))
		}
		a.guard.UpdateLimits(set, remove)
	}
	a.limitsVersion = u.Version
	if len(u.Users) > 0 || len(u.Remove) > 0 || u.Full {
		if err := writeJSONFile(filepath.Join(a.cfg.DataDir, limitsFile), savedLimits{Version: a.limitsVersion,
			Exact: u.Exact, Users: a.limits}); err != nil {
			a.log.Error("save limits", "error", err)
		}
	}
}

func guardLimits(m map[int64]nodeapi.UserLimit) map[string]guard.Limit {
	out := make(map[string]guard.Limit, len(m))
	for id, l := range m {
		out[xrayconf.Email(id)] = guardLimit(l)
	}
	return out
}

func guardLimit(l nodeapi.UserLimit) guard.Limit {
	g := guard.Limit{SpeedUp: l.SpeedUp, SpeedDown: l.SpeedDown, IPs: l.IPs, RemoteIPs: l.RemoteIPs, Quota: l.Quota}
	if l.Expire > 0 {
		g.Expire = time.Unix(l.Expire, 0)
	}
	return g
}

// unsaved returns the traffic of a user the panel has not acknowledged:
// what quotas are counted against.
func (a *Agent) unsaved(id int64) int64 {
	var n int64
	for _, b := range a.batches {
		t := b.Users[id]
		n += t.Up + t.Down
	}
	t := a.pending[id]
	return n + t.Up + t.Down
}

// enforce cuts off users out of time or traffic. The caller holds a.mu and
// has collected the engine's traffic.
func (a *Agent) enforce() {
	if len(a.limits) == 0 {
		return
	}
	a.guard.Enforce(func(email string) int64 {
		id, ok := xrayconf.ParseEmail(email)
		if !ok {
			return 0
		}
		return a.unsaved(id)
	})
}

// sni tests server names for REALITY from this node, and looks for names
// hosted next to it.
func (a *Agent) sni(w http.ResponseWriter, r *http.Request) {
	var req snitest.Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	ip := ""
	for _, x := range sysinfo.PublicIPs(ctx) {
		if addr, err := netip.ParseAddr(x); err == nil && addr.Is4() {
			ip = x
			break
		}
	}
	rep, err := snitest.Run(ctx, req, ip)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// probe tests an outbound, or a Psiphon tunnel, from this node's network.
func (a *Agent) probe(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.ProbeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body"})
		return
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 100*time.Second {
		timeout = 20 * time.Second
	}
	if req.Psiphon != "" || req.PsiphonAny {
		country := strings.ToUpper(req.Psiphon)
		if req.PsiphonAny {
			country = ""
		}
		port, stop, err := a.psiphon.Tunnel(r.Context(), country, timeout)
		if err != nil {
			writeJSON(w, http.StatusOK, probe.Result{Error: err.Error()})
			return
		}
		defer stop()
		req.Outbound = json.RawMessage(fmt.Sprintf(`{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, port))
		timeout = 20 * time.Second
	}
	writeJSON(w, http.StatusOK, probe.Outbound(r.Context(), req.Outbound, timeout))
}

// acmeChallenge answers, or stops answering, an ACME HTTP-01 challenge.
// Port 80 is opened for the first answer and closed after the last.
func (a *Agent) acmeChallenge(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.ACMERequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil || req.Token == "" {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body"})
		return
	}
	a.acmeMu.Lock()
	defer a.acmeMu.Unlock()
	if a.acme == nil {
		a.acme = certs.NewChallenges()
	}
	if req.KeyAuth != "" && a.acmeStop == nil {
		addr := a.cfg.ACMEAddr
		if addr == "" {
			addr = ":80"
		}
		start, stop := certs.Port80(addr, a.acme)
		if err := start(); err != nil {
			writeJSON(w, http.StatusConflict, nodeapi.Error{Error: err.Error()})
			return
		}
		a.acmeStop = stop
	}
	a.acme.Set(req.Token, req.KeyAuth)
	if a.acme.Len() == 0 && a.acmeStop != nil {
		a.acmeStop() //nolint:errcheck
		a.acmeStop = nil
	}
	writeJSON(w, http.StatusOK, map[string]string{})
}

// warp registers a WARP device from this node's network, for panels that
// cannot reach Cloudflare themselves.
// openVPNCore installs or removes OpenVPN on this server. Both run in the
// background; the status reports how they went.
func (a *Agent) openVPNCore(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.PathValue("action") {
	case "install":
		err = a.vpn.Install()
	case "uninstall":
		err = a.vpn.Uninstall()
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, a.vpn.Status())
}

func (a *Agent) warp(w http.ResponseWriter, r *http.Request) {
	var req nodeapi.WarpRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid body"})
		return
	}
	acc, err := warp.Register(r.Context(), nil, req.License)
	if err != nil && acc == nil {
		writeJSON(w, http.StatusBadGateway, nodeapi.Error{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, acc)
}

// Run serves the API over TLS until ctx ends, saving traffic periodically.
func (a *Agent) Run(ctx context.Context) error {
	cert, err := tls.LoadX509KeyPair(filepath.Join(a.cfg.DataDir, certFile), filepath.Join(a.cfg.DataDir, keyFile))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	return a.Serve(ctx, tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
}

// Serve serves the API on a listener until ctx ends.
func (a *Agent) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute}
	go func() {
		// Every 2 seconds the node checks quotas against fresh counters;
		// every 10 it also writes the counts to disk.
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for n := 1; ; n++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.mu.Lock()
				a.collect()
				a.enforce()
				if n%5 == 0 {
					a.save()
				}
				a.mu.Unlock()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut) //nolint:errcheck
	}()
	a.log.Info("node listening", "addr", ln.Addr().String(), "xray", engine.Version())
	err := srv.Serve(ln)
	a.mu.Lock()
	a.collect()
	a.save()
	a.mu.Unlock()
	a.engine.Close() //nolint:errcheck
	a.psiphon.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// reapply runs the last state again from scratch, after sing-box was
// installed, so the inbounds that need it start.
func (a *Agent) reapply() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || len(a.last.State.Config) == 0 {
		return
	}
	a.engine.Invalidate()
	if _, err := a.engine.Apply(context.Background(), a.last.State); err != nil {
		a.lastError = err.Error()
		a.log.Error("apply after installing sing-box", "error", err)
	}
}

// singBoxCore installs or removes sing-box. "install" takes {"version"}
// (empty: the newest) and downloads it; "upload" takes a release archive
// (.tar.gz) or the program as the body, for servers without GitHub.
func (a *Agent) singBoxCore(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.PathValue("action") {
	case "install":
		var req struct {
			Version string `json:"version"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) //nolint:errcheck
		err = a.sb.Install(req.Version, nil)
	case "upload":
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Minute)) //nolint:errcheck
		var body []byte
		body, err = io.ReadAll(io.LimitReader(r.Body, 200<<20))
		if err == nil {
			err = a.sb.Install("", body)
		}
	case "uninstall":
		err = a.sb.Uninstall()
		if err == nil {
			go a.reapply() // its inbounds stop; WireGuard goes back to the built-in one
		}
	default:
		writeJSON(w, http.StatusNotFound, nodeapi.Error{Error: "unknown action"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, nodeapi.Error{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, a.sb.Status())
}

// putProgram takes a new version of this program from the panel (for nodes
// that cannot download it) and has the installer's updater install it.
func (a *Agent) putProgram(w http.ResponseWriter, r *http.Request) {
	const dir = "/var/lib/asanspart-update"
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		writeJSON(w, http.StatusConflict, nodeapi.Error{Error: "the updater is not installed on this server; run the installer's update once"})
		return
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(20 * time.Minute)) //nolint:errcheck
	body, err := io.ReadAll(io.LimitReader(r.Body, 300<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "reading the program: " + err.Error()})
		return
	}
	sum := sha256.Sum256(body)
	if want := r.Header.Get("X-Content-Sha256"); want != "" && !strings.EqualFold(want, hex.EncodeToString(sum[:])) {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "the program arrived damaged (checksum differs); try again"})
		return
	}
	if !bytes.HasPrefix(body, []byte("\x7fELF")) {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "not a Linux program"})
		return
	}
	tmp := filepath.Join(dir, "asanspart.new.tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, "asanspart.new")); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	a.mu.Lock()
	a.collect()
	a.save()
	a.mu.Unlock()
	if err := os.WriteFile(filepath.Join(dir, "request"), []byte("node file\n"), 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	a.log.Info("update from the panel's program requested")
	writeJSON(w, http.StatusOK, map[string]string{})
}
