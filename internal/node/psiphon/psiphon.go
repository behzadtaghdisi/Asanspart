// Package psiphon runs Psiphon tunnels on a node, one per exit country, each
// as a local SOCKS proxy that an Xray outbound points at. It uses Psiphon's
// own client program (psiphon-tunnel-core), downloaded once from Psiphon's
// published binaries, and keeps every tunnel running: a tunnel that stops is
// started again.
package psiphon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Countries are the exit countries Psiphon offers.
var Countries = []string{"AT", "AU", "BE", "BG", "CA", "CH", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "HR", "HU",
	"IE", "IN", "IT", "JP", "LV", "NL", "NO", "PL", "PT", "RO", "RS", "SE", "SG", "SK", "US"}

// BasePort is the first local port tunnels listen on; each country has its
// own port after it, and "any country" uses BasePort itself.
const BasePort = 41000

// Port returns the local SOCKS port of a country's tunnel; "" means any.
func Port(country string) int {
	for i, c := range Countries {
		if c == country {
			return BasePort + 1 + i
		}
	}
	return BasePort
}

// BinaryURL is where the Psiphon client is downloaded from. Psiphon
// publishes it for Linux on x86-64 only; on other machines put a build of
// psiphon-tunnel-core at the binary path yourself.
var BinaryURL = "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/master/linux/psiphon-tunnel-core-x86_64"

// Spec is a tunnel the panel wants.
type Spec struct {
	Country string `json:"country"`
	Port    int    `json:"port"`
}

// Status is how a tunnel is doing.
type Status struct {
	Country string    `json:"country"`
	Port    int       `json:"port"`
	State   string    `json:"state"` // downloading, connecting, connected, failed, unsupported
	Since   time.Time `json:"since"`
	Error   string    `json:"error,omitempty"`
}

// Manager runs the tunnels.
type Manager struct {
	dir string
	log *slog.Logger

	mu     sync.Mutex
	tunnel map[string]*tunnel // by country ("" is any)
	dlMu   sync.Mutex
}

type tunnel struct {
	spec   Spec
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	status Status
}

// New returns a manager keeping its files under dir.
func New(dir string, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{dir: dir, log: log, tunnel: map[string]*tunnel{}}
}

// Binary is where the Psiphon client is kept.
func (m *Manager) Binary() string { return filepath.Join(m.dir, "bin", "psiphon-tunnel-core") }

// Sync starts the tunnels in specs and stops the others.
func (m *Manager) Sync(specs []Spec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]Spec{}
	for _, s := range specs {
		want[s.Country] = s
	}
	for c, t := range m.tunnel {
		if s, ok := want[c]; !ok || s.Port != t.spec.Port {
			t.stop()
			delete(m.tunnel, c)
		}
	}
	for c, s := range want {
		if _, ok := m.tunnel[c]; !ok {
			m.tunnel[c] = m.start(s, 0)
		}
	}
}

// Close stops every tunnel.
func (m *Manager) Close() { m.Sync(nil) }

// Status returns the state of every tunnel.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.tunnel))
	for _, t := range m.tunnel {
		t.mu.Lock()
		out = append(out, t.status)
		t.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Country < out[j].Country })
	return out
}

func (t *tunnel) set(state, errText string) {
	t.mu.Lock()
	if t.status.State != state {
		t.status.Since = time.Now()
	}
	t.status.State, t.status.Error = state, errText
	t.mu.Unlock()
}

func (t *tunnel) stop() {
	t.cancel()
	<-t.done
}

// start runs a tunnel until stopped, starting it again when it ends. With a
// timeout it runs once and gives up after that long without a connection.
func (m *Manager) start(s Spec, timeout time.Duration) *tunnel {
	ctx, cancel := context.WithCancel(context.Background())
	t := &tunnel{spec: s, cancel: cancel, done: make(chan struct{}), status: Status{Country: s.Country, Port: s.Port, State: "connecting", Since: time.Now()}}
	go func() {
		defer close(t.done)
		wait := 5 * time.Second
		for {
			began := time.Now()
			err := m.run(ctx, t, timeout)
			if ctx.Err() != nil {
				return
			}
			msg := "the tunnel stopped"
			if err != nil {
				msg = err.Error()
			}
			t.mu.Lock()
			unsupported := t.status.State == "unsupported"
			t.mu.Unlock()
			if !unsupported {
				t.set("failed", msg)
			}
			m.log.Warn("psiphon tunnel stopped", "country", s.Country, "error", msg)
			if timeout > 0 {
				return
			}
			if time.Since(began) > 5*time.Minute { // it had worked
				wait = 5 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(wait*2, 2*time.Minute)
		}
	}()
	return t
}

// psiphonConfig is the client configuration. The propagation channel and
// sponsor are Psiphon's public test values, as used by open-source clients.
func psiphonConfig(dir, country string, port int, timeout time.Duration) map[string]any {
	c := map[string]any{
		"LocalSocksProxyPort":                port,
		"DisableLocalHTTPProxy":              true,
		"PropagationChannelId":               "FFFFFFFFFFFFFFFF",
		"SponsorId":                          "FFFFFFFFFFFFFFFF",
		"RemoteServerListDownloadFilename":   "remote_server_list",
		"RemoteServerListSignaturePublicKey": remoteListKey,
		"RemoteServerListUrl":                "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed",
		"ClientPlatform":                     "Linux_asanspart",
		"NetworkID":                          "asanspart",
		"DataRootDirectory":                  dir,
		"UseIndistinguishableTLS":            true,
	}
	if country != "" {
		c["EgressRegion"] = country
	}
	if timeout > 0 {
		c["EstablishTunnelTimeoutSeconds"] = int(timeout / time.Second)
	}
	return c
}

const remoteListKey = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="

// notice is a line of the client's output.
type notice struct {
	Type string         `json:"noticeType"`
	Data map[string]any `json:"data"`
}

// command starts Psiphon behind everything else on the server. While it looks
// for a server it tries many at once, which took every core and made the
// panel and all other inbounds slow; now it gets half of them at most, and
// only the time nothing else needs.
func command(ctx context.Context, bin string, args ...string) *exec.Cmd {
	if nice, err := exec.LookPath("nice"); err == nil && runtime.GOOS == "linux" {
		args = append([]string{"-n", "10", bin}, args...)
		bin = nice // it becomes Psiphon, so the process stays the same
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "GOMAXPROCS="+strconv.Itoa(max(1, runtime.NumCPU()/2)))
	return cmd
}

func (m *Manager) run(ctx context.Context, t *tunnel, timeout time.Duration) error {
	bin, err := m.ensureBinary(ctx, t)
	if err != nil {
		return err
	}
	name := t.spec.Country
	if name == "" {
		name = "ANY"
	}
	dir := filepath.Join(m.dir, "psiphon", fmt.Sprintf("%s-%d", name, t.spec.Port))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cfg, _ := json.Marshal(psiphonConfig(dir, t.spec.Country, t.spec.Port, timeout))
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		return err
	}
	t.set("connecting", "")
	cmd := command(ctx, bin, "-config", cfgPath, "-dataRootDirectory", dir)
	cmd.Dir = dir
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start psiphon: %w", err)
	}
	m.log.Info("psiphon tunnel starting", "country", t.spec.Country, "port", t.spec.Port)
	last := ""
	sc := bufio.NewScanner(stderr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var n notice
		if json.Unmarshal(sc.Bytes(), &n) != nil {
			continue
		}
		switch n.Type {
		case "Tunnels":
			if c, _ := n.Data["count"].(float64); c > 0 {
				t.set("connected", "")
			} else {
				t.set("connecting", "")
			}
		case "EstablishTunnelTimeout":
			last = "no Psiphon server answered in time"
		case "Error", "Alert":
			if msg, _ := n.Data["message"].(string); msg != "" {
				last = msg
			}
		}
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if last != "" {
		return errors.New(last)
	}
	return err
}

// ensureBinary downloads the Psiphon client the first time it is needed.
func (m *Manager) ensureBinary(ctx context.Context, t *tunnel) (string, error) {
	bin := m.Binary()
	if st, err := os.Stat(bin); err == nil && st.Size() > 0 {
		return bin, nil
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.set("unsupported", "")
		return "", fmt.Errorf("psiphon publishes its client for Linux x86-64 only; put a psiphon-tunnel-core build for %s/%s at %s",
			runtime.GOOS, runtime.GOARCH, bin)
	}
	m.dlMu.Lock()
	defer m.dlMu.Unlock()
	if st, err := os.Stat(bin); err == nil && st.Size() > 0 {
		return bin, nil
	}
	t.set("downloading", "")
	m.log.Info("downloading the psiphon client", "url", BinaryURL)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, BinaryURL, nil)
	if err != nil {
		return "", err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download psiphon: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download psiphon: %s", res.Status)
	}
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		return "", err
	}
	tmp := bin + ".download"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, io.LimitReader(res.Body, 200<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n < 1<<20 {
		os.Remove(tmp) //nolint:errcheck
		if err == nil {
			err = errors.New("the download is too small to be the client")
		}
		return "", fmt.Errorf("download psiphon: %w", err)
	}
	return bin, os.Rename(tmp, bin)
}

// Tunnel returns the local SOCKS port of a connected tunnel for a country,
// starting a temporary one when none runs. stop ends the temporary one; it
// does nothing for a tunnel the panel wants.
func (m *Manager) Tunnel(ctx context.Context, country string, wait time.Duration) (port int, stop func(), err error) {
	m.mu.Lock()
	t := m.tunnel[country]
	temp := false
	if t == nil {
		p, err := freePort()
		if err != nil {
			m.mu.Unlock()
			return 0, nil, err
		}
		t, temp = m.start(Spec{Country: country, Port: p}, wait), true
	}
	m.mu.Unlock()
	stop = func() {
		if temp {
			t.stop()
		}
	}
	deadline := time.Now().Add(wait)
	for {
		t.mu.Lock()
		st := t.status
		t.mu.Unlock()
		switch {
		case st.State == "connected":
			return t.spec.Port, stop, nil
		case st.State == "unsupported" || (temp && st.State == "failed"):
			stop()
			return 0, nil, errors.New(st.Error)
		case time.Now().After(deadline):
			stop()
			return 0, nil, errors.New("the tunnel did not connect in time")
		}
		select {
		case <-ctx.Done():
			stop()
			return 0, nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// Specs reads the Psiphon tunnels an Xray config needs: its outbounds marked
// by the panel as Psiphon.
func Specs(config []byte) []Spec {
	var root struct {
		Outbounds []struct {
			Asp      map[string]any `json:"_asp"`
			Disabled bool           `json:"_aspDisabled"`
			Settings struct {
				Servers []struct {
					Port int `json:"port"`
				} `json:"servers"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(config, &root) != nil {
		return nil
	}
	var out []Spec
	seen := map[string]bool{}
	for _, o := range root.Outbounds {
		if kind, _ := o.Asp["kind"].(string); kind != "psiphon" || o.Disabled {
			continue
		}
		country, _ := o.Asp["country"].(string)
		country = strings.ToUpper(country)
		if seen[country] {
			continue
		}
		seen[country] = true
		port := Port(country)
		if len(o.Settings.Servers) > 0 && o.Settings.Servers[0].Port > 0 {
			port = o.Settings.Servers[0].Port
		}
		out = append(out, Spec{Country: country, Port: port})
	}
	return out
}
