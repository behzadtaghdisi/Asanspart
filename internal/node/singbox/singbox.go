// Package singbox runs sing-box on a node, for inbounds Xray does not have
// (Hysteria2, TUIC, AnyTLS, NaiveProxy) and for WireGuard on sing-box's own
// WireGuard. sing-box is installed on a node only when asked, like OpenVPN:
// its release is downloaded from GitHub by the node, or uploaded through the
// panel for servers that cannot reach GitHub.
//
// sing-box only speaks the protocols. Every user's connections go on to the
// node's Xray over a local VLESS inbound with the user's own UUID (see
// BuildConfig), so traffic counting, limits, routing rules, balancers and
// outbounds such as WARP and Psiphon work exactly as for Xray's inbounds.
package singbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultVersion is installed when the newest release cannot be looked up.
const DefaultVersion = "1.14.8"

// Status is the state of sing-box on the node.
type Status struct {
	Installed  bool   `json:"installed"`
	Installing bool   `json:"installing,omitempty"`
	Removing   bool   `json:"removing,omitempty"`
	Version    string `json:"version,omitempty"`
	Running    bool   `json:"running,omitempty"`
	// Inbounds are the tags sing-box serves.
	Inbounds []string `json:"inbounds,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// Manager installs and runs the node's sing-box.
type Manager struct {
	dir string // <data dir>/singbox
	log *slog.Logger
	// Installed is called after an install, so the node can start the
	// inbounds that need sing-box.
	Installed func()
	// HTTP downloads releases; tests replace it.
	HTTP *http.Client

	mu      sync.Mutex
	busy    string
	lastErr string
	version string
	// The running process: its config's hash and how to stop it.
	hash    string
	tags    []string
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
}

// New returns a manager keeping its files in dataDir/singbox.
func New(dataDir string, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{dir: filepath.Join(dataDir, "singbox"), log: log, HTTP: &http.Client{Timeout: 10 * time.Minute}}
}

func (m *Manager) binary() string { return filepath.Join(m.dir, "sing-box") }

// Ready reports whether sing-box is installed and not being changed.
func (m *Manager) Ready() bool {
	m.mu.Lock()
	busy := m.busy
	m.mu.Unlock()
	if busy != "" {
		return false
	}
	st, err := os.Stat(m.binary())
	return err == nil && st.Mode().IsRegular()
}

var versionRe = regexp.MustCompile(`sing-box version ([0-9][0-9A-Za-z.+-]*)`)

// binaryVersion runs "sing-box version".
func binaryVersion(bin string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sing-box does not run on this server: %v %s", err, tail(out))
	}
	m := versionRe.FindSubmatch(out)
	if m == nil {
		return "", errors.New("not a sing-box program")
	}
	return string(m[1]), nil
}

// Status reports what is installed and running.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Installing: m.busy == "installing", Removing: m.busy == "removing", Error: m.lastErr,
		Running: m.running, Inbounds: append([]string(nil), m.tags...)}
	if _, err := os.Stat(m.binary()); err == nil {
		st.Installed = true
		if m.version == "" {
			m.version, _ = binaryVersion(m.binary())
		}
		st.Version = m.version
	}
	return st
}

// LatestVersion asks GitHub for the newest sing-box release, such as
// "1.13.4".
func LatestVersion(ctx context.Context, hc *http.Client) (string, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/SagerNet/sing-box/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered %s", res.Status)
	}
	var v struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&v); err != nil {
		return "", err
	}
	ver := strings.TrimPrefix(v.Tag, "v")
	if !validVersion(ver) {
		return "", fmt.Errorf("unexpected release %q", v.Tag)
	}
	return ver, nil
}

var plainVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func validVersion(v string) bool { return plainVersion.MatchString(v) }

// ArchiveURL is where GitHub keeps a release for this server.
func ArchiveURL(version, arch string) string {
	if arch == "" {
		arch = runtime.GOARCH
	}
	return fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz", version, version, arch)
}

// Install installs sing-box in the background: from archive (a release's
// .tar.gz, or the program itself) when given, otherwise downloaded from
// GitHub (version "" is the newest).
func (m *Manager) Install(version string, archive []byte) error {
	if version != "" && !validVersion(strings.TrimPrefix(version, "v")) {
		return fmt.Errorf("invalid version %q", version)
	}
	version = strings.TrimPrefix(version, "v")
	return m.background("installing", func(ctx context.Context) error {
		if archive == nil {
			if version == "" {
				v, err := LatestVersion(ctx, m.HTTP)
				if err != nil {
					m.log.Warn("sing-box: newest version unknown; installing the default", "error", err)
					v = DefaultVersion
				}
				version = v
			}
			url := ArchiveURL(version, runtime.GOARCH)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			res, err := m.HTTP.Do(req)
			if err != nil {
				return fmt.Errorf("download %s: %v (if this server cannot reach GitHub, upload the file in the panel)", url, err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				return fmt.Errorf("download %s: %s", url, res.Status)
			}
			if archive, err = io.ReadAll(io.LimitReader(res.Body, 200<<20)); err != nil {
				return fmt.Errorf("download %s: %v", url, err)
			}
		}
		prog, err := program(archive)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(m.dir, 0o700); err != nil {
			return err
		}
		tmp := m.binary() + ".new"
		if err := os.WriteFile(tmp, prog, 0o755); err != nil {
			return err
		}
		v, err := binaryVersion(tmp)
		if err != nil {
			os.Remove(tmp) //nolint:errcheck
			return err
		}
		if err := os.Rename(tmp, m.binary()); err != nil {
			return err
		}
		m.mu.Lock()
		m.version = v
		m.hash = "" // run the new program even if the config is the same
		m.mu.Unlock()
		if m.Installed != nil {
			go m.Installed()
		}
		return nil
	})
}

// program takes the sing-box program out of a release archive; a file that
// is not an archive is taken as the program itself.
func program(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		if bytes.HasPrefix(archive, []byte("\x7fELF")) {
			return archive, nil
		}
		return nil, errors.New("the file is neither a sing-box release (.tar.gz) nor the sing-box program")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read the archive: %v", err)
		}
		if h.Typeflag == tar.TypeReg && path.Base(h.Name) == "sing-box" {
			return io.ReadAll(io.LimitReader(tr, 200<<20))
		}
	}
	return nil, errors.New("the archive has no sing-box program in it")
}

// Uninstall stops sing-box and removes it.
func (m *Manager) Uninstall() error {
	m.stop()
	return m.background("removing", func(context.Context) error {
		m.mu.Lock()
		m.version, m.hash, m.tags = "", "", nil
		m.mu.Unlock()
		return os.RemoveAll(m.dir)
	})
}

func (m *Manager) background(what string, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	if m.busy != "" {
		m.mu.Unlock()
		return errors.New("sing-box is already being " + m.busy)
	}
	m.busy, m.lastErr = what, ""
	m.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		err := fn(ctx)
		m.mu.Lock()
		m.busy = ""
		if err != nil {
			m.lastErr = err.Error()
			m.log.Error("sing-box "+what, "error", err)
		} else {
			m.log.Info("sing-box " + strings.TrimSuffix(what, "ing") + "ed")
		}
		m.mu.Unlock()
	}()
	return nil
}

// Sync runs sing-box with config, or stops it when config is nil. The same
// config again changes nothing; a new one restarts sing-box, after
// checking it, so a config sing-box refuses never replaces a working one.
func (m *Manager) Sync(config []byte, tags []string) error {
	if config == nil {
		m.stop()
		return nil
	}
	sum := sha256.Sum256(config)
	hash := hex.EncodeToString(sum[:])
	m.mu.Lock()
	same := hash == m.hash && m.done != nil
	m.mu.Unlock()
	if same {
		return nil
	}
	if !m.Ready() {
		return errors.New("sing-box is not installed on this node")
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	next := filepath.Join(m.dir, "config.next.json")
	if err := os.WriteFile(next, config, 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	out, err := exec.CommandContext(ctx, m.binary(), "check", "-c", next).CombinedOutput()
	cancel()
	if err != nil {
		m.mu.Lock()
		m.lastErr = "sing-box refused the config: " + tail(out)
		m.mu.Unlock()
		return fmt.Errorf("sing-box refused the config: %s", tail(out))
	}
	if err := os.Rename(next, filepath.Join(m.dir, "config.json")); err != nil {
		return err
	}
	m.stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	runCtx, stop := context.WithCancel(context.Background())
	m.hash, m.tags, m.cancel, m.done, m.lastErr = hash, tags, stop, make(chan struct{}), ""
	go m.run(runCtx, m.done)
	return nil
}

// stop ends the running sing-box and waits for it.
func (m *Manager) stop() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done, m.hash, m.tags = nil, nil, "", nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Close stops sing-box.
func (m *Manager) Close() { m.stop() }

// run keeps sing-box running until ctx ends.
func (m *Manager) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	wait := 3 * time.Second
	for {
		cmd := exec.CommandContext(ctx, m.binary(), "run", "-c", "config.json", "-D", m.dir)
		cmd.Dir = m.dir
		setProcAttr(cmd)
		logPath := filepath.Join(m.dir, "sing-box.log")
		logFile, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if logFile != nil {
			cmd.Stdout, cmd.Stderr = logFile, logFile
		}
		started := time.Now()
		err := cmd.Start()
		if err == nil {
			m.setRunning(true)
			err = cmd.Wait()
			m.setRunning(false)
		}
		if logFile != nil {
			logFile.Close()
		}
		if ctx.Err() != nil {
			return
		}
		b, _ := os.ReadFile(logPath)
		m.log.Warn("sing-box stopped; starting it again", "error", err, "log", tail(b))
		m.mu.Lock()
		m.lastErr = "sing-box stopped: " + tail(b)
		m.mu.Unlock()
		if time.Since(started) > time.Minute {
			wait = 3 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func (m *Manager) setRunning(on bool) {
	m.mu.Lock()
	m.running = on
	m.mu.Unlock()
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = s[len(s)-400:]
	}
	return s
}
