package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/core"
)

// UpdateDir is where the panel asks the installer's root-owned updater
// (asanspart-update.path) to update this server, and where the updater
// leaves the result. The installer creates it.
const UpdateDir = "/var/lib/asanspart-update"

var versionRe = regexp.MustCompile(`^v[0-9]+(\.[0-9]+){1,2}(-[A-Za-z0-9.]+)?$`)

// UpdateInfo is what the update card shows.
type UpdateInfo struct {
	Version string `json:"version"`
	// Latest is the newest release on GitHub, when the panel could ask.
	Latest string `json:"latest,omitempty"`
	// Available is false when the updater is not installed on this server
	// (run the installer's update once to add it).
	Available bool `json:"available"`
	// Pending is true while a request waits for the updater.
	Pending bool `json:"pending"`
	// Last is the result of the last update: "ok TIME VERSION" or
	// "failed TIME".
	Last    string `json:"last,omitempty"`
	LastLog string `json:"lastLog,omitempty"`
}

var latestCache struct {
	sync.Mutex
	at  time.Time
	tag string
}

// latestRelease asks GitHub for the newest release, at most once an hour.
func latestRelease(ctx context.Context) string {
	latestCache.Lock()
	defer latestCache.Unlock()
	if time.Since(latestCache.at) < time.Hour {
		return latestCache.tag
	}
	latestCache.at = time.Now()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/behzadtaghdisi/Asanspart/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return latestCache.tag
	}
	defer res.Body.Close()
	var v struct {
		Tag string `json:"tag_name"`
	}
	if res.StatusCode == http.StatusOK && json.NewDecoder(res.Body).Decode(&v) == nil && versionRe.MatchString(v.Tag) {
		latestCache.tag = v.Tag
	}
	return latestCache.tag
}

func readSmall(name string, max int) string {
	b, err := os.ReadFile(filepath.Join(UpdateDir, name))
	if err != nil {
		return ""
	}
	if len(b) > max {
		b = b[len(b)-max:]
	}
	return strings.TrimSpace(string(b))
}

func (s *Server) updateRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/system/update", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if !a.Owner {
			return nil, core.Forbidden("only the owner may update the panel")
		}
		info := UpdateInfo{Version: buildinfo.Version, Latest: latestRelease(r.Context())}
		if st, err := os.Stat(UpdateDir); err == nil && st.IsDir() {
			info.Available = true
		}
		_, err := os.Stat(filepath.Join(UpdateDir, "request"))
		info.Pending = err == nil
		info.Last = readSmall("last", 200)
		info.LastLog = readSmall("last.log", 4000)
		return info, nil
	}))
	m.HandleFunc("POST /api/system/update", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if !a.Owner {
			return nil, core.Forbidden("only the owner may update the panel")
		}
		var in struct {
			// Target is "panel" (this server) or "both" (also a node
			// installed on this same server).
			Target  string `json:"target"`
			Version string `json:"version"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Target == "" {
			in.Target = "both"
		}
		if in.Target != "panel" && in.Target != "both" {
			return nil, core.Invalid("target", "invalid", "target must be panel or both")
		}
		if in.Version != "" && in.Version != "latest" && !versionRe.MatchString(in.Version) {
			return nil, core.Invalid("version", "invalid", "a version looks like v0.3.0")
		}
		if err := requestUpdate(in.Target, in.Version); err != nil {
			return nil, err
		}
		s.log.Info("update requested", "by", a.Username, "target", in.Target, "version", in.Version)
		return map[string]bool{"requested": true}, nil
	}))
}

// requestUpdate leaves a request for the updater.
func requestUpdate(target, version string) error {
	if st, err := os.Stat(UpdateDir); err != nil || !st.IsDir() {
		return core.Invalid("update", "unavailable",
			"the updater is not installed on this server; run once as root: bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh) update")
	}
	line := target
	if version != "" {
		line += " " + version
	}
	err := os.WriteFile(filepath.Join(UpdateDir, "request"), []byte(line+"\n"), 0o660)
	if errors.Is(err, os.ErrPermission) {
		return core.Invalid("update", "unavailable", "the panel may not write "+UpdateDir+"; run the installer's update once as root")
	}
	return err
}
