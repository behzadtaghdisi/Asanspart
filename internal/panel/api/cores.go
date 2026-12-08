package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/node/engine"
	"github.com/behzadtaghdisi/asanspart/internal/node/singbox"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// CoreUploader is what the syncer offers for installing sing-box on a node
// from a file.
type CoreUploader interface {
	UploadSingBox(ctx context.Context, nodeID int64, archive []byte) error
}

// Versions is what the nodes page compares nodes with.
type Versions struct {
	// Panel and Xray are this panel's program and its Xray; nodes updated
	// from the panel get exactly these.
	Panel string `json:"panel"`
	Xray  string `json:"xray"`
	// Latest is the newest Asanspart release, when GitHub could be asked.
	Latest string `json:"latest,omitempty"`
	// SingBox is the newest sing-box release, when GitHub could be asked.
	SingBox string `json:"singbox,omitempty"`
}

var singBoxLatest struct {
	sync.Mutex
	at  time.Time
	ver string
}

// latestSingBox asks GitHub for the newest sing-box, at most once an hour.
func latestSingBox(ctx context.Context) string {
	singBoxLatest.Lock()
	defer singBoxLatest.Unlock()
	if time.Since(singBoxLatest.at) < time.Hour {
		return singBoxLatest.ver
	}
	singBoxLatest.at = time.Now()
	if v, err := singbox.LatestVersion(ctx, nil); err == nil {
		singBoxLatest.ver = v
	}
	return singBoxLatest.ver
}

func (s *Server) coreRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/cores/versions", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if a.Scope(policy.NodesManage) == policy.ScopeNone {
			return nil, core.Forbidden("you may not manage nodes")
		}
		v := Versions{Panel: buildinfo.Version, Xray: engine.Version()}
		if r.URL.Query().Get("check") == "1" {
			latestCache.Lock()
			latestCache.at = time.Time{} // ask again now
			latestCache.Unlock()
			singBoxLatest.Lock()
			singBoxLatest.at = time.Time{}
			singBoxLatest.Unlock()
		}
		v.Latest = latestRelease(r.Context())
		v.SingBox = latestSingBox(r.Context())
		return v, nil
	}))

	// A sing-box release (.tar.gz) or program, for a node that cannot
	// download it.
	m.HandleFunc("POST /api/nodes/{id}/singbox/upload", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if a.Scope(policy.NodesManage) == policy.ScopeNone {
			return nil, core.Forbidden("you may not manage nodes")
		}
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		up, ok := s.opt.Nodes.(CoreUploader)
		if s.opt.Nodes == nil || !ok {
			return nil, core.Invalid("node", "unavailable", "node actions are not available")
		}
		body, err := readUpload(r, 200<<20)
		if err != nil {
			return nil, err
		}
		if err := up.UploadSingBox(r.Context(), id, body); err != nil {
			if errors.Is(err, core.ErrNodeNotFound) {
				return nil, err
			}
			return nil, &core.Error{Kind: core.KindInvalid, Code: "node_unreachable", Message: err.Error()}
		}
		_ = s.svc.AuditNodeAction(r.Context(), a, id, "singbox-upload")
		return map[string]string{"status": "ok"}, nil
	}))

	// The program itself, for a panel server that cannot download it: the
	// updater installs it like a download.
	m.HandleFunc("POST /api/system/update/upload", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if !a.Owner {
			return nil, core.Forbidden("only the owner may update the panel")
		}
		target := r.URL.Query().Get("target")
		if target == "" {
			target = "both"
		}
		if target != "panel" && target != "both" {
			return nil, core.Invalid("target", "invalid", "target must be panel or both")
		}
		if st, err := os.Stat(UpdateDir); err != nil || !st.IsDir() {
			return nil, core.Invalid("update", "unavailable",
				"the updater is not installed on this server; run once as root: bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh) update")
		}
		body, err := readUpload(r, 300<<20)
		if err != nil {
			return nil, err
		}
		if !bytes.HasPrefix(body, []byte("\x7fELF")) {
			return nil, core.Invalid("file", "invalid", "this is not the Asanspart program (asanspart-linux-amd64 or -arm64)")
		}
		tmp := filepath.Join(UpdateDir, "asanspart.new.tmp")
		if err := os.WriteFile(tmp, body, 0o640); err != nil {
			return nil, core.Invalid("update", "unavailable", "the panel may not write "+UpdateDir+"; run the installer's update once as root")
		}
		if err := os.Rename(tmp, filepath.Join(UpdateDir, "asanspart.new")); err != nil {
			return nil, err
		}
		if err := requestUpdate(target, "file"); err != nil {
			return nil, err
		}
		s.log.Info("update from an uploaded program requested", "by", a.Username, "target", target)
		return map[string]bool{"requested": true}, nil
	}))
}

// readUpload reads a large request body, giving slow connections time.
func readUpload(r *http.Request, limit int64) ([]byte, error) {
	if w := responseWriterOf(r); w != nil {
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(20 * time.Minute))  //nolint:errcheck
		rc.SetWriteDeadline(time.Now().Add(25 * time.Minute)) //nolint:errcheck
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, core.Invalid("file", "upload_failed", "the upload broke off: "+err.Error())
	}
	if int64(len(body)) > limit {
		return nil, core.Invalid("file", "too_large", "the file is too large")
	}
	if len(body) == 0 {
		return nil, core.Invalid("file", "required", "send the file")
	}
	return body, nil
}
