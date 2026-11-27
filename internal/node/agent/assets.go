package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
)

// AssetsDir is the folder under the data directory where the node keeps files
// Xray reads by name, such as geoip.dat and geosite.dat. Xray is told to look
// there through XRAY_LOCATION_ASSET.
const AssetsDir = "assets"

// MaxAssetBytes limits one uploaded file.
const MaxAssetBytes = 128 << 20

var assetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidAssetName reports whether name can be stored as an asset.
func ValidAssetName(name string) bool { return assetNameRe.MatchString(name) }

type assetHash struct {
	size int64
	mod  time.Time
	sum  string
}

func (a *Agent) assetDir() string { return filepath.Join(a.cfg.DataDir, AssetsDir) }

// assetHashes returns the SHA-256 of each file in the asset folder, reusing
// the last result for files whose size and time have not changed.
func (a *Agent) assetHashes() map[string]string {
	a.assetMu.Lock()
	defer a.assetMu.Unlock()
	out := map[string]string{}
	entries, err := os.ReadDir(a.assetDir())
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !ValidAssetName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		seen[e.Name()] = true
		if c, ok := a.assetCache[e.Name()]; ok && c.size == info.Size() && c.mod.Equal(info.ModTime()) {
			out[e.Name()] = c.sum
			continue
		}
		f, err := os.Open(filepath.Join(a.assetDir(), e.Name()))
		if err != nil {
			continue
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			continue
		}
		sum := hex.EncodeToString(h.Sum(nil))
		a.assetCache[e.Name()] = assetHash{size: info.Size(), mod: info.ModTime(), sum: sum}
		out[e.Name()] = sum
	}
	for name := range a.assetCache {
		if !seen[name] {
			delete(a.assetCache, name)
		}
	}
	return out
}

// putAsset stores a file the panel sent. Xray restarts at the next apply so
// that rules using the file see the new version.
func (a *Agent) putAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !ValidAssetName(name) {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid file name"})
		return
	}
	if err := os.MkdirAll(a.assetDir(), 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	tmp, err := os.CreateTemp(a.assetDir(), ".upload-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, MaxAssetBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "upload failed: " + err.Error()})
		return
	}
	if n > MaxAssetBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, nodeapi.Error{Error: "file too large"})
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if want := r.Header.Get("X-Content-Sha256"); want != "" && want != sum {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "checksum mismatch"})
		return
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	if err := os.Rename(tmp.Name(), filepath.Join(a.assetDir(), name)); err != nil {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	a.assetsChanged()
	a.log.Info("asset updated", "name", name, "bytes", n)
	writeJSON(w, http.StatusOK, map[string]string{"sha256": sum})
}

func (a *Agent) deleteAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !ValidAssetName(name) {
		writeJSON(w, http.StatusBadRequest, nodeapi.Error{Error: "invalid file name"})
		return
	}
	if err := os.Remove(filepath.Join(a.assetDir(), name)); err != nil && !os.IsNotExist(err) {
		writeJSON(w, http.StatusInternalServerError, nodeapi.Error{Error: err.Error()})
		return
	}
	a.assetsChanged()
	writeJSON(w, http.StatusOK, map[string]string{})
}

// assetsChanged makes the panel push the state again, which restarts Xray.
func (a *Agent) assetsChanged() {
	a.engine.Invalidate()
	a.mu.Lock()
	a.stateHash = ""
	a.mu.Unlock()
}
