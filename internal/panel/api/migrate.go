package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/backup"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/scripts"
)

// BackupActions makes and restores backups of the whole panel.
type BackupActions interface {
	Export(ctx context.Context, w io.Writer) error
	// Restore replaces the database with a backup and switches the panel to
	// the backup's secret key; the panel must restart afterwards.
	Restore(ctx context.Context, r io.Reader) (*backup.Meta, error)
}

// maxBackup is the largest backup or export accepted.
const maxBackup = 1 << 30

func (s *Server) migrateRoutes() {
	m := s.mux
	owner := func(a *core.Actor) error {
		if !a.Owner {
			return core.Forbidden("only the owner may do this")
		}
		return nil
	}

	// Backup: the whole database as one file.
	m.HandleFunc("GET /api/system/backup", s.rawAuthed(func(w http.ResponseWriter, r *http.Request, a *core.Actor) error {
		if err := owner(a); err != nil {
			return err
		}
		if s.opt.Backup == nil {
			return core.Invalid("backup", "unavailable", "backups are not available here")
		}
		name := "asanspart-backup-" + time.Now().Format("2006-01-02-1504") + ".json.gz"
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		s.log.Info("backup downloaded", "by", a.Username)
		return s.opt.Backup.Export(r.Context(), w)
	}))
	m.HandleFunc("POST /api/system/restore", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := owner(a); err != nil {
			return nil, err
		}
		if s.opt.Backup == nil {
			return nil, core.Invalid("backup", "unavailable", "backups are not available here")
		}
		if r.URL.Query().Get("confirm") != "replace-everything" {
			return nil, core.Invalid("confirm", "required", "a restore replaces everything; confirm it")
		}
		meta, err := s.opt.Backup.Restore(r.Context(), http.MaxBytesReader(nil, r.Body, maxBackup))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, core.Invalid("file", "too_large", "the backup is larger than 1 GB")
			}
			if core.KindOf(err) != 0 {
				return nil, err
			}
			return nil, core.Invalid("file", "restore_failed", err.Error())
		}
		s.log.Info("backup restored; restarting", "by", a.Username, "from", meta.CreatedAt)
		// The database's secrets are sealed with the backup's key, which the
		// panel reads when it starts.
		go func() {
			time.Sleep(time.Second)
			os.Exit(0)
		}()
		return map[string]any{"restored": true, "createdAt": meta.CreatedAt, "rows": meta.Rows, "restarting": true}, nil
	}))

	// From Remnawave.
	m.HandleFunc("GET /api/migrate/remnawave/script", s.rawAuthed(func(w http.ResponseWriter, r *http.Request, a *core.Actor) error {
		if err := owner(a); err != nil {
			return err
		}
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="remnawave-export.sh"`)
		_, err := io.WriteString(w, scripts.RemnawaveExport)
		return err
	}))
	m.HandleFunc("POST /api/migrate/remnawave", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := owner(a); err != nil {
			return nil, err
		}
		q := r.URL.Query()
		opt := core.ImportOptions{Existing: q.Get("existing"), SetPath: q.Get("setPath") == "1", DryRun: q.Get("dryRun") == "1"}
		var err error
		if v := q.Get("ownerId"); v != "" {
			if opt.OwnerID, err = strconv.ParseInt(v, 10, 64); err != nil {
				return nil, core.Invalid("ownerId", "invalid", "not a number")
			}
		}
		if v := q.Get("groupId"); v != "" {
			if opt.GroupID, err = strconv.ParseInt(v, 10, 64); err != nil {
				return nil, core.Invalid("groupId", "invalid", "not a number")
			}
		}
		var ex core.RemnawaveExport
		if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBackup)).Decode(&ex); err != nil {
			return nil, core.Invalid("file", "invalid", fmt.Sprintf("the file is not a Remnawave export: %v", err))
		}
		return s.svc.ImportRemnawave(r.Context(), a, &ex, opt)
	}))

	// Back to Remnawave.
	m.HandleFunc("GET /api/migrate/remnawave/out", s.rawAuthed(func(w http.ResponseWriter, r *http.Request, a *core.Actor) error {
		script, err := s.svc.RemnawaveScript(r.Context(), a)
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/sql; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="asanspart-to-remnawave-`+time.Now().Format("2006-01-02")+`.sql"`)
		w.Header().Set("Cache-Control", "no-store")
		_, err = io.WriteString(w, script)
		return err
	}))
}
