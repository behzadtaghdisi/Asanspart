package api

import (
	"net/http"
	"os"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/core"
)

// CertActions is what the certificate manager offers the API.
type CertActions interface {
	// Kick makes the manager issue queued certificates now.
	Kick()
	// Forget makes the HTTPS listeners read the chosen certificates again.
	Forget()
}

func (s *Server) certificateRoutes() {
	m := s.mux
	kick := func() {
		if s.opt.Certs != nil {
			s.opt.Certs.Kick()
		}
	}
	m.HandleFunc("GET /api/certificates", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.ListCertificates(r.Context(), a)
	}))
	m.HandleFunc("POST /api/certificates", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.CertificateInput
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		c, err := s.svc.CreateCertificate(r.Context(), a, in)
		if err == nil && c.Status == "pending" {
			kick()
		}
		return c, err
	}))
	m.HandleFunc("PATCH /api/certificates/{id}", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		var in struct {
			Name      *string `json:"name"`
			AutoRenew *bool   `json:"autoRenew"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.UpdateCertificate(r.Context(), a, id, in.Name, in.AutoRenew)
	}))
	m.HandleFunc("POST /api/certificates/{id}/renew", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if err := s.svc.RenewCertificate(r.Context(), a, id); err != nil {
			return nil, err
		}
		kick()
		return map[string]bool{"queued": true}, nil
	}))
	m.HandleFunc("DELETE /api/certificates/{id}", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return nil, s.svc.DeleteCertificate(r.Context(), a, id)
	}))
	m.HandleFunc("GET /api/settings/tls", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		set, err := s.svc.TLSSettings(r.Context())
		return map[string]any{"settings": set, "panelTls": s.opt.PanelTLS, "subTls": s.opt.SubTLS,
			"subListen": s.opt.SubListen != ""}, err
	}))
	m.HandleFunc("PUT /api/settings/tls", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.TLSSettings
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		set, err := s.svc.SaveTLSSettings(r.Context(), a, in)
		if err != nil {
			return nil, err
		}
		if s.opt.Certs != nil {
			s.opt.Certs.Forget()
		}
		// A listener serving plain HTTP switches to HTTPS on a restart.
		restart := (set.PanelCertID != nil && !s.opt.PanelTLS) || (set.SubCertID != nil && s.opt.SubListen != "" && !s.opt.SubTLS)
		return map[string]any{"settings": set, "restartNeeded": restart}, nil
	}))
	m.HandleFunc("GET /api/settings/listeners", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		set, err := s.svc.ListenerSettings(r.Context())
		return map[string]any{"settings": set, "running": map[string]any{"subListen": s.opt.SubListen, "subBaseUrl": s.opt.SubBaseURL,
			"panelListen": s.opt.PanelListen, "subTls": s.opt.SubTLS}}, err
	}))
	m.HandleFunc("PUT /api/settings/listeners", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.ListenerSettings
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		set, err := s.svc.SaveListenerSettings(r.Context(), a, in, s.opt.PanelListen)
		if err != nil {
			return nil, err
		}
		restart := (set.SubListen != nil && *set.SubListen != s.opt.SubListen) || (set.SubBaseURL != nil && *set.SubBaseURL != s.opt.SubBaseURL)
		return map[string]any{"settings": set, "restartNeeded": restart}, nil
	}))
	// The panel exits and its service manager (systemd) starts it again.
	m.HandleFunc("POST /api/system/restart", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if !a.Owner {
			return nil, core.Forbidden("only the owner may restart the panel")
		}
		s.log.Info("restarting at the owner's request", "by", a.Username)
		go func() {
			time.Sleep(500 * time.Millisecond)
			os.Exit(0)
		}()
		return map[string]bool{"restarting": true}, nil
	}))
}
