package api

import (
	"io"
	"net/http"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
	"github.com/behzadtaghdisi/asanspart/internal/xraytool"
)

func (s *Server) assetRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/assets", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.ListAssets(r.Context(), a)
	}))
	m.HandleFunc("PUT /api/assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		// Files can be tens of megabytes; give the upload time.
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Minute)) //nolint:errcheck
		s.authed(func(r *http.Request, a *core.Actor) (any, error) {
			// Before reading up to 128 MB into memory.
			if err := s.svc.CanManageInbounds(a); err != nil {
				return nil, err
			}
			content, err := io.ReadAll(io.LimitReader(r.Body, core.MaxAssetBytes+1))
			if err != nil {
				return nil, &core.Error{Kind: core.KindInvalid, Code: "upload_failed", Message: "upload failed: " + err.Error()}
			}
			return s.svc.PutAsset(r.Context(), a, r.PathValue("name"), content)
		})(w, r)
	})
	m.HandleFunc("POST /api/assets/fetch", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.FetchAsset(r.Context(), a, in.Name, in.URL)
	}))
	m.HandleFunc("DELETE /api/assets/{name}", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return nil, s.svc.DeleteAsset(r.Context(), a, r.PathValue("name"))
	}))
	m.HandleFunc("GET /api/settings/subscription", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.GetSubscriptionSettings(r.Context(), a)
	}))
	m.HandleFunc("PUT /api/settings/subscription", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.SubSettings
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.SaveSubscriptionSettings(r.Context(), a, in)
	}))
	m.HandleFunc("GET /api/settings/limits", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.GetLimitSettings(r.Context(), a)
	}))
	m.HandleFunc("PUT /api/settings/limits", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.LimitSettings
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.SaveLimitSettings(r.Context(), a, in)
	}))
	m.HandleFunc("POST /api/tools/wireguard-keys", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		priv, pub, err := warp.NewKey()
		if err != nil {
			return nil, err
		}
		return map[string]string{"privateKey": priv, "publicKey": pub}, nil
	}))
	m.HandleFunc("POST /api/tools/wireguard-public-key", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			PrivateKey string `json:"privateKey"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		pub, err := xrayconf.WGPublicKey(in.PrivateKey)
		if err != nil {
			return nil, core.Invalid("privateKey", "invalid", err.Error())
		}
		return map[string]string{"publicKey": pub}, nil
	}))
	m.HandleFunc("GET /api/template-variables", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return core.TemplateVariables, nil
	}))
	m.HandleFunc("POST /api/tools/vless-encryption", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		x, pq, err := xraytool.VLESSEncryption()
		if err != nil {
			return nil, err
		}
		return map[string]any{"x25519": x, "mlkem768": pq}, nil
	}))
	m.HandleFunc("POST /api/tools/mldsa65", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			Seed string `json:"seed"`
		}
		if r.ContentLength > 0 {
			if err := decode(r, &in); err != nil {
				return nil, err
			}
		}
		seed, verify, err := xraytool.MLDSA65(in.Seed)
		if err != nil {
			return nil, &core.Error{Kind: core.KindInvalid, Code: "invalid", Field: "seed", Message: err.Error()}
		}
		return map[string]string{"seed": seed, "verify": verify}, nil
	}))
	m.HandleFunc("POST /api/tools/ech", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			ServerName string `json:"serverName"`
		}
		if r.ContentLength > 0 {
			if err := decode(r, &in); err != nil {
				return nil, err
			}
		}
		list, keys, err := xraytool.ECH(in.ServerName)
		if err != nil {
			return nil, err
		}
		return map[string]string{"configList": list, "serverKeys": keys}, nil
	}))
	// A new REALITY key pair for the inbound form.
	m.HandleFunc("POST /api/tools/reality-keys", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		priv, pub, err := xrayconf.NewRealityKeys()
		if err != nil {
			return nil, err
		}
		return map[string]string{"privateKey": priv, "publicKey": pub}, nil
	}))
	m.HandleFunc("POST /api/tools/reality-public-key", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			PrivateKey string `json:"privateKey"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		pub, err := xrayconf.RealityPublicKey(in.PrivateKey)
		if err != nil {
			return nil, &core.Error{Kind: core.KindInvalid, Code: "invalid", Field: "privateKey", Message: err.Error()}
		}
		return map[string]string{"publicKey": pub}, nil
	}))
}
