package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/behzadtaghdisi/asanspart/internal/core"
)

func (s *Server) nodeRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/profiles", s.authed(s.listProfiles))
	m.HandleFunc("POST /api/profiles", s.authed(s.createProfile))
	m.HandleFunc("GET /api/profiles/{id}", s.authed(s.getProfile))
	m.HandleFunc("PUT /api/profiles/{id}", s.authed(s.updateProfile))
	m.HandleFunc("DELETE /api/profiles/{id}", s.authed(s.deleteProfile))
	m.HandleFunc("GET /api/inbounds", s.authed(s.listInbounds))

	m.HandleFunc("GET /api/nodes", s.authed(s.listNodes))
	m.HandleFunc("POST /api/nodes", s.authed(s.createNode))
	m.HandleFunc("GET /api/nodes/{id}", s.authed(s.getNode))
	m.HandleFunc("PUT /api/nodes/{id}", s.authed(s.updateNode))
	m.HandleFunc("DELETE /api/nodes/{id}", s.authed(s.deleteNode))

	m.HandleFunc("GET /api/hosts", s.authed(s.listHosts))
	m.HandleFunc("POST /api/hosts", s.authed(s.createHost))
	m.HandleFunc("PUT /api/hosts/{id}", s.authed(s.updateHost))
	m.HandleFunc("DELETE /api/hosts/{id}", s.authed(s.deleteHost))
}

func (s *Server) listProfiles(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.ListProfiles(r.Context(), a)
}

func (s *Server) createProfile(r *http.Request, a *core.Actor) (any, error) {
	var in core.ProfileInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p, err := s.svc.CreateProfile(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{p}, nil
}

func (s *Server) getProfile(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.svc.GetProfile(r.Context(), a, id)
}

func (s *Server) updateProfile(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.ProfileInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdateProfile(r.Context(), a, id, in)
}

func (s *Server) deleteProfile(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteProfile(r.Context(), a, id)
}

func (s *Server) listInbounds(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.ListInbounds(r.Context(), a)
}

func (s *Server) listNodes(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.ListNodes(r.Context(), a)
}

func (s *Server) createNode(r *http.Request, a *core.Actor) (any, error) {
	var in core.NodeInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	n, err := s.svc.CreateNode(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{n}, nil
}

func (s *Server) getNode(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.svc.GetNode(r.Context(), a, id)
}

func (s *Server) updateNode(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.NodeInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdateNode(r.Context(), a, id, in)
}

func (s *Server) deleteNode(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteNode(r.Context(), a, id)
}

func (s *Server) listHosts(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.ListHosts(r.Context(), a)
}

func (s *Server) createHost(r *http.Request, a *core.Actor) (any, error) {
	var in core.Host
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.ID = 0
	h, err := s.svc.SaveHost(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{h}, nil
}

func (s *Server) updateHost(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.Host
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.ID = id
	return s.svc.SaveHost(r.Context(), a, in)
}

func (s *Server) deleteHost(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteHost(r.Context(), a, id)
}

var subTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)

// subToken returns the token when path is a subscription link.
func (s *Server) subToken(path string) (string, bool) {
	prefix := s.subPrefix
	if prefix == "/" {
		prefix = ""
	}
	rest, ok := strings.CutPrefix(path, prefix+"/")
	if !ok || !subTokenRe.MatchString(rest) {
		return "", false
	}
	return rest, true
}

// subscription serves a user's subscription: base64 of the share links, with
// the headers client apps read for traffic, expiry and refresh interval.
func (s *Server) subscription(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sub, err := s.svc.Subscription(r.Context(), token)
	if err != nil {
		if core.KindOf(err) == core.KindNotFound {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.log.Error("subscription", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	u := sub.User
	var expire int64
	if u.ExpireAt != nil {
		expire = u.ExpireAt.Unix()
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", u.TrafficUsedBytes, u.TrafficLimitBytes, expire))
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(s.opt.SubTitle)))
	h.Set("Profile-Update-Interval", "12")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(sub.Links, "\n"))))) //nolint:errcheck
	}
}
