// Package api is the panel's HTTP JSON API. It authenticates requests with a
// session cookie (browsers) or a bearer token (scripts and bots), checks the
// CSRF token on cookie requests that change something, and hands the work to
// the core service.
package api

import (
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/panel/subpage"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
	"github.com/behzadtaghdisi/asanspart/internal/snitest"
	"github.com/behzadtaghdisi/asanspart/internal/warp"

	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/core"
)

// Cookie and header names.
const (
	SessionCookie = "asp_session"
	CSRFCookie    = "asp_csrf"
	CSRFHeader    = "X-CSRF-Token"
)

// maxBody is the largest request body the API reads.
const maxBody = 1 << 20

// Options configure the API server.
type Options struct {
	// BasePath is the secret path the panel answers under, such as "/k3j9x".
	BasePath string
	// TrustProxy reads the client address from X-Forwarded-For and the scheme
	// from X-Forwarded-Proto.
	TrustProxy bool
	// SubPath is where subscription links live, outside the secret path:
	// "/sub" gives /sub/TOKEN, "/" gives /TOKEN. Empty means "/sub".
	SubPath string
	// SubTitle is the profile name client apps show; empty uses the user's
	// name.
	SubTitle string
	// SubBaseURL is the address subscription links are built from. Empty uses
	// the address the panel is opened at.
	SubBaseURL string
	// SubPathAliases are more paths that serve subscriptions.
	SubPathAliases []string
	// Nodes runs actions on nodes right away, such as a restart.
	Nodes NodeActions
	// Certs issues certificates and serves them to the HTTPS listeners.
	Certs CertActions
	// PanelTLS and SubTLS say whether the panel and the subscription
	// listener serve HTTPS now; SubListen is the subscription listener's
	// address, empty when there is none.
	PanelTLS, SubTLS bool
	SubListen        string
	// PanelListen is the panel's own address.
	PanelListen string
	// Backup makes and restores backups; nil turns them off.
	Backup BackupActions
	Logger *slog.Logger
}

// NodeActions is what the syncer offers the API.
type NodeActions interface {
	NodeAction(ctx context.Context, nodeID int64, action string) error
	// UserConnections returns where a user is connected from, per node.
	UserConnections(userID int64) []core.UserConnection
	// Probe tests an outbound or a Psiphon tunnel from a node.
	Probe(ctx context.Context, nodeID int64, req nodeapi.ProbeRequest) (*probe.Result, error)
	// Warp registers a WARP device from a node's network.
	Warp(ctx context.Context, nodeID int64, license string) (*warp.Account, error)
	// SNI tests server names from a node, or looks for names next to it.
	SNI(ctx context.Context, nodeID int64, req snitest.Request) (*snitest.Report, error)
}

// Server serves the API.
type Server struct {
	svc       *core.Service
	opt       Options
	log       *slog.Logger
	mux       *http.ServeMux
	base      string
	subPrefix string
}

// New returns an API server.
func New(svc *core.Service, opt Options) *Server {
	s := &Server{svc: svc, opt: opt, log: opt.Logger, mux: http.NewServeMux(), base: strings.TrimSuffix(opt.BasePath, "/")}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.subPrefix = opt.SubPath
	if s.subPrefix == "" {
		s.subPrefix = "/sub"
	}
	if s.subPrefix != "/" {
		s.subPrefix = strings.TrimSuffix(s.subPrefix, "/")
	}
	s.routes()
	return s
}

// Handler returns the HTTP handler. Paths outside the base path answer 404
// with no body, so the panel looks like an empty server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic", "path", r.URL.Path, "panic", v)
				http.Error(w, "", http.StatusInternalServerError)
			}
		}()
		path := r.URL.Path
		if strings.HasPrefix(path, subpage.FontPath) {
			subpage.Font(w, r)
			return
		}
		if path != s.base && !strings.HasPrefix(path, s.base+"/") {
			if token, ok := s.subToken(r.Context(), path); ok {
				s.subscription(w, r, token)
				return
			}
		}
		if s.base != "" {
			if path != s.base && !strings.HasPrefix(path, s.base+"/") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			path = strings.TrimPrefix(path, s.base)
			if path == "" {
				path = "/"
			}
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		r2 := r.Clone(r.Context())
		r2.URL.Path = path
		r2.URL.RawPath = ""
		s.mux.ServeHTTP(w, r2)
	})
}

// SubscriptionHandler serves only subscription links, for a separate port. It
// answers 404 to everything else, including the panel itself.
func (s *Server) SubscriptionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, subpage.FontPath) {
			subpage.Font(w, r)
			return
		}
		if token, ok := s.subToken(r.Context(), r.URL.Path); ok {
			s.subscription(w, r, token)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
}

type ctxKey struct{}

// handler does the work of an authenticated endpoint. It returns the response
// body: nil for 204, a created value for 201, anything else for 200.
type handler func(r *http.Request, a *core.Actor) (any, error)

type created struct{ v any }

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
	})
	m.HandleFunc("POST /api/auth/login", s.login)
	m.HandleFunc("POST /api/auth/2fa", s.verify2FA)
	m.HandleFunc("POST /api/auth/logout", s.logout)
	m.HandleFunc("GET /api/auth/me", s.authed(s.me))

	m.HandleFunc("POST /api/account/password", s.authed(s.changePassword))
	m.HandleFunc("POST /api/account/2fa/setup", s.authed(s.setup2FA))
	m.HandleFunc("POST /api/account/2fa/enable", s.authed(s.enable2FA))
	m.HandleFunc("POST /api/account/2fa/disable", s.authed(s.disable2FA))
	m.HandleFunc("POST /api/account/2fa/recovery-codes", s.authed(s.recoveryCodes))
	m.HandleFunc("GET /api/account/sessions", s.authed(s.sessions))
	m.HandleFunc("DELETE /api/account/sessions/{id}", s.authed(s.revokeSession))
	m.HandleFunc("POST /api/account/sessions/revoke-others", s.authed(s.revokeOthers))
	m.HandleFunc("GET /api/account/tokens", s.authed(s.tokens))
	m.HandleFunc("PUT /api/account/branding", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			Name string `json:"name"`
			Logo string `json:"logo"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.SetBranding(r.Context(), a, in.Name, in.Logo)
	}))
	m.HandleFunc("POST /api/account/tokens", s.authed(s.createToken))
	m.HandleFunc("DELETE /api/account/tokens/{id}", s.authed(s.deleteToken))

	m.HandleFunc("GET /api/roles", s.authed(s.listRoles))
	m.HandleFunc("POST /api/roles", s.authed(s.createRole))
	m.HandleFunc("GET /api/roles/{id}", s.authed(s.getRole))
	m.HandleFunc("PUT /api/roles/{id}", s.authed(s.updateRole))
	m.HandleFunc("DELETE /api/roles/{id}", s.authed(s.deleteRole))

	m.HandleFunc("GET /api/admins", s.authed(s.listAdmins))
	m.HandleFunc("POST /api/admins", s.authed(s.createAdmin))
	m.HandleFunc("GET /api/admins/{id}", s.authed(s.getAdmin))
	m.HandleFunc("PATCH /api/admins/{id}", s.authed(s.updateAdmin))
	m.HandleFunc("DELETE /api/admins/{id}", s.authed(s.deleteAdmin))
	m.HandleFunc("GET /api/admins/{id}/overview", s.authed(s.adminOverview))
	m.HandleFunc("GET /api/admins/{id}/ledger", s.authed(s.adminLedger))
	m.HandleFunc("POST /api/admins/{id}/topup", s.authed(s.topUpAdmin))
	m.HandleFunc("POST /api/admins/{id}/password", s.authed(s.setAdminPassword))
	m.HandleFunc("POST /api/admins/{id}/reset-2fa", s.authed(s.resetAdmin2FA))

	m.HandleFunc("GET /api/groups", s.authed(s.listGroups))
	m.HandleFunc("POST /api/groups", s.authed(s.createGroup))
	m.HandleFunc("PUT /api/groups/{id}", s.authed(s.updateGroup))
	m.HandleFunc("DELETE /api/groups/{id}", s.authed(s.deleteGroup))

	m.HandleFunc("GET /api/plans", s.authed(s.listPlans))
	m.HandleFunc("POST /api/plans", s.authed(s.createPlan))
	m.HandleFunc("PUT /api/plans/{id}", s.authed(s.updatePlan))
	m.HandleFunc("DELETE /api/plans/{id}", s.authed(s.deletePlan))

	m.HandleFunc("GET /api/users", s.authed(s.listUsers))
	m.HandleFunc("POST /api/users", s.authed(s.createUser))
	m.HandleFunc("POST /api/users/batch", s.authed(s.createUsers))
	m.HandleFunc("GET /api/users/{id}", s.authed(s.getUser))
	m.HandleFunc("GET /api/users/tags", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.UserTags(r.Context(), a)
	}))
	m.HandleFunc("GET /api/users/{id}/connections", s.authed(s.userConnections))
	m.HandleFunc("GET /api/users/{id}/usage", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return s.svc.UserUsageFor(r.Context(), a, id, queryInt(r, "days"))
	}))
	m.HandleFunc("POST /api/users/bulk-action", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in core.BulkAction
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.svc.BulkUsers(r.Context(), a, in)
	}))
	m.HandleFunc("GET /api/users/{id}/devices", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return s.svc.UserDevices(r.Context(), a, id)
	}))
	m.HandleFunc("DELETE /api/users/{id}/devices/{device}", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		dev, _ := strconv.ParseInt(r.PathValue("device"), 10, 64) // "all" is 0: every device
		return nil, s.svc.DeleteUserDevice(r.Context(), a, id, dev)
	}))
	m.HandleFunc("PATCH /api/users/{id}", s.authed(s.updateUser))
	m.HandleFunc("DELETE /api/users/{id}", s.authed(s.deleteUser))
	m.HandleFunc("POST /api/users/{id}/extend", s.authed(s.extendUser))
	m.HandleFunc("POST /api/users/{id}/reset", s.authed(s.resetUser))
	m.HandleFunc("POST /api/users/{id}/revoke", s.authed(s.revokeUser))

	s.nodeRoutes()
	s.assetRoutes()
	s.outboundRoutes()
	s.certificateRoutes()
	s.migrateRoutes()
	s.updateRoutes()
	s.coreRoutes()
	m.HandleFunc("GET /api/audit", s.authed(s.listAudit))
	m.HandleFunc("POST /api/tools/parse-outbound", s.authed(s.parseOutbound))
	m.HandleFunc("GET /api/dashboard", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		return s.svc.Dashboard(r.Context(), a)
	}))

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such endpoint", "code": "not_found"})
	})
	m.HandleFunc("/", s.ui())
}

// readTimeout is how long the panel works on one page's data. The interface
// gives up a little later (see web/src/lib/api.ts).
const readTimeout = 25 * time.Second

// authed wraps an endpoint that needs a signed-in account or an API token.
func (s *Server) authed(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := s.authenticate(r)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, a)
		ctx = context.WithValue(ctx, writerKey{}, w)
		if r.Method == http.MethodGet {
			// A page that reads for longer than this is stuck behind
			// something (a busy disk, a locked table): say so, and give the
			// database connection back, instead of loading forever.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, readTimeout)
			defer cancel()
		}
		v, err := h(r.WithContext(ctx), a)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		switch x := v.(type) {
		case nil:
			w.WriteHeader(http.StatusNoContent)
		case created:
			writeJSON(w, http.StatusCreated, x.v)
		default:
			writeJSON(w, http.StatusOK, v)
		}
	}
}

// rawAuthed is authed for endpoints that write their own response, such as
// file downloads. An error before anything is written is answered as JSON.
func (s *Server) rawAuthed(h func(w http.ResponseWriter, r *http.Request, a *core.Actor) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := s.authenticate(r)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, a)
		tw := &trackingWriter{ResponseWriter: w}
		if err := h(tw, r.WithContext(ctx), a); err != nil {
			if !tw.wrote {
				s.writeError(w, r, err)
				return
			}
			s.log.Error("response cut short", "path", r.URL.Path, "err", err)
		}
	}
}

// trackingWriter remembers whether anything was written.
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackingWriter) WriteHeader(code int) {
	t.wrote = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}

func (s *Server) authenticate(r *http.Request) (*core.Actor, error) {
	ip := s.clientIP(r)
	if token, sent := apiToken(r); sent {
		if token == "" {
			return nil, &core.Error{Kind: core.KindUnauthorized, Code: "token_invalid", Message: `use "Authorization: Bearer <token>"`}
		}
		return s.svc.AuthenticateToken(r.Context(), token, ip)
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, &core.Error{Kind: core.KindUnauthorized, Code: "signed_out", Message: "please sign in"}
	}
	if err := checkCSRF(r); err != nil {
		return nil, err
	}
	return s.svc.Authenticate(r.Context(), c.Value, ip)
}

// apiToken reads the API token of a request. Bots send it in several ways:
// "Authorization: Bearer asp_…" (the scheme in any case, as HTTP defines
// it), the bare token, or the X-API-Key header. sent is true when the
// request means to use a token; token is then empty if it is not readable.
func apiToken(r *http.Request) (token string, sent bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		h = strings.TrimSpace(r.Header.Get("X-API-Key"))
		return h, h != ""
	}
	if scheme, rest, ok := strings.Cut(h, " "); ok {
		if strings.EqualFold(scheme, "Bearer") {
			return strings.TrimSpace(rest), true
		}
		return "", true
	}
	if strings.HasPrefix(h, auth.APITokenPrefix) {
		return h, true
	}
	return "", true
}

// checkCSRF requires requests that change something to echo the CSRF cookie
// in a header, which other sites cannot do.
func checkCSRF(r *http.Request) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	c, err := r.Cookie(CSRFCookie)
	h := r.Header.Get(CSRFHeader)
	if err != nil || h == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(h)) != 1 {
		return &core.Error{Kind: core.KindForbidden, Code: "csrf", Message: "missing or wrong " + CSRFHeader + " header"}
	}
	return nil
}

func (s *Server) clientIP(r *http.Request) string {
	if s.opt.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// The last entry is the one our proxy added.
			if ip := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) secure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return s.opt.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) cookiePath() string {
	if s.base == "" {
		return "/"
	}
	return s.base + "/"
}

func (s *Server) setSessionCookies(w http.ResponseWriter, r *http.Request, token string) {
	maxAge := int(s.svc.SessionMax / time.Second)
	csrf := make([]byte, 24)
	rand.Read(csrf) //nolint:errcheck
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: s.cookiePath(), MaxAge: maxAge,
		HttpOnly: true, Secure: s.secure(r), SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: CSRFCookie, Value: base64.RawURLEncoding.EncodeToString(csrf), Path: s.cookiePath(),
		MaxAge: maxAge, Secure: s.secure(r), SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookies(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{SessionCookie, CSRFCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: s.cookiePath(), MaxAge: -1, Secure: s.secure(r),
			SameSite: http.SameSiteStrictMode, HttpOnly: name == SessionCookie})
	}
}

// decode reads a JSON body into v, rejecting unknown fields.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return &core.Error{Kind: core.KindInvalid, Code: "empty_body", Message: "the request body is empty"}
		}
		return &core.Error{Kind: core.KindInvalid, Code: "bad_json", Message: "invalid JSON: " + err.Error()}
	}
	return nil
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, &core.Error{Kind: core.KindNotFound, Code: "not_found", Message: "not found"}
	}
	return id, nil
}

func queryInt(r *http.Request, name string) int {
	n, _ := strconv.Atoi(r.URL.Query().Get(name))
	return n
}

func queryInt64(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	return n
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v) //nolint:errcheck
}

// statusOf maps error kinds to HTTP status codes.
func statusOf(e *core.Error) int {
	switch e.Kind {
	case core.KindInvalid:
		return http.StatusBadRequest
	case core.KindUnauthorized:
		return http.StatusUnauthorized
	case core.KindForbidden:
		return http.StatusForbidden
	case core.KindNotFound:
		return http.StatusNotFound
	case core.KindConflict:
		return http.StatusConflict
	case core.KindLimit:
		if e.Code == "locked" {
			return http.StatusTooManyRequests
		}
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var e *core.Error
	if errors.As(err, &e) {
		writeJSON(w, statusOf(e), e)
		return
	}
	s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	if errors.Is(err, context.DeadlineExceeded) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the server is busy; try again", "code": "busy"})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error", "code": "internal"})
}

type writerKey struct{}

// responseWriterOf returns the response writer of a request handled by
// authed, for handlers that need more time to read a large upload.
func responseWriterOf(r *http.Request) http.ResponseWriter {
	w, _ := r.Context().Value(writerKey{}).(http.ResponseWriter)
	return w
}
