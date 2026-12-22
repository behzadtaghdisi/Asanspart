package api

import (
	"context"
	"errors"
	"github.com/behzadtaghdisi/asanspart/internal/panel/subpage"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"sort"
	"time"

	"encoding/base64"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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
	m.HandleFunc("GET /api/nodes/{id}/setup", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return s.svc.NodeSetup(r.Context(), a, id)
	}))
	m.HandleFunc("POST /api/nodes/{id}/actions/{action}", s.authed(s.nodeAction))

	m.HandleFunc("GET /api/hosts", s.authed(s.listHosts))
	m.HandleFunc("POST /api/hosts", s.authed(s.createHost))
	m.HandleFunc("PUT /api/hosts/{id}", s.authed(s.updateHost))
	m.HandleFunc("POST /api/hosts/order", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		var in struct {
			IDs []int64 `json:"ids"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return nil, s.svc.OrderHosts(r.Context(), a, in.IDs)
	}))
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
	if _, err := s.svc.GetNode(r.Context(), a, id); err != nil {
		return nil, err
	}
	// Stop Xray on the node first, so its users are cut off; a node that
	// cannot be reached is deleted anyway.
	if s.opt.Nodes != nil && a.Scope(policy.NodesManage) != policy.ScopeNone {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		if err := s.opt.Nodes.NodeAction(ctx, id, "stop"); err != nil {
			s.log.Warn("stop node before delete", "node", id, "error", err)
		}
		cancel()
	}
	return nil, s.svc.DeleteNode(r.Context(), a, id)
}

func (s *Server) nodeAction(r *http.Request, a *core.Actor) (any, error) {
	if a.Scope(policy.NodesManage) == policy.ScopeNone {
		return nil, &core.Error{Kind: core.KindForbidden, Code: "forbidden", Message: "you may not manage nodes"}
	}
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	action := r.PathValue("action")
	switch action {
	case "sync", "restart-xray", "restart-service", "update", "openvpn-install", "openvpn-uninstall",
		"singbox-install", "singbox-update", "singbox-uninstall":
	default:
		return nil, &core.Error{Kind: core.KindNotFound, Code: "not_found", Message: "unknown action"}
	}
	if s.opt.Nodes == nil {
		return nil, &core.Error{Kind: core.KindInvalid, Code: "unavailable", Message: "node actions are not available"}
	}
	if err := s.opt.Nodes.NodeAction(r.Context(), id, action); err != nil {
		if errors.Is(err, core.ErrNodeNotFound) {
			return nil, err
		}
		return nil, &core.Error{Kind: core.KindInvalid, Code: "node_unreachable", Message: err.Error()}
	}
	_ = s.svc.AuditNodeAction(r.Context(), a, id, action)
	return map[string]string{"status": "ok"}, nil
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

// subToken returns the token when path is a subscription link, under the
// subscription path, one of its aliases in the config file, or a path set on
// the subscription settings page.
func (s *Server) subToken(ctx context.Context, path string) (string, bool) {
	for _, prefix := range s.subPrefixes(ctx) {
		if prefix == "/" {
			prefix = ""
		}
		rest, ok := strings.CutPrefix(path, prefix+"/")
		if ok && subTokenRe.MatchString(rest) {
			return rest, true
		}
	}
	return "", false
}

// subPrefixes are every path that serves subscriptions, the longest first so
// "/api/sub" wins over "/".
func (s *Server) subPrefixes(ctx context.Context) []string {
	list := append([]string{s.subPrefix}, s.opt.SubPathAliases...)
	if st, err := s.svc.SubscriptionSettings(ctx); err == nil {
		if st.LinkPath != "" {
			list = append(list, st.LinkPath)
		}
		list = append(list, st.ExtraPaths...)
	}
	sort.SliceStable(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	return list
}

// linkPrefix is the path new links use: the one set in the panel, else the
// config file's.
func (s *Server) linkPrefix(ctx context.Context) string {
	if st, err := s.svc.SubscriptionSettings(ctx); err == nil && st.LinkPath != "" {
		return st.LinkPath
	}
	return s.subPrefix
}

// subURL is the link a user's apps use, as shown on the subscription page.
func (s *Server) subURL(r *http.Request, token string) string {
	prefix := s.linkPrefix(r.Context())
	if prefix == "/" {
		prefix = ""
	}
	if s.opt.SubBaseURL != "" {
		return strings.TrimSuffix(s.opt.SubBaseURL, "/") + prefix + "/" + token
	}
	scheme := "http"
	if r.TLS != nil || (s.opt.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host + prefix + "/" + token
}

// subscription serves a user's subscription: base64 of the share links, with
// the headers client apps read for traffic, expiry, refresh interval and the
// announcement. A browser gets a page instead.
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
	set, err := s.svc.SubscriptionSettings(r.Context())
	if err != nil {
		s.log.Error("subscription settings", "error", err)
	}
	u := sub.User
	// ?file=N downloads one of the user's WireGuard or OpenVPN files.
	if f := r.URL.Query().Get("file"); f != "" {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n >= len(sub.Files) || sub.Blocked != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		file := sub.Files[n]
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file.Name}))
		w.Write([]byte(file.Content)) //nolint:errcheck
		return
	}
	// The device limit counts the apps that fetch the link (browsers that
	// open the page do not count).
	wantsPage := set.Page && subpage.WantsPage(r)
	if sub.Blocked == "" && !wantsPage {
		d := core.Device{HWID: strings.TrimSpace(r.Header.Get("X-Hwid")), Platform: r.Header.Get("X-Device-Os"),
			OSVersion: r.Header.Get("X-Ver-Os"), Model: r.Header.Get("X-Device-Model"), UserAgent: r.UserAgent(), IP: s.clientIP(r)}
		switch v, err := s.svc.CheckDevice(r.Context(), u, d, set.RequireHWID); {
		case err != nil:
			s.log.Error("subscription device", "error", err)
		case v == core.DeviceOverLimit:
			sub.Blocked = core.ExpandTemplate(set.Messages.WithDefaults().DeviceLimit, s.svc.TemplateValues(u, s.subURL(r, token)))
			sub.Links = []string{core.Placeholder(sub.Blocked)}
		case v == core.DeviceUnknown:
			sub.Blocked = core.ExpandTemplate(set.Messages.WithDefaults().NoDeviceID, s.svc.TemplateValues(u, s.subURL(r, token)))
			sub.Links = []string{core.Placeholder(sub.Blocked)}
		}
	}
	// Placeholders such as {{USERNAME}} and {{DAYS_LEFT}} work in every text.
	vars := s.svc.TemplateValues(u, s.subURL(r, token))
	expand := func(t string) string { return core.ExpandTemplate(t, vars) }
	title := expand(set.Title)
	// A reseller's own brand names the subscription of its users.
	brand, _ := s.svc.BrandingOf(r.Context(), u.OwnerID)
	if brand.Reseller && brand.Name != "" {
		title = brand.Name
	}
	if title == "" {
		title = s.opt.SubTitle
	}
	if title == "" {
		title = u.Username
	}
	set.Announce, set.PageNote = expand(set.Announce), expand(set.PageNote)
	set.SupportURL, set.WebPageURL = expand(set.SupportURL), expand(set.WebPageURL)
	links := sub.Links
	if prefix := expand(set.RemarkPrefix); prefix != "" && sub.Blocked == "" {
		links = make([]string, len(sub.Links))
		for i, l := range sub.Links {
			if h := strings.LastIndex(l, "#"); h >= 0 {
				l = l[:h+1] + strings.ReplaceAll(url.QueryEscape(prefix), "+", "%20") + l[h+1:]
			}
			links[i] = l
		}
	}

	if wantsPage {
		var daily []subpage.Day
		if usage, err := s.svc.UserUsageOf(r.Context(), u.ID, 14); err == nil {
			for _, d := range usage.Daily {
				daily = append(daily, subpage.Day{Day: d.Day, UpBytes: d.UpBytes, DownBytes: d.DownBytes})
			}
		}
		var files []subpage.File
		if sub.Blocked == "" {
			for i, f := range sub.Files {
				files = append(files, subpage.File{Name: f.Name, Kind: f.Kind, URL: s.subURL(r, token) + "?file=" + strconv.Itoa(i),
					Content: f.Content, Username: f.Username, Password: f.Password})
			}
		}
		err := subpage.Render(w, subpage.Data{Daily: daily, BrandLogo: brand.Logo, Files: files,
			Lang: set.PageLang, Title: title, Username: u.Username, Status: string(u.Status), Blocked: sub.Blocked,
			UsedBytes: u.TrafficUsedBytes, LimitBytes: u.TrafficLimitBytes, ExpireAt: u.ExpireAt, HoldDays: u.HoldDays,
			Announce: set.Announce, Note: set.PageNote, SubURL: s.subURL(r, token), Links: pageLinks(sub, links),
			SupportURL: set.SupportURL, WebPageURL: set.WebPageURL,
		})
		if err != nil {
			s.log.Error("subscription page", "error", err)
		}
		return
	}

	if set.Announce != "" && set.AnnounceAsConfig && sub.Blocked == "" {
		links = append([]string{core.Placeholder("📣 " + set.Announce)}, links...)
	}
	var expire int64
	if u.ExpireAt != nil {
		expire = u.ExpireAt.Unix()
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", u.TrafficUsedBytes, u.TrafficLimitBytes, expire))
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title)))
	h.Set("Profile-Update-Interval", strconv.Itoa(max(set.UpdateHours, 1)))
	if set.Announce != "" {
		h.Set("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte(set.Announce)))
	}
	if set.SupportURL != "" {
		h.Set("Support-Url", set.SupportURL)
	}
	if set.WebPageURL != "" {
		h.Set("Profile-Web-Page-Url", set.WebPageURL)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))) //nolint:errcheck
	}
}

// pageLinks leaves the placeholder out of the page; the page says why.
func pageLinks(sub *core.Subscription, links []string) []string {
	if sub.Blocked != "" {
		return nil
	}
	return links
}
