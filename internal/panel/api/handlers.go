package api

import (
	"net/http"
	"strings"

	"github.com/behzadtaghdisi/asanspart/internal/buildinfo"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/outbound"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// list is the shape of paged list responses.
type list[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

// --- sign-in ---------------------------------------------------------------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	res, err := s.svc.Login(r.Context(), in.Username, in.Password, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	s.setSessionCookies(w, r, res.Token)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) verify2FA(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		s.writeError(w, r, &core.Error{Kind: core.KindUnauthorized, Code: "no_pending_login", Message: "sign in with your password first"})
		return
	}
	if err := checkCSRF(r); err != nil {
		s.writeError(w, r, err)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.svc.VerifyMFA(r.Context(), c.Value, in.Code, s.clientIP(r)); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		if err := checkCSRF(r); err != nil {
			s.writeError(w, r, err)
			return
		}
		if err := s.svc.Logout(r.Context(), c.Value); err != nil {
			s.writeError(w, r, err)
			return
		}
	}
	s.clearSessionCookies(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(r *http.Request, a *core.Actor) (any, error) {
	v, err := s.svc.AccountOverview(r.Context(), a, a.ID)
	if err != nil {
		return nil, err
	}
	brand, err := s.svc.BrandingOf(r.Context(), a.ID)
	if err != nil {
		return nil, err
	}
	return struct {
		*core.AccountView
		Via      string        `json:"via"`
		SubPath  string        `json:"subPath"`
		SubBase  string        `json:"subBase,omitempty"`
		Version  string        `json:"version"`
		Branding core.Branding `json:"branding"`
	}{v, a.Via, s.linkPrefix(r.Context()), strings.TrimSuffix(s.opt.SubBaseURL, "/"), buildinfo.Version, brand}, nil
}

// --- own account -------------------------------------------------------------

func (s *Server) changePassword(r *http.Request, a *core.Actor) (any, error) {
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return nil, s.svc.ChangePassword(r.Context(), a, in.CurrentPassword, in.NewPassword)
}

func (s *Server) setup2FA(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.BeginTOTP(r.Context(), a)
}

func (s *Server) enable2FA(r *http.Request, a *core.Actor) (any, error) {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	codes, err := s.svc.EnableTOTP(r.Context(), a, in.Code)
	if err != nil {
		return nil, err
	}
	return map[string]any{"recoveryCodes": codes}, nil
}

func (s *Server) disable2FA(r *http.Request, a *core.Actor) (any, error) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return nil, s.svc.DisableTOTP(r.Context(), a, in.Password)
}

func (s *Server) recoveryCodes(r *http.Request, a *core.Actor) (any, error) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	codes, err := s.svc.NewRecoveryCodes(r.Context(), a, in.Password)
	if err != nil {
		return nil, err
	}
	return map[string]any{"recoveryCodes": codes}, nil
}

func (s *Server) sessions(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.Sessions(r.Context(), a)
}

func (s *Server) revokeSession(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.RevokeSession(r.Context(), a, id)
}

func (s *Server) revokeOthers(r *http.Request, a *core.Actor) (any, error) {
	return nil, s.svc.RevokeOtherSessions(r.Context(), a)
}

func (s *Server) tokens(r *http.Request, a *core.Actor) (any, error) {
	items, err := s.svc.APITokens(r.Context(), a)
	if items == nil && err == nil {
		return []core.APIToken{}, nil
	}
	return items, err
}

func (s *Server) createToken(r *http.Request, a *core.Actor) (any, error) {
	var in core.APITokenInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	token, info, err := s.svc.CreateAPIToken(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{map[string]any{"token": token, "info": info}}, nil
}

func (s *Server) deleteToken(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteAPIToken(r.Context(), a, id)
}

// --- roles ------------------------------------------------------------------

func (s *Server) listRoles(r *http.Request, a *core.Actor) (any, error) {
	roles, err := s.svc.ListRoles(r.Context(), a)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": roles, "permissions": permissionCatalog()}, nil
}

// permissionCatalog lists every permission and the scopes it can take, for
// the role editor.
func permissionCatalog() []map[string]any {
	var out []map[string]any
	for _, p := range policy.AllPermissions() {
		out = append(out, map[string]any{"permission": p, "scopes": policy.ScopesFor(p)})
	}
	return out
}

func (s *Server) createRole(r *http.Request, a *core.Actor) (any, error) {
	var in core.RoleInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	role, err := s.svc.CreateRole(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{role}, nil
}

func (s *Server) getRole(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.svc.GetRole(r.Context(), a, id)
}

func (s *Server) updateRole(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.RoleInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdateRole(r.Context(), a, id, in)
}

func (s *Server) deleteRole(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteRole(r.Context(), a, id)
}

// --- panel accounts ----------------------------------------------------------

func (s *Server) listAdmins(r *http.Request, a *core.Actor) (any, error) {
	items, total, err := s.svc.ListAdmins(r.Context(), a, core.Page{Limit: queryInt(r, "limit"), Offset: queryInt(r, "offset")})
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []*core.Admin{}
	}
	return list[*core.Admin]{items, total}, nil
}

func (s *Server) createAdmin(r *http.Request, a *core.Actor) (any, error) {
	var in core.AdminInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	x, err := s.svc.CreateAdmin(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{x}, nil
}

func (s *Server) getAdmin(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.svc.GetAdmin(r.Context(), a, id)
}

func (s *Server) updateAdmin(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.AdminPatch
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdateAdmin(r.Context(), a, id, in)
}

func (s *Server) deleteAdmin(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var opt core.DeleteAdminOptions
	if r.ContentLength != 0 {
		if err := decode(r, &opt); err != nil {
			return nil, err
		}
	}
	return nil, s.svc.DeleteAdmin(r.Context(), a, id, opt)
}

func (s *Server) adminOverview(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.svc.AccountOverview(r.Context(), a, id)
}

func (s *Server) adminLedger(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	entries, err := s.svc.Ledger(r.Context(), a, id, core.Page{Limit: queryInt(r, "limit"), Offset: queryInt(r, "offset")})
	if entries == nil && err == nil {
		entries = []core.LedgerEntry{}
	}
	return entries, err
}

func (s *Server) topUpAdmin(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.TopUp
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.TopUpAdmin(r.Context(), a, id, in)
}

func (s *Server) setAdminPassword(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return nil, s.svc.SetAdminPassword(r.Context(), a, id, in.Password)
}

func (s *Server) resetAdmin2FA(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.ResetAdminTOTP(r.Context(), a, id)
}

// --- groups and plans ---------------------------------------------------------

func (s *Server) listGroups(r *http.Request, a *core.Actor) (any, error) {
	groups, err := s.svc.ListGroups(r.Context(), a)
	if groups == nil && err == nil {
		groups = []*core.Group{}
	}
	return groups, err
}

func (s *Server) createGroup(r *http.Request, a *core.Actor) (any, error) {
	var in core.GroupInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	g, err := s.svc.CreateGroup(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{g}, nil
}

func (s *Server) updateGroup(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.GroupInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdateGroup(r.Context(), a, id, in)
}

func (s *Server) deleteGroup(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteGroup(r.Context(), a, id)
}

func (s *Server) listPlans(r *http.Request, a *core.Actor) (any, error) {
	plans, err := s.svc.ListPlans(r.Context(), a)
	if plans == nil && err == nil {
		plans = []*core.Plan{}
	}
	return plans, err
}

func (s *Server) createPlan(r *http.Request, a *core.Actor) (any, error) {
	var in core.PlanInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	p, err := s.svc.CreatePlan(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	return created{p}, nil
}

func (s *Server) updatePlan(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.PlanInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.svc.UpdatePlan(r.Context(), a, id, in)
}

func (s *Server) deletePlan(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeletePlan(r.Context(), a, id)
}

// --- users ------------------------------------------------------------------

func (s *Server) listUsers(r *http.Request, a *core.Actor) (any, error) {
	q := r.URL.Query()
	users, total, err := s.svc.ListUsers(r.Context(), a, core.UserFilter{
		Status:  q.Get("status"),
		OwnerID: queryInt64(r, "ownerId"),
		GroupID: queryInt64(r, "groupId"),
		PlanID:  queryInt64(r, "planId"),
		Search:  q.Get("search"),
		Tag:     q.Get("tag"),
		Sort:    q.Get("sort"),
		Page:    core.Page{Limit: queryInt(r, "limit"), Offset: queryInt(r, "offset")},
	})
	if err != nil {
		return nil, err
	}
	s.withURLs(r, users...)
	return list[*core.User]{users, total}, nil
}

// withURLs fills in users' subscription links.
func (s *Server) withURLs(r *http.Request, users ...*core.User) {
	for _, u := range users {
		if u != nil {
			u.SubscriptionURL = s.subURL(r, u.SubToken)
		}
	}
}

// oneUser fills in the link of a user an operation returned.
func (s *Server) oneUser(r *http.Request, u *core.User, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	s.withURLs(r, u)
	return u, nil
}

func (s *Server) createUser(r *http.Request, a *core.Actor) (any, error) {
	var in core.UserInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	u, err := s.svc.CreateUser(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	s.withURLs(r, u)
	return created{u}, nil
}

func (s *Server) createUsers(r *http.Request, a *core.Actor) (any, error) {
	var in core.BatchInput
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	users, err := s.svc.CreateUsers(r.Context(), a, in)
	if err != nil {
		return nil, err
	}
	s.withURLs(r, users...)
	return created{list[*core.User]{users, len(users)}}, nil
}

func (s *Server) getUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	u, err := s.svc.GetUser(r.Context(), a, id)
	return s.oneUser(r, u, err)
}

func (s *Server) updateUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.UserPatch
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	u, err := s.svc.UpdateUser(r.Context(), a, id, in)
	return s.oneUser(r, u, err)
}

func (s *Server) deleteUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return nil, s.svc.DeleteUser(r.Context(), a, id)
}

func (s *Server) extendUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in core.Extend
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	u, err := s.svc.ExtendUser(r.Context(), a, id, in)
	return s.oneUser(r, u, err)
}

func (s *Server) resetUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	u, err := s.svc.ResetUserTraffic(r.Context(), a, id)
	return s.oneUser(r, u, err)
}

func (s *Server) revokeUser(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	u, err := s.svc.RevokeUser(r.Context(), a, id)
	return s.oneUser(r, u, err)
}

// --- activity log and tools -------------------------------------------------------

func (s *Server) listAudit(r *http.Request, a *core.Actor) (any, error) {
	return s.svc.ListAudit(r.Context(), a, core.AuditFilter{
		AdminID: queryInt64(r, "adminId"),
		Action:  r.URL.Query().Get("action"),
		Before:  queryInt64(r, "before"),
		Limit:   queryInt(r, "limit"),
	})
}

// parseOutbound is the "add outbound" box: it recognizes links, subscriptions
// and core JSON and returns the parsed settings for the admin to check.
func (s *Server) parseOutbound(r *http.Request, a *core.Actor) (any, error) {
	if a.Scope(policy.OutboundsManage) == policy.ScopeNone {
		return nil, &core.Error{Kind: core.KindForbidden, Code: "forbidden", Message: "you may not manage outbounds"}
	}
	var in struct {
		Input string `json:"input"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Input) == "" {
		return nil, &core.Error{Kind: core.KindInvalid, Code: "empty", Field: "input", Message: "paste a link, a subscription or a config"}
	}
	items := outbound.Analyze(in.Input)
	if items == nil {
		items = []outbound.Analysis{}
	}
	return map[string]any{"items": items}, nil
}

// userConnections returns where a user is connected from right now, per
// node, as the nodes last reported.
func (s *Server) userConnections(r *http.Request, a *core.Actor) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	if _, err := s.svc.GetUser(r.Context(), a, id); err != nil {
		return nil, err
	}
	if s.opt.Nodes == nil {
		return []core.UserConnection{}, nil
	}
	conns := s.opt.Nodes.UserConnections(id)
	if len(conns) > 0 {
		names := map[int64]string{}
		if targets, err := s.svc.NodeTargets(r.Context()); err == nil {
			for _, t := range targets {
				names[t.ID] = t.Name
			}
		}
		for i := range conns {
			conns[i].NodeName = names[conns[i].NodeID]
		}
	}
	return conns, nil
}
