package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/node/nodeapi"
	"github.com/behzadtaghdisi/asanspart/internal/node/psiphon"
	"github.com/behzadtaghdisi/asanspart/internal/probe"
	"github.com/behzadtaghdisi/asanspart/internal/snitest"
	"github.com/behzadtaghdisi/asanspart/internal/warp"
)

// via says where a test or registration ran.
type via struct {
	Kind   string `json:"kind"` // "node" or "panel"
	NodeID int64  `json:"nodeId,omitempty"`
	Name   string `json:"name,omitempty"`
}

// pickNode returns the node to use: the one asked for, or the oldest
// connected one; ok is false when there is none.
func (s *Server) pickNode(ctx context.Context, want *int64) (core.NodeTarget, bool, error) {
	if s.opt.Nodes == nil {
		return core.NodeTarget{}, false, nil
	}
	nodes, err := s.svc.ConnectedNodes(ctx)
	if err != nil {
		return core.NodeTarget{}, false, err
	}
	for _, n := range nodes {
		if want == nil || n.ID == *want {
			return n, true, nil
		}
	}
	if want != nil {
		return core.NodeTarget{}, false, core.Invalid("nodeId", "not_connected", "that node is not connected")
	}
	return core.NodeTarget{}, false, nil
}

func (s *Server) outboundRoutes() {
	m := s.mux
	// Test an outbound: from a node when one is connected (where users'
	// traffic goes out), otherwise from the panel. Psiphon needs a node.
	m.HandleFunc("POST /api/outbounds/test", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		var in struct {
			Outbound   json.RawMessage `json:"outbound"`
			Psiphon    string          `json:"psiphon"`
			PsiphonAny bool            `json:"psiphonAny"`
			NodeID     *int64          `json:"nodeId"`
			FromPanel  bool            `json:"fromPanel"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		isPsiphon := in.Psiphon != "" || in.PsiphonAny
		if !isPsiphon && len(in.Outbound) == 0 {
			return nil, core.Invalid("outbound", "required", "send an outbound or a Psiphon country")
		}
		// A Psiphon outbound in a profile is tested as its tunnel.
		if !isPsiphon {
			var ob struct {
				Asp map[string]any `json:"_asp"`
			}
			json.Unmarshal(in.Outbound, &ob) //nolint:errcheck
			if k, _ := ob.Asp["kind"].(string); k == "psiphon" {
				c, _ := ob.Asp["country"].(string)
				in.Psiphon, in.PsiphonAny, isPsiphon = c, c == "", true
			}
		}
		ctx := r.Context()
		if !in.FromPanel {
			n, ok, err := s.pickNode(ctx, in.NodeID)
			if err != nil {
				return nil, err
			}
			if ok {
				timeout := 25
				if isPsiphon {
					timeout = 90
				}
				res, err := s.opt.Nodes.Probe(ctx, n.ID, nodeapi.ProbeRequest{Outbound: in.Outbound, Psiphon: in.Psiphon,
					PsiphonAny: in.PsiphonAny, TimeoutSec: timeout})
				if err != nil {
					return nil, core.Invalid("nodeId", "node", n.Name+": "+err.Error())
				}
				return map[string]any{"result": res, "via": via{Kind: "node", NodeID: n.ID, Name: n.Name}}, nil
			}
		}
		if isPsiphon {
			return nil, core.Invalid("psiphon", "no_node", "Psiphon runs on nodes: connect a node first")
		}
		res := probe.Outbound(ctx, in.Outbound, 20*time.Second)
		return map[string]any{"result": res, "via": via{Kind: "panel"}}, nil
	}))

	// The ready list of server names for REALITY.
	m.HandleFunc("GET /api/sni/catalog", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		return map[string]any{"categories": snitest.Categories, "entries": snitest.Catalog}, nil
	}))
	// Test server names, or look for names next to a node: from the node
	// (where users' connections arrive), or from the panel when asked or
	// when no node is connected. Testing from a panel inside Iran also shows
	// which names are filtered there.
	m.HandleFunc("POST /api/sni/test", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		var in struct {
			snitest.Request
			NodeID    *int64 `json:"nodeId"`
			FromPanel bool   `json:"fromPanel"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if len(in.Domains) == 0 && in.Scan == "" {
			return nil, core.Invalid("domains", "required", "send names to test or a range to scan")
		}
		ctx := r.Context()
		if !in.FromPanel {
			n, ok, err := s.pickNode(ctx, in.NodeID)
			if err != nil {
				return nil, err
			}
			if ok {
				rep, err := s.opt.Nodes.SNI(ctx, n.ID, in.Request)
				if err != nil {
					return nil, core.Invalid("nodeId", "node", n.Name+": "+err.Error())
				}
				return map[string]any{"report": rep, "via": via{Kind: "node", NodeID: n.ID, Name: n.Name}}, nil
			}
		}
		ip := ""
		if s.svc.PanelIPs != nil {
			if ips := s.svc.PanelIPs(ctx); len(ips) > 0 {
				ip = ips[0]
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
		defer cancel()
		rep, err := snitest.Run(ctx, in.Request, ip)
		if err != nil {
			return nil, core.Invalid("scan", "invalid", err.Error())
		}
		return map[string]any{"report": rep, "via": via{Kind: "panel"}}, nil
	}))

	// Register WARP: from the panel, or from a node when the panel cannot
	// reach Cloudflare.
	m.HandleFunc("POST /api/outbounds/warp", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		var in struct {
			Tag      string `json:"tag"`
			License  string `json:"license"`
			Endpoint string `json:"endpoint"`
			NodeID   *int64 `json:"nodeId"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Tag = strings.TrimSpace(in.Tag); in.Tag == "" {
			in.Tag = "warp"
		}
		ctx := r.Context()
		var acc *warp.Account
		var err error
		where := via{Kind: "panel"}
		if in.NodeID == nil {
			acc, err = warp.Register(ctx, nil, in.License)
		}
		if acc == nil {
			n, ok, nerr := s.pickNode(ctx, in.NodeID)
			switch {
			case nerr != nil:
				return nil, nerr
			case ok:
				where = via{Kind: "node", NodeID: n.ID, Name: n.Name}
				acc, err = s.opt.Nodes.Warp(ctx, n.ID, in.License)
			case err == nil:
				err = fmt.Errorf("no node is connected to register WARP from")
			}
		}
		if acc == nil || acc.ID == "" {
			return nil, core.Invalid("warp", "register", "could not register WARP: "+err.Error())
		}
		res := map[string]any{"outbound": warp.Outbound(acc, in.Tag, in.Endpoint), "plus": acc.Plus, "via": where}
		if err != nil {
			res["warning"] = err.Error()
		}
		return res, nil
	}))

	// Psiphon: the countries and an outbound per chosen country.
	m.HandleFunc("GET /api/outbounds/psiphon", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		return map[string]any{"countries": psiphon.Countries}, nil
	}))
	m.HandleFunc("POST /api/outbounds/psiphon", s.authed(func(r *http.Request, a *core.Actor) (any, error) {
		if err := s.svc.CanManageInbounds(a); err != nil {
			return nil, err
		}
		var in struct {
			Countries []string `json:"countries"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		out := []any{}
		for _, c := range in.Countries {
			c = strings.ToUpper(strings.TrimSpace(c))
			tag := "psiphon-any"
			if c != "" && c != "ANY" {
				if psiphon.Port(c) == psiphon.BasePort {
					return nil, core.Invalid("countries", "invalid", fmt.Sprintf("Psiphon has no exit in %q", c))
				}
				tag = "psiphon-" + strings.ToLower(c)
			} else {
				c = ""
			}
			out = append(out, PsiphonOutbound(tag, c))
		}
		return map[string]any{"outbounds": out}, nil
	}))
}

// PsiphonOutbound is the Xray outbound for a Psiphon tunnel on the node: a
// SOCKS proxy on the tunnel's local port.
func PsiphonOutbound(tag, country string) map[string]any {
	return map[string]any{
		"tag": tag, "protocol": "socks",
		"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": psiphon.Port(country)}}},
		"_asp":     map[string]any{"kind": "psiphon", "country": country},
	}
}
