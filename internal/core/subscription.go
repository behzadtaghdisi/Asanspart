package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/outbound"
	"github.com/behzadtaghdisi/asanspart/internal/policy"
	"github.com/behzadtaghdisi/asanspart/internal/xrayconf"
)

// Subscription is what a user's subscription link serves.
type Subscription struct {
	User *User
	// Blocked explains why the user cannot connect, or is empty.
	Blocked string
	Links   []string
	// Files are config files for apps that take files rather than links:
	// WireGuard .conf and OpenVPN .ovpn.
	Files []ConfigFile
}

// ConfigFile is one config file of a subscription.
type ConfigFile struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // wireguard or openvpn
	Content string `json:"content"`
	// Username and Password are what OpenVPN apps ask for.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// Placeholder is a link that cannot connect; client apps show its name, so it
// can tell the user something, such as why nothing works.
func Placeholder(name string) string { return placeholder(name) }

func placeholder(name string) string {
	return "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp#" +
		strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
}

// Subscription builds the links of the user with a subscription token.
func (s *Service) Subscription(ctx context.Context, token string) (*Subscription, error) {
	var id int64
	err := s.DB.QueryRow(ctx, "SELECT id FROM users WHERE sub_token = $1", token).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound("subscription")
	}
	if err != nil {
		return nil, err
	}
	u, err := s.getUser(ctx, s.DB, id, false)
	if err != nil {
		return nil, err
	}
	sub := &Subscription{User: u}

	suspended, err := s.suspendedOwners(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	set, err := s.SubscriptionSettings(ctx)
	if err != nil {
		return nil, err
	}
	msg := set.Messages.WithDefaults()
	switch {
	case suspended[u.OwnerID]:
		sub.Blocked = msg.Paused
	case u.Status == policy.StatusDisabled:
		sub.Blocked = msg.Disabled
	case u.Status == policy.StatusExpired:
		sub.Blocked = msg.Expired
	case u.Status == policy.StatusLimited:
		sub.Blocked = msg.Limited
	}
	if sub.Blocked != "" {
		sub.Blocked = ExpandTemplate(sub.Blocked, s.TemplateValues(u, ""))
	}
	if sub.Blocked != "" {
		sub.Links = []string{placeholder(sub.Blocked)}
		return sub, nil
	}

	// The inbounds the user may use that some enabled node runs.
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT i.id, i.tag, i.protocol, i.port, i.network, i.security, i.flow, i.ss_method, i.raw
		FROM user_groups ug
		JOIN groups g ON g.id = ug.group_id AND g.enabled
		JOIN inbounds i ON g.all_inbounds OR EXISTS (SELECT 1 FROM group_inbounds gi WHERE gi.group_id = g.id AND gi.inbound_id = i.id)
		WHERE ug.user_id = $1
		  AND EXISTS (SELECT 1 FROM node_inbounds ni JOIN nodes n ON n.id = ni.node_id AND n.enabled WHERE ni.inbound_id = i.id)
		ORDER BY i.id`, u.ID)
	if err != nil {
		return nil, err
	}
	type inb struct {
		id int64
		in xrayconf.Inbound
	}
	var inbounds []inb
	for rows.Next() {
		var x inb
		var raw []byte
		if err := rows.Scan(&x.id, &x.in.Tag, &x.in.Protocol, &x.in.Port, &x.in.Network, &x.in.Security, &x.in.Flow,
			&x.in.SSMethod, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		x.in.Raw = json.RawMessage(raw)
		inbounds = append(inbounds, x)
	}
	rows.Close()

	client := xrayconf.Client{ID: u.ID, Username: u.Username, UUID: u.VlessUUID, Password: u.TrojanPassword, SSKey: u.SSPassword}
	userVars := s.TemplateValues(u, "")
	for _, x := range inbounds {
		hosts, err := s.hostsFor(ctx, x.id, x.in)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			port := h.Port
			if port == 0 {
				port = x.in.Port
			}
			if x.in.Protocol == xrayconf.OpenVPN {
				if f, err := s.openVPNFile(ctx, &x.in, u, h, port); err == nil {
					sub.Files = append(sub.Files, f)
				}
				continue
			}
			spec, err := xrayconf.ClientSpec(&x.in, client, h.Address, port)
			if err != nil {
				continue // an inbound the panel cannot describe as a link
			}
			applyHost(spec, h)
			// The name: the host's remark, or the remark template for
			// automatic hosts, with the placeholders filled in.
			tmpl := h.Remark
			if h.auto {
				tmpl = set.RemarkTemplate
				if tmpl == "" {
					tmpl = DefaultRemarkTemplate
				}
			}
			linkVars := map[string]string{"NODE": h.nodeName, "INBOUND": x.in.Tag, "TAG": x.in.Tag, "PROTOCOL": x.in.Protocol,
				"TRANSPORT": x.in.Network, "SECURITY": x.in.Security, "COUNTRY": h.nodeCountry, "FLAG": Flag(h.nodeCountry)}
			spec.Remark = ExpandTemplate(tmpl, linkVars, userVars)
			if spec.Remark == "" {
				spec.Remark = x.in.Tag
			}
			obfs := x.in.WGObfs()
			// A disguised WireGuard inbound only works in AmneziaWG apps,
			// which read the .conf file; a wireguard:// link would not
			// connect.
			if link, err := spec.ToLink(); err == nil && obfs == nil {
				sub.Links = append(sub.Links, link)
			}
			if w := spec.WireGuard; w != nil {
				kind := "wireguard"
				if obfs != nil {
					kind = "amneziawg"
				}
				sub.Files = append(sub.Files, ConfigFile{Name: fileName(spec.Remark, len(sub.Files)) + ".conf", Kind: kind,
					Content: xrayconf.WireGuardConf(w.PrivateKey, strings.Join(w.LocalAddress, ", "), w.PeerPublicKey,
						net.JoinHostPort(spec.Server, strconv.Itoa(spec.Port)), w.MTU, x.in.ClientDNS(), obfs)})
			}
		}
	}
	return sub, nil
}

// hostsFor returns an inbound's enabled hosts, or, when it has none, one host
// per enabled node that runs it, at the node's address.
func (s *Service) hostsFor(ctx context.Context, inboundID int64, in xrayconf.Inbound) ([]*Host, error) {
	rows, err := s.DB.Query(ctx, hostSelect+" WHERE inbound_id = $1 AND enabled ORDER BY sort_order, id", inboundID)
	if err != nil {
		return nil, err
	}
	var hosts []*Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if len(hosts) > 0 {
		return hosts, nil
	}
	rows, err = s.DB.Query(ctx, `SELECT n.name, n.address, n.country FROM nodes n JOIN node_inbounds ni ON ni.node_id = n.id
		WHERE ni.inbound_id = $1 AND n.enabled ORDER BY n.sort_order, n.id`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		h := &Host{InboundID: inboundID, auto: true}
		if err := rows.Scan(&h.nodeName, &h.Address, &h.nodeCountry); err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

// applyHost puts a host's overrides on a client spec.
func applyHost(s *outbound.Spec, h *Host) {
	s.Remark = h.Remark
	switch h.Security {
	case "tls":
		if s.TLS == nil {
			s.TLS = &outbound.TLS{ServerName: h.Address}
		}
	case "none":
		if s.TLS != nil && !s.TLS.Reality {
			s.TLS = nil
		}
	}
	if s.TLS != nil {
		if h.SNI != "" {
			s.TLS.ServerName = h.SNI
		}
		if h.Fingerprint != "" {
			s.TLS.Fingerprint = h.Fingerprint
		}
		if h.ALPN != "" && !s.TLS.Reality {
			s.TLS.ALPN = strings.Split(h.ALPN, ",")
		}
		s.TLS.Insecure = s.TLS.Insecure || h.AllowInsecure
	}
	if t := s.Transport; t != nil {
		if h.HostHeader != "" {
			t.Host = h.HostHeader
		}
		if h.Path != "" {
			if t.Type == "grpc" {
				t.ServiceName = h.Path
			} else {
				t.Path = h.Path
			}
		}
	}
}

// fileName makes a config's name safe as a file name.
func fileName(remark string, n int) string {
	var b strings.Builder
	for _, r := range remark {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteRune('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if len(name) > 40 {
		name = name[:40]
	}
	if name == "" {
		name = "config-" + strconv.Itoa(n+1)
	}
	return name
}
