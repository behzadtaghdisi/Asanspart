package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/behzadtaghdisi/asanspart/internal/policy"
)

// Asset is a file the nodes keep next to Xray, such as geoip.dat. Xray rules
// use them by name: "geoip:ir" reads geoip.dat, "ext:iran.dat:ir" reads
// iran.dat.
type Asset struct {
	Name      string    `json:"name"`
	SHA256    string    `json:"sha256"`
	SizeBytes int64     `json:"sizeBytes"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// MaxAssetBytes limits one file.
const MaxAssetBytes = 128 << 20

var assetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// CanManageInbounds reports whether a may change profiles and outbounds.
func (s *Service) CanManageInbounds(a *Actor) error { return s.canManageInbounds(a) }

func (s *Service) canManageInbounds(a *Actor) error {
	if a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return errForbidden("you may not manage inbounds")
	}
	return nil
}

// ListAssets returns the files the panel sends to nodes.
func (s *Service) ListAssets(ctx context.Context, a *Actor) ([]Asset, error) {
	if a.Scope(policy.InboundsView) == policy.ScopeNone && a.Scope(policy.InboundsManage) == policy.ScopeNone {
		return nil, errForbidden("you may not see inbounds")
	}
	rows, err := s.DB.Query(ctx, "SELECT name, sha256, size_bytes, updated_at FROM assets ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var x Asset
		if err := rows.Scan(&x.Name, &x.SHA256, &x.SizeBytes, &x.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PutAsset stores a file; every node receives it at its next sync.
func (s *Service) PutAsset(ctx context.Context, a *Actor, name string, content []byte) (*Asset, error) {
	if err := s.canManageInbounds(a); err != nil {
		return nil, err
	}
	if !assetNameRe.MatchString(name) {
		return nil, errInvalid("name", "invalid", "use letters, digits, '.', '-' or '_', such as geoip.dat")
	}
	if len(content) == 0 {
		return nil, errInvalid("file", "empty", "the file is empty")
	}
	if len(content) > MaxAssetBytes {
		return nil, errInvalid("file", "too_large", fmt.Sprintf("the file is larger than %d MB", MaxAssetBytes>>20))
	}
	sum := sha256.Sum256(content)
	x := &Asset{Name: name, SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(content)), UpdatedAt: s.now()}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO assets (name, content, sha256, size_bytes, updated_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET content = EXCLUDED.content, sha256 = EXCLUDED.sha256,
			size_bytes = EXCLUDED.size_bytes, updated_at = EXCLUDED.updated_at`, x.Name, content, x.SHA256, x.SizeBytes, x.UpdatedAt); err != nil {
			return err
		}
		return audit(ctx, tx, a, "asset.put", "asset", name, name, map[string]any{"sizeBytes": x.SizeBytes, "sha256": x.SHA256})
	})
	if err != nil {
		return nil, err
	}
	return x, nil
}

// errPrivateAddress is why publicClient refuses to connect.
var errPrivateAddress = errors.New("only the owner may download from a private or local address")

// publicOnly refuses connections to this server and its private networks.
// It sees the address after DNS, and again after every redirect.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errPrivateAddress
	}
	ip := ap.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || sharedRange.Contains(ip) {
		return errPrivateAddress
	}
	return nil
}

// sharedRange is carrier-grade NAT space, which some clouds use for their
// internal services.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// publicClient downloads for accounts below the owner, who could otherwise
// make the panel's server call its own services (SSRF).
var publicClient = &http.Client{Transport: &http.Transport{
	DialContext:         (&net.Dialer{Timeout: 15 * time.Second, Control: publicOnly}).DialContext,
	TLSHandshakeTimeout: 15 * time.Second,
	ForceAttemptHTTP2:   true,
}}

// FetchAsset downloads a file from a URL into the panel, for example the
// latest geoip.dat from GitHub, so nodes that cannot reach it still get it.
func (s *Service) FetchAsset(ctx context.Context, a *Actor, name, url string) (*Asset, error) {
	if err := s.canManageInbounds(a); err != nil {
		return nil, err
	}
	if !regexp.MustCompile(`^https?://`).MatchString(url) {
		return nil, errInvalid("url", "invalid", "the address must start with http:// or https://")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errInvalid("url", "invalid", err.Error())
	}
	client := http.DefaultClient
	if !a.Owner {
		client = publicClient
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errInvalid("url", "unreachable", "download failed: "+err.Error())
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errInvalid("url", "unreachable", "download failed: "+res.Status)
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, MaxAssetBytes+1))
	if err != nil {
		return nil, errInvalid("url", "unreachable", "download failed: "+err.Error())
	}
	return s.PutAsset(ctx, a, name, content)
}

// DeleteAsset stops sending a file. Nodes keep the copy they have.
func (s *Service) DeleteAsset(ctx context.Context, a *Actor, name string) error {
	if err := s.canManageInbounds(a); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM assets WHERE name = $1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound("file")
		}
		return audit(ctx, tx, a, "asset.delete", "asset", name, name, nil)
	})
}

// AssetHashes returns name → SHA-256 of every file, for the syncer.
func (s *Service) AssetHashes(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.Query(ctx, "SELECT name, sha256 FROM assets")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, h string
		if err := rows.Scan(&n, &h); err != nil {
			return nil, err
		}
		out[n] = h
	}
	return out, rows.Err()
}

// AssetContent returns one file's bytes, for the syncer.
func (s *Service) AssetContent(ctx context.Context, name string) ([]byte, string, error) {
	var content []byte
	var sum string
	err := s.DB.QueryRow(ctx, "SELECT content, sha256 FROM assets WHERE name = $1", name).Scan(&content, &sum)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", errNotFound("file")
	}
	return content, sum, err
}
