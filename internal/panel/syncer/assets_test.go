package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"

	"github.com/behzadtaghdisi/asanspart/internal/auth"
	"github.com/behzadtaghdisi/asanspart/internal/core"
	"github.com/behzadtaghdisi/asanspart/internal/db/dbtest"
	"github.com/behzadtaghdisi/asanspart/internal/node/agent"
)

// TestGeoFilesReachNodes is the case of a profile whose routing uses
// geoip: the node cannot start Xray until geoip.dat is there, and a file
// uploaded in the panel reaches the node at the next sync.
func TestGeoFilesReachNodes(t *testing.T) {
	pool := dbtest.New(t)
	box, _ := auth.NewSecretBox(make([]byte, 32))
	svc := core.New(pool, box)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.EnsureBuiltinRoles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateOwner(ctx, "owner", "owner-password-1"); err != nil {
		t.Fatal(err)
	}
	var ownerID int64
	pool.QueryRow(ctx, "SELECT id FROM admins").Scan(&ownerID) //nolint:errcheck
	owner, _ := svc.ActorFor(ctx, ownerID)

	dir, apiPort := t.TempDir(), freePort(t)
	key, err := agent.Init(dir, apiPort)
	if err != nil {
		t.Fatal(err)
	}
	node, err := agent.New(agent.Config{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)

	profile, err := svc.CreateProfile(ctx, owner, core.ProfileInput{Name: "geo", Config: json.RawMessage(fmt.Sprintf(`{
		"inbounds": [{"tag": "v", "listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"decryption": "none"}}],
		"outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
		"routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]}}`, freePort(t)))})
	if err != nil {
		t.Fatal(err)
	}
	n, err := svc.CreateNode(ctx, owner, core.NodeInput{Name: "n", Address: "127.0.0.1", Key: key.Encode(), ProfileID: &profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	s := New(svc, nil)

	s.Tick(ctx)
	got, _ := svc.GetNode(ctx, owner, n.ID)
	if !strings.Contains(got.LastError, "geoip") {
		t.Fatalf("without geoip.dat the node must report it: %q", got.LastError)
	}
	if got.System == nil || got.System.Cores == 0 || got.System.MemTotal == 0 {
		t.Fatalf("the node reports its server: %+v", got.System)
	}

	geo, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{
		CountryCode: "PRIVATE",
		Cidr:        []*router.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}, {Ip: []byte{192, 168, 0, 0}, Prefix: 16}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	asset, err := svc.PutAsset(ctx, owner, "geoip.dat", geo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PutAsset(ctx, owner, "../evil", geo); err == nil {
		t.Fatal("a path in the name must be refused")
	}

	s.Tick(ctx)
	got, _ = svc.GetNode(ctx, owner, n.ID)
	if got.LastError != "" || !got.Connected {
		t.Fatalf("after the upload the node must start: %q", got.LastError)
	}
	b, err := os.ReadFile(filepath.Join(dir, agent.AssetsDir, "geoip.dat"))
	if err != nil || len(b) != len(geo) {
		t.Fatalf("file on the node: %d bytes, %v", len(b), err)
	}

	// Nothing is sent again when the node already has the same file.
	before, _ := os.Stat(filepath.Join(dir, agent.AssetsDir, "geoip.dat"))
	time.Sleep(20 * time.Millisecond)
	s.Tick(ctx)
	after, _ := os.Stat(filepath.Join(dir, agent.AssetsDir, "geoip.dat"))
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("an unchanged file was sent again")
	}
	list, _ := svc.ListAssets(ctx, owner)
	if len(list) != 1 || list[0].SHA256 != asset.SHA256 {
		t.Fatalf("assets %+v", list)
	}
}
