package engine

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Xray leaves its TUN interfaces behind when it stops; a restart must remove
// them (and nothing else), or the next start fails with "device busy".
func TestFreeTuns(t *testing.T) {
	dir := t.TempDir()
	mine := []string{ovpnDev("openvpn"), ovpnDev("ovpn-tcp")}
	for _, n := range append([]string{"eth0", "lo", "tun0", "wg0"}, mine...) {
		if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldDir, oldRun := netClassDir, runIP
	defer func() { netClassDir, runIP = oldDir, oldRun }()
	netClassDir = dir
	busy := 1 // the first try fails, as while the kernel lets go of it
	var deleted []string
	runIP = func(args ...string) error {
		if len(args) != 4 || strings.Join(args[:3], " ") != "link del dev" {
			t.Fatalf("ip %v", args)
		}
		if busy > 0 {
			busy--
			return errors.New("busy")
		}
		deleted = append(deleted, args[3])
		return os.Remove(filepath.Join(dir, args[3]))
	}
	freeTuns()
	slices.Sort(deleted)
	slices.Sort(mine)
	if !slices.Equal(deleted, mine) {
		t.Fatalf("deleted %v, want %v", deleted, mine)
	}
	for _, n := range []string{"eth0", "lo", "tun0", "wg0"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("%s is gone", n)
		}
	}
}

func TestOvpnDevName(t *testing.T) {
	d := ovpnDev("a very long OpenVPN inbound tag that would not fit")
	if len(d) > 15 || !strings.HasPrefix(d, tunPrefix) {
		t.Fatalf("interface name %q", d)
	}
}
