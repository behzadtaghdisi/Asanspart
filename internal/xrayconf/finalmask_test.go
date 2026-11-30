package xrayconf

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
)

// TestFinalMaskRunsAndReachesLinks checks the masks the inbound editor
// writes: Xray accepts them, and user links carry them (fm=).
func TestFinalMaskRunsAndReachesLinks(t *testing.T) {
	cfg := `{"inbounds": [{"tag": "kcp", "port": 4433, "protocol": "vless", "settings": {"decryption": "none"},
	  "streamSettings": {"network": "kcp", "security": "none",
	   "finalmask": {"udp": [{"type": "header-wireguard"}, {"type": "mkcp-aes128gcm", "settings": {"password": "0123456789abcdef"}}]}}},
	 {"tag": "raw", "port": 4434, "protocol": "vless", "settings": {"decryption": "none"},
	  "streamSettings": {"network": "raw", "security": "none",
	   "finalmask": {"tcp": [{"type": "sudoku", "settings": {"password": "0123456789abcdef", "ascii": "prefer_entropy"}}]}}}],
	 "outbounds": [{"protocol": "freedom"}]}`
	clean, inbounds, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(clean)); err != nil {
		t.Fatalf("xray refuses the masks: %v", err)
	}
	s, err := ClientSpec(&inbounds[0], Client{ID: 1, UUID: "d342d11e-d424-4583-b36e-524ab1f0afa4"}, "1.2.3.4", 4433)
	if err != nil {
		t.Fatal(err)
	}
	link, err := s.ToLink()
	if err != nil || !strings.Contains(link, "fm=") || !strings.Contains(link, "header-wireguard") {
		t.Fatalf("link %s %v", link, err)
	}
}
