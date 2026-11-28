// Package xraytool runs Xray's own key generators (the commands of the xray
// program) inside the panel, so generated keys match what Xray expects.
package xraytool

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/xtls/xray-core/main/commands/base"

	_ "github.com/xtls/xray-core/main/commands/all" // registers the commands
)

var mu sync.Mutex

// run executes "xray <path...> <args...>" and returns what it printed.
func run(path []string, args ...string) (out string, err error) {
	cmd := base.RootCommand
	for _, name := range path {
		var next *base.Command
		for _, c := range cmd.Commands {
			if c.Name() == name {
				next = c
				break
			}
		}
		if next == nil {
			return "", fmt.Errorf("xray has no command %q", strings.Join(path, " "))
		}
		cmd = next
	}
	if cmd.Run == nil {
		return "", errors.New("not a runnable command")
	}
	mu.Lock()
	defer mu.Unlock()
	if err := cmd.Flag.Parse(args); err != nil {
		return "", err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	stdout := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	func() {
		defer func() {
			if v := recover(); v != nil {
				err = fmt.Errorf("xray %s failed: %v", strings.Join(path, " "), v)
			}
		}()
		cmd.Run(cmd, cmd.Flag.Args())
	}()
	os.Stdout = stdout
	w.Close()
	out = <-done
	r.Close()
	return out, err
}

// KeyPair is a server and client value that belong together.
type KeyPair struct {
	Decryption string `json:"decryption"` // server side
	Encryption string `json:"encryption"` // client side
}

// VLESSEncryption returns new VLESS Encryption settings: one pair with
// X25519 authentication and one with ML-KEM-768 (post-quantum).
func VLESSEncryption() (x25519, mlkem768 KeyPair, err error) {
	out, err := run([]string{"vlessenc"})
	if err != nil {
		return x25519, mlkem768, err
	}
	var pairs []KeyPair
	var cur KeyPair
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, `"decryption": `); ok {
			cur.Decryption = strings.Trim(v, `"`)
		}
		if v, ok := strings.CutPrefix(line, `"encryption": `); ok {
			cur.Encryption = strings.Trim(v, `"`)
			pairs = append(pairs, cur)
			cur = KeyPair{}
		}
	}
	if len(pairs) != 2 {
		return x25519, mlkem768, errors.New("unexpected output from xray vlessenc")
	}
	return pairs[0], pairs[1], nil
}

// MLDSA65 returns a REALITY ML-DSA-65 seed (server) and verify key (client).
// An empty seed makes a new one.
func MLDSA65(seed string) (outSeed, verify string, err error) {
	out, err := run([]string{"mldsa65"}, "-i", seed)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "Seed: "); ok {
			outSeed = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Verify: "); ok {
			verify = strings.TrimSpace(v)
		}
	}
	if outSeed == "" || verify == "" {
		return "", "", errors.New(strings.TrimSpace(out))
	}
	return outSeed, verify, nil
}

// ECH returns new TLS ECH keys: the config list for clients and the server
// keys for the inbound.
func ECH(serverName string) (configList, serverKeys string, err error) {
	if serverName == "" {
		serverName = "cloudflare-ech.com"
	}
	out, err := run([]string{"tls", "ech"}, "--serverName", serverName, "--pem=false", "-i", "")
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "ECH config list:") && i+1 < len(lines) {
			configList = strings.TrimSpace(lines[i+1])
		}
		if strings.HasPrefix(line, "ECH server keys:") && i+1 < len(lines) {
			serverKeys = strings.TrimSpace(lines[i+1])
		}
	}
	if configList == "" || serverKeys == "" {
		return "", "", errors.New("unexpected output from xray tls ech")
	}
	return configList, serverKeys, nil
}
