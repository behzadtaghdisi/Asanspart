package outbound

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// amneziaKeys are the AmneziaWG parameters, in the order they are written.
var amneziaKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}

// parseWireGuardLink parses wireguard://privatekey@host:port?publickey=..&address=..&reserved=..#remark
// and the same with the wg:// scheme. Parameter names vary between clients.
func parseWireGuardLink(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: WireGuard, Remark: l.fragment, Server: l.host}
	if s.Port, err = l.portOrDefault(51820); err != nil {
		return nil, err
	}
	w := &WireGuardOptions{
		PrivateKey:    strings.TrimSpace(l.user),
		PeerPublicKey: l.q("publickey", "public_key", "peer_public_key", "peerpublickey", "pubkey"),
		PreSharedKey:  l.q("presharedkey", "pre_shared_key", "psk"),
		LocalAddress:  splitList(l.q("address", "ip", "local_address", "localaddress")),
		AllowedIPs:    splitList(l.q("allowedips", "allowed_ips")),
	}
	if w.PrivateKey == "" {
		w.PrivateKey = l.q("privatekey", "private_key", "secretkey")
	}
	if w.MTU, err = l.qInt("mtu"); err != nil {
		return nil, err
	}
	if w.KeepAlive, err = l.qInt("keepalive", "persistent_keepalive", "persistentkeepalive"); err != nil {
		return nil, err
	}
	if w.Reserved, err = parseReserved(l.q("reserved")); err != nil {
		return nil, err
	}
	for _, k := range amneziaKeys {
		if v := l.q(k); v != "" {
			if w.Amnezia == nil {
				w.Amnezia = map[string]string{}
			}
			w.Amnezia[k] = v
		}
	}
	if w.PrivateKey == "" {
		return nil, errors.New("missing private key")
	}
	s.WireGuard = w
	return s, nil
}

// parseReserved reads "1,2,3" or base64 of three bytes.
func parseReserved(v string) ([]int, error) {
	if v == "" {
		return nil, nil
	}
	if strings.Contains(v, ",") {
		var out []int
		for _, p := range splitList(v) {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 {
				return nil, fmt.Errorf("reserved: invalid byte %q", p)
			}
			out = append(out, n)
		}
		return out, nil
	}
	b, ok := decodeBase64(v)
	if !ok {
		return nil, fmt.Errorf("reserved: %q is neither a list nor base64", v)
	}
	out := make([]int, len(b))
	for i, c := range b {
		out[i] = int(c)
	}
	return out, nil
}

func isWireGuardConf(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "privatekey")
}

// parseWireGuardConf parses a WireGuard or AmneziaWG .conf file. Only the
// first [Peer] is used.
func parseWireGuardConf(text string) (*Spec, error) {
	s := &Spec{Protocol: WireGuard}
	w := &WireGuardOptions{}
	section := ""
	peers := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch {
		case section == "interface":
			switch key {
			case "privatekey":
				w.PrivateKey = value
			case "address":
				w.LocalAddress = append(w.LocalAddress, splitList(value)...)
			case "mtu":
				n, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("MTU: %q is not a number", value)
				}
				w.MTU = n
			case "reserved":
				r, err := parseReserved(value)
				if err != nil {
					return nil, err
				}
				w.Reserved = r
			default:
				for _, k := range amneziaKeys {
					if key == k {
						if w.Amnezia == nil {
							w.Amnezia = map[string]string{}
						}
						w.Amnezia[k] = value
					}
				}
			}
		case section == "peer" && peers == 1:
			switch key {
			case "publickey":
				w.PeerPublicKey = value
			case "presharedkey":
				w.PreSharedKey = value
			case "allowedips":
				w.AllowedIPs = append(w.AllowedIPs, splitList(value)...)
			case "persistentkeepalive":
				n, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("PersistentKeepalive: %q is not a number", value)
				}
				w.KeepAlive = n
			case "endpoint":
				host, port, err := net.SplitHostPort(value)
				if err != nil {
					return nil, fmt.Errorf("Endpoint: %v", err)
				}
				p, err := parsePort(port)
				if err != nil {
					return nil, fmt.Errorf("Endpoint: %v", err)
				}
				s.Server, s.Port = host, p
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if w.PrivateKey == "" {
		return nil, errors.New("missing PrivateKey in [Interface]")
	}
	if peers == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	if s.Server == "" {
		return nil, errors.New("missing Endpoint in [Peer]")
	}
	s.WireGuard = w
	return s, nil
}
