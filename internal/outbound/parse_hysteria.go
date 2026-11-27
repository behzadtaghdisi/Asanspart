package outbound

import (
	"encoding/json"
	"strconv"
	"strings"
)

// parseHysteria2 parses hysteria2:// and hy2:// links:
// hysteria2://auth@host:port[,ports]/?sni=..&insecure=1&obfs=salamander&obfs-password=..#remark
func parseHysteria2(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: Hysteria2, Remark: l.fragment, Server: l.host, Password: l.user}
	if l.port == "" {
		s.Port = 443
	} else if s.Port, s.Ports, err = parsePortList(l.port); err != nil {
		return nil, err
	}
	if mport := l.q("mport"); mport != "" && s.Ports == "" {
		if _, list, err := parsePortList(strconv.Itoa(s.Port) + "," + mport); err != nil {
			return nil, err
		} else {
			s.Ports = list
		}
	}

	s.TLS = &TLS{
		ServerName:           l.q("sni", "peer"),
		ALPN:                 splitList(l.q("alpn")),
		Insecure:             l.qBool("insecure", "allowinsecure", "allow_insecure"),
		PinnedPeerCertSHA256: l.q("pinsha256", "pcs"),
	}

	h := &HysteriaOptions{
		Obfs:         strings.ToLower(l.q("obfs")),
		ObfsPassword: l.q("obfs-password", "obfspassword", "obfs_password"),
	}
	if h.UpMbps, err = l.qInt("upmbps", "up", "up_mbps"); err != nil {
		return nil, err
	}
	if h.DownMbps, err = l.qInt("downmbps", "down", "down_mbps"); err != nil {
		return nil, err
	}
	if fm := l.q("fm"); fm != "" {
		raw, err := compactJSON("fm", fm)
		if err != nil {
			return nil, err
		}
		s.FinalMask = raw
		fillHysteriaFromFinalMask(s, h, raw)
	}
	if *h != (HysteriaOptions{}) {
		s.Hysteria = h
	}
	return s, nil
}

// hysteriaFinalMask is the part of Xray's finalmask that Hysteria2 uses.
type hysteriaFinalMask struct {
	UDP []struct {
		Type     string `json:"type"`
		Settings struct {
			Password string `json:"password"`
		} `json:"settings"`
	} `json:"udp"`
	QuicParams struct {
		BrutalUp   any `json:"brutalUp"`
		BrutalDown any `json:"brutalDown"`
		UDPHop     struct {
			Ports    any `json:"ports"`
			Interval any `json:"interval"`
		} `json:"udpHop"`
	} `json:"quicParams"`
}

// fillHysteriaFromFinalMask copies obfuscation, bandwidth and port hopping
// from an Xray finalmask into fields every core understands.
func fillHysteriaFromFinalMask(s *Spec, h *HysteriaOptions, raw json.RawMessage) {
	var fm hysteriaFinalMask
	if json.Unmarshal(raw, &fm) != nil {
		return
	}
	for _, m := range fm.UDP {
		if m.Type == "salamander" && m.Settings.Password != "" && h.ObfsPassword == "" {
			h.Obfs = "salamander"
			h.ObfsPassword = m.Settings.Password
		}
	}
	if h.UpMbps == 0 {
		h.UpMbps = leadingInt(fm.QuicParams.BrutalUp)
	}
	if h.DownMbps == 0 {
		h.DownMbps = leadingInt(fm.QuicParams.BrutalDown)
	}
	if s.Ports == "" && fm.QuicParams.UDPHop.Ports != nil {
		ports := strings.TrimSpace(anyString(fm.QuicParams.UDPHop.Ports))
		if _, list, err := parsePortList(strconv.Itoa(s.Port) + "," + ports); err == nil && ports != "" {
			s.Ports = list
		}
	}
	if h.HopInterval == 0 {
		h.HopInterval = leadingInt(fm.QuicParams.UDPHop.Interval)
	}
}

// parseHysteria parses Hysteria version 1 links:
// hysteria://host:port?protocol=udp&auth=..&peer=..&insecure=1&upmbps=..&downmbps=..&alpn=..&obfs=xplus&obfsParam=..#remark
func parseHysteria(link string) (*Spec, error) {
	l, err := splitLink(link)
	if err != nil {
		return nil, err
	}
	s := &Spec{Protocol: Hysteria, Remark: l.fragment, Server: l.host}
	if s.Port, s.Ports, err = parsePortList(l.port); err != nil {
		return nil, err
	}
	if mport := l.q("mport"); mport != "" && s.Ports == "" {
		if _, s.Ports, err = parsePortList(strconv.Itoa(s.Port) + "," + mport); err != nil {
			return nil, err
		}
	}
	s.Password = l.q("auth", "auth_str")
	if s.Password == "" && l.hasUser {
		s.Password = l.user
	}
	s.TLS = &TLS{
		ServerName: l.q("peer", "sni"),
		ALPN:       splitList(l.q("alpn")),
		Insecure:   l.qBool("insecure", "allowinsecure"),
	}
	h := &HysteriaOptions{
		Protocol:     strings.ToLower(l.q("protocol")),
		Obfs:         strings.ToLower(l.q("obfs")),
		ObfsPassword: l.q("obfsparam", "obfs-password"),
	}
	if h.Obfs == "" && h.ObfsPassword != "" {
		h.Obfs = "xplus"
	}
	if h.UpMbps, err = l.qInt("upmbps", "up"); err != nil {
		return nil, err
	}
	if h.DownMbps, err = l.qInt("downmbps", "down"); err != nil {
		return nil, err
	}
	s.Hysteria = h
	return s, nil
}

func anyString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// leadingInt reads the number at the start of a value such as 100,
// "100" or "100 mbps".
func leadingInt(v any) int {
	s := strings.TrimSpace(anyString(v))
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}
