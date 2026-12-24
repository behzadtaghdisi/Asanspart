// Package ovpn runs OpenVPN servers on a node. OpenVPN is installed on a
// node only when asked (and can be removed again). Users sign in with their
// panel username and password: OpenVPN asks the node through its management
// interface, and the node answers from the panel's user list, the user's
// limits and how many addresses they already use. The node counts each
// user's traffic from OpenVPN's byte counts and ends sessions of users who
// are removed or run out.
package ovpn

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/behzadtaghdisi/asanspart/internal/node/guard"
)

// PKI is the server's certificate, key and tls-crypt key, and the CA users'
// apps trust.
type PKI struct {
	CA       string `json:"ca"`
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	TLSCrypt string `json:"tlsCrypt"`
}

// User may sign in to a server.
type User struct {
	Email    string
	Password string
}

// Spec is an OpenVPN inbound the panel wants on this node.
type Spec struct {
	Tag    string
	Port   int
	Proto  string // udp or tcp
	Subnet netip.Prefix
	DNS    []string
	PKI    PKI
	// Users maps logins to users.
	Users map[string]User
}

func (s Spec) key() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s|%s|%s|%s", s.Tag, s.Port, s.Proto, s.Subnet, strings.Join(s.DNS, ","), s.PKI.CA, s.PKI.Cert, s.PKI.Key, s.PKI.TLSCrypt)
	return hex.EncodeToString(h.Sum(nil))
}

// Status is the state of OpenVPN on the node.
type Status struct {
	Installed  bool     `json:"installed"`
	Installing bool     `json:"installing,omitempty"`
	Removing   bool     `json:"removing,omitempty"`
	Version    string   `json:"version,omitempty"`
	Running    []string `json:"running,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// Traffic is bytes a user moved: Up from the user, Down to them.
type Traffic struct{ Up, Down int64 }

// Manager runs the node's OpenVPN servers.
type Manager struct {
	dir   string
	log   *slog.Logger
	guard *guard.Guard
	// Installed is called after OpenVPN was installed, so the inbounds that
	// wait for it start.
	Installed func()
	// Run runs a system command; tests replace it.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)

	mu      sync.Mutex
	servers map[string]*server
	busy    string // "installing" or "removing"
	lastErr string
	traffic map[string]Traffic
	verKey  string // the program ver belongs to
	ver     string
}

// New returns a manager keeping its files under dir.
func New(dir string, g *guard.Guard, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{dir: dir, log: log, guard: g, servers: map[string]*server{}, traffic: map[string]Traffic{},
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
			return cmd.CombinedOutput()
		}}
}

func binary() string {
	if p, err := exec.LookPath("openvpn"); err == nil {
		return p
	}
	return ""
}

// version asks a program for its version, once for each file: the panel asks
// for the status every few seconds. m.mu is held.
func (m *Manager) version(bin string) string {
	key := bin
	if fi, err := os.Stat(bin); err == nil {
		key += fi.ModTime().String()
	}
	if m.verKey == key {
		return m.ver
	}
	out, _ := exec.Command(bin, "--version").Output() // OpenVPN exits with 1 here
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return ""
	}
	m.verKey, m.ver = key, f[1]
	return m.ver
}

// Status reports whether OpenVPN is installed and what runs.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Installed: binary() != "", Installing: m.busy == "installing", Removing: m.busy == "removing", Error: m.lastErr}
	if st.Installed {
		st.Version = m.version(binary())
	}
	for tag := range m.servers {
		st.Running = append(st.Running, tag)
	}
	sort.Strings(st.Running)
	return st
}

// Install installs OpenVPN with the system's package manager, in the
// background.
func (m *Manager) Install() error {
	return m.background("installing", func(ctx context.Context) error {
		var steps [][]string
		switch {
		case lookPath("apt-get"):
			steps = [][]string{{"apt-get", "update"}, {"apt-get", "install", "-y", "openvpn"}}
		case lookPath("dnf"):
			steps = [][]string{{"dnf", "install", "-y", "openvpn"}}
		case lookPath("yum"):
			steps = [][]string{{"yum", "install", "-y", "epel-release"}, {"yum", "install", "-y", "openvpn"}}
		default:
			return errors.New("no apt-get, dnf or yum on this server; install openvpn yourself")
		}
		for _, s := range steps {
			if out, err := m.Run(ctx, s[0], s[1:]...); err != nil && s[len(s)-1] == "openvpn" {
				return fmt.Errorf("%s: %v: %s", strings.Join(s, " "), err, tail(out))
			}
		}
		// The node runs its own servers; the package's service stays off.
		m.Run(ctx, "systemctl", "disable", "--now", "openvpn") //nolint:errcheck
		// Removing the node with its data removes this OpenVPN too.
		if os.MkdirAll(filepath.Join(m.dir, "openvpn"), 0o700) == nil {
			os.WriteFile(filepath.Join(m.dir, "openvpn", ".installed-by-asanspart"), nil, 0o600) //nolint:errcheck
		}
		if binary() == "" {
			return errors.New("openvpn was installed but is not on the PATH")
		}
		if m.Installed != nil {
			go m.Installed()
		}
		return nil
	})
}

// Uninstall stops the servers and removes OpenVPN.
func (m *Manager) Uninstall() error {
	m.mu.Lock()
	for tag, s := range m.servers {
		s.stop()
		delete(m.servers, tag)
	}
	m.mu.Unlock()
	return m.background("removing", func(ctx context.Context) error {
		switch {
		case lookPath("apt-get"):
			if out, err := m.Run(ctx, "apt-get", "purge", "-y", "openvpn"); err != nil {
				return fmt.Errorf("apt-get purge: %v: %s", err, tail(out))
			}
			m.Run(ctx, "apt-get", "autoremove", "-y") //nolint:errcheck
		case lookPath("dnf"):
			if out, err := m.Run(ctx, "dnf", "remove", "-y", "openvpn"); err != nil {
				return fmt.Errorf("dnf remove: %v: %s", err, tail(out))
			}
		case lookPath("yum"):
			if out, err := m.Run(ctx, "yum", "remove", "-y", "openvpn"); err != nil {
				return fmt.Errorf("yum remove: %v: %s", err, tail(out))
			}
		default:
			return errors.New("no package manager to remove openvpn with")
		}
		os.RemoveAll(filepath.Join(m.dir, "openvpn")) //nolint:errcheck
		return nil
	})
}

func (m *Manager) background(what string, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	if m.busy != "" {
		m.mu.Unlock()
		return errors.New("OpenVPN is already being " + m.busy)
	}
	m.busy, m.lastErr = what, ""
	m.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err := fn(ctx)
		m.mu.Lock()
		m.busy = ""
		if err != nil {
			m.lastErr = err.Error()
			m.log.Error("openvpn "+what, "error", err)
		} else {
			m.log.Info("openvpn " + strings.TrimSuffix(what, "ing") + "ed")
		}
		m.mu.Unlock()
	}()
	return nil
}

func lookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	return s
}

// Sync runs exactly these servers. Servers whose settings did not change
// keep running and only get the new user list.
func (m *Manager) Sync(specs []Spec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]Spec{}
	for _, s := range specs {
		want[s.Tag] = s
	}
	for tag, s := range m.servers {
		if w, ok := want[tag]; !ok || w.key() != s.spec.key() {
			s.stop()
			delete(m.servers, tag)
		}
	}
	if len(want) > 0 && binary() == "" {
		m.lastErr = "OpenVPN is not installed on this node; install it from the panel (Nodes → Cores)"
		return
	}
	if m.busy == "" {
		m.lastErr = ""
	}
	for tag, spec := range want {
		if s := m.servers[tag]; s != nil {
			s.setUsers(spec.Users)
			continue
		}
		s, err := m.start(spec)
		if err != nil {
			m.lastErr = fmt.Sprintf("%s: %v", tag, err)
			m.log.Error("start openvpn", "tag", tag, "error", err)
			continue
		}
		m.servers[tag] = s
	}
}

// Close stops every server.
func (m *Manager) Close() { m.Sync(nil) }

// TakeTraffic returns and clears the traffic counted since the last call,
// by user email.
func (m *Manager) TakeTraffic() map[string]Traffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.traffic
	m.traffic = map[string]Traffic{}
	return out
}

func (m *Manager) addTraffic(email string, up, down int64) {
	m.mu.Lock()
	t := m.traffic[email]
	t.Up += up
	t.Down += down
	m.traffic[email] = t
	m.mu.Unlock()
}

// Online returns the addresses each user is connected from, by email.
func (m *Manager) Online() map[string][]string {
	m.mu.Lock()
	servers := make([]*server, 0, len(m.servers))
	for _, s := range m.servers {
		servers = append(servers, s)
	}
	m.mu.Unlock()
	out := map[string][]string{}
	for _, s := range servers {
		s.mu.Lock()
		for _, c := range s.clients {
			if c.email != "" && c.ip != "" && !contains(out[c.email], c.ip) {
				out[c.email] = append(out[c.email], c.ip)
			}
		}
		s.mu.Unlock()
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// --- one server -------------------------------------------------------------------

type server struct {
	m      *Manager
	spec   Spec
	dir    string
	cancel context.CancelFunc
	done   chan struct{}

	mu      sync.Mutex
	users   map[string]User
	clients map[string]*client // by OpenVPN client id
	mgmt    net.Conn
}

type client struct {
	email   string
	ip      string
	session *guard.Session
	in, out int64 // bytes reported so far
	// vaddr are the client's tunnel addresses; through them the guard
	// applies the user's speed limit to traffic in Xray.
	vaddr []string
}

func devName(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return "aspvpn" + hex.EncodeToString(sum[:3])
}

func maskString(p netip.Prefix) string {
	m := net.CIDRMask(p.Bits(), 32)
	return net.IP(m).String()
}

func (m *Manager) start(spec Spec) (*server, error) {
	if spec.Proto == "" {
		spec.Proto = "udp"
	}
	if !spec.Subnet.IsValid() {
		spec.Subnet = netip.MustParsePrefix("10.8.0.0/16")
	}
	dir := filepath.Join(m.dir, "openvpn", devName(spec.Tag))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := map[string]string{"ca.crt": spec.PKI.CA, "server.crt": spec.PKI.Cert, "server.key": spec.PKI.Key, "tc.key": spec.PKI.TLSCrypt}
	for name, content := range files {
		if content == "" {
			return nil, errors.New("the panel sent no certificate for " + name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	dns := spec.DNS
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	var conf strings.Builder
	fmt.Fprintf(&conf, `port %d
proto %s
dev %s
dev-type tun
topology subnet
server %s %s
ca ca.crt
cert server.crt
key server.key
dh none
tls-crypt tc.key
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verify-client-cert none
username-as-common-name
duplicate-cn
keepalive 10 120
reneg-sec 0
persist-key
persist-tun
push "redirect-gateway def1 bypass-dhcp"
`, spec.Port, map[string]string{"udp": "udp", "tcp": "tcp-server"}[spec.Proto], devName(spec.Tag), spec.Subnet.Masked().Addr(), maskString(spec.Subnet))
	for _, d := range dns {
		fmt.Fprintf(&conf, "push \"dhcp-option DNS %s\"\n", d)
	}
	if spec.Proto == "udp" {
		conf.WriteString("explicit-exit-notify 1\n")
	}
	fmt.Fprintf(&conf, "management %s unix\nmanagement-client-auth\nmanagement-hold\nverb 3\n", filepath.Join(dir, "mgmt.sock"))
	if err := os.WriteFile(filepath.Join(dir, "server.conf"), []byte(conf.String()), 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &server{m: m, spec: spec, dir: dir, cancel: cancel, done: make(chan struct{}), users: spec.Users, clients: map[string]*client{}}
	m.nat(spec.Subnet, true)
	go s.run(ctx)
	return s, nil
}

// nat lets the tunnel's addresses reach the internet through this server.
func (m *Manager) nat(subnet netip.Prefix, on bool) {
	if !lookPath("iptables") {
		m.log.Warn("iptables is missing; OpenVPN users cannot reach the internet")
		return
	}
	ctx := context.Background()
	if on {
		os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644) //nolint:errcheck
	}
	src := subnet.Masked().String()
	// Earlier versions masqueraded everything, also what goes into the
	// node's Xray (TUN interfaces aspv…), whose answers then could not
	// find their way back; that rule is replaced.
	legacy := []string{"-t", "nat", "-D", "POSTROUTING", "-s", src, "!", "-d", src, "-j", "MASQUERADE"}
	for i := 0; i < 4; i++ {
		if _, err := m.Run(ctx, "iptables", legacy...); err != nil {
			break
		}
	}
	rules := [][]string{
		{"-t", "nat", "POSTROUTING", "-s", src, "!", "-d", src, "!", "-o", "aspv+", "-j", "MASQUERADE"},
		{"-t", "filter", "FORWARD", "-s", src, "-j", "ACCEPT"},
		{"-t", "filter", "FORWARD", "-d", src, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	for _, r := range rules {
		check := append([]string{r[0], r[1], "-C"}, r[2:]...)
		_, exists := m.Run(ctx, "iptables", check...)
		switch {
		case on && exists != nil:
			if out, err := m.Run(ctx, "iptables", append([]string{r[0], r[1], "-I"}, r[2:]...)...); err != nil {
				m.log.Warn("iptables", "error", err, "output", tail(out))
			}
		case !on && exists == nil:
			m.Run(ctx, "iptables", append([]string{r[0], r[1], "-D"}, r[2:]...)...) //nolint:errcheck
		}
	}
}

func (s *server) stop() {
	s.cancel()
	<-s.done
	s.m.nat(s.spec.Subnet, false)
	s.mu.Lock()
	for id, c := range s.clients {
		if c.session != nil {
			c.session.Release()
		}
		delete(s.clients, id)
	}
	s.mu.Unlock()
	if s.m.guard != nil {
		s.m.guard.SetSources(s.spec.Tag, nil)
	}
}

// run keeps OpenVPN running until stopped.
func (s *server) run(ctx context.Context) {
	defer close(s.done)
	wait := 3 * time.Second
	for {
		os.Remove(filepath.Join(s.dir, "mgmt.sock")) //nolint:errcheck
		cmd := exec.CommandContext(ctx, binary(), "--config", "server.conf")
		cmd.Dir = s.dir
		logFile, _ := os.OpenFile(filepath.Join(s.dir, "openvpn.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		cmd.Stdout, cmd.Stderr = logFile, logFile
		began := time.Now()
		err := cmd.Start()
		if err == nil {
			go s.manage(ctx)
			err = cmd.Wait()
		}
		if logFile != nil {
			logFile.Close()
		}
		if ctx.Err() != nil {
			return
		}
		if time.Since(began) > 5*time.Minute { // it had worked
			wait = 3 * time.Second
		}
		s.m.log.Warn("openvpn stopped; starting it again", "tag", s.spec.Tag, "error", err, "log", lastLines(filepath.Join(s.dir, "openvpn.log")))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func lastLines(path string) string {
	b, _ := os.ReadFile(path)
	return tail(b)
}

func (s *server) setUsers(users map[string]User) {
	s.mu.Lock()
	s.users = users
	var gone []string
	for id, c := range s.clients {
		if !s.allowedLocked(c.email) {
			gone = append(gone, id)
		}
	}
	s.mu.Unlock()
	for _, id := range gone {
		s.send("client-kill " + id)
	}
}

func (s *server) allowedLocked(email string) bool {
	for _, u := range s.users {
		if u.Email == email {
			return true
		}
	}
	return false
}

func (s *server) send(cmd string) {
	s.mu.Lock()
	c := s.mgmt
	s.mu.Unlock()
	if c != nil {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
		c.Write([]byte(cmd + "\n"))                         //nolint:errcheck
	}
}

// manage talks to OpenVPN's management interface: it answers sign-ins,
// reads byte counts and notices sessions that end.
func (s *server) manage(ctx context.Context) {
	sock := filepath.Join(s.dir, "mgmt.sock")
	var c net.Conn
	for i := 0; i < 100 && ctx.Err() == nil; i++ {
		var err error
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c == nil {
		return
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(ctx) // ends with this connection
	defer cancel()
	go func() {
		<-ctx.Done()
		c.Close()
	}()
	s.mu.Lock()
	s.mgmt = c
	s.mu.Unlock()
	// OpenVPN waits (management-hold) until the node listens, so no
	// sign-in is missed.
	s.send("bytecount 5")
	s.send("hold release")
	// OpenVPN sends byte counts only when packets flow; asking for its
	// client list gives every user's totals on time.
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.send("status 3")
			}
		}
	}()

	type pending struct {
		kind, cid, kid string
		env            map[string]string
	}
	var cur *pending
	cols := map[string]int{}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "HEADER\tCLIENT_LIST\t"):
			for i, name := range strings.Split(line, "\t")[1:] {
				cols[name] = i
			}
		case strings.HasPrefix(line, "CLIENT_LIST\t"):
			f := strings.Split(line, "\t")
			at := func(name string) string {
				if i, ok := cols[name]; ok && i < len(f) {
					return f[i]
				}
				return ""
			}
			in, _ := strconv.ParseInt(at("Bytes Received"), 10, 64)
			out, _ := strconv.ParseInt(at("Bytes Sent"), 10, 64)
			if cid := at("Client ID"); cid != "" {
				s.count(cid, in, out)
				s.setAddr(cid, at("Virtual Address"))
				s.setAddr(cid, at("Virtual IPv6 Address"))
			}
		case strings.HasPrefix(line, ">CLIENT:ADDRESS,"):
			// >CLIENT:ADDRESS,{CID},{ADDR},{PRI}: a line of its own.
			f := strings.Split(strings.TrimPrefix(line, ">CLIENT:ADDRESS,"), ",")
			if len(f) >= 2 {
				s.setAddr(f[0], f[1])
			}
		case strings.HasPrefix(line, ">CLIENT:ENV,"):
			if cur == nil {
				continue
			}
			kv := strings.TrimPrefix(line, ">CLIENT:ENV,")
			if kv == "END" {
				s.client(cur.kind, cur.cid, cur.kid, cur.env)
				cur = nil
				continue
			}
			k, v, _ := strings.Cut(kv, "=")
			cur.env[k] = v
		case strings.HasPrefix(line, ">CLIENT:"):
			parts := strings.Split(strings.TrimPrefix(line, ">CLIENT:"), ",")
			cur = &pending{kind: parts[0], env: map[string]string{}}
			if len(parts) > 1 {
				cur.cid = parts[1]
			}
			if len(parts) > 2 {
				cur.kid = parts[2]
			}
		case strings.HasPrefix(line, ">BYTECOUNT_CLI:"):
			f := strings.Split(strings.TrimPrefix(line, ">BYTECOUNT_CLI:"), ",")
			if len(f) == 3 {
				in, _ := strconv.ParseInt(f[1], 10, 64)
				out, _ := strconv.ParseInt(f[2], 10, 64)
				s.count(f[0], in, out)
			}
		}
	}
	s.mu.Lock()
	s.mgmt = nil
	s.mu.Unlock()
}

func (s *server) count(cid string, in, out int64) {
	s.mu.Lock()
	c := s.clients[cid]
	if c == nil {
		s.mu.Unlock()
		return
	}
	up, down := in-c.in, out-c.out
	c.in, c.out = in, out
	email := c.email
	s.mu.Unlock()
	if up > 0 || down > 0 {
		s.m.addTraffic(email, max(up, 0), max(down, 0))
	}
}

// setAddr records a tunnel address of a client and tells the guard when it
// is new.
func (s *server) setAddr(cid, addr string) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return
	}
	addr = a.Unmap().String()
	s.mu.Lock()
	c := s.clients[cid]
	if c == nil || contains(c.vaddr, addr) {
		s.mu.Unlock()
		return
	}
	c.vaddr = append(c.vaddr, addr)
	s.mu.Unlock()
	s.publishAddrs()
}

// publishAddrs gives the guard the user of every tunnel address.
func (s *server) publishAddrs() {
	if s.m.guard == nil {
		return
	}
	s.mu.Lock()
	m := map[string]string{}
	for _, c := range s.clients {
		for _, a := range c.vaddr {
			m[a] = c.email
		}
	}
	s.mu.Unlock()
	s.m.guard.SetSources(s.spec.Tag, m)
}

func (s *server) client(kind, cid, kid string, env map[string]string) {
	switch kind {
	case "CONNECT", "REAUTH":
		login, pass, ip := env["username"], env["password"], env["untrusted_ip"]
		s.mu.Lock()
		u, ok := s.users[login]
		existing := s.clients[cid]
		still := existing != nil && s.allowedLocked(existing.email)
		s.mu.Unlock()
		// A renegotiation of a session that is already signed in: phone
		// apps that do not keep the password (auth-nocache) send none, and
		// refusing them is what drops idle connections every hour. The
		// session was checked when it started; removed users are cut off
		// by setUsers.
		if kind == "REAUTH" && still {
			s.send(fmt.Sprintf("client-auth-nt %s %s", cid, kid))
			return
		}
		if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(u.Password)) != 1 {
			s.send(fmt.Sprintf(`client-deny %s %s "wrong username or password"`, cid, kid))
			return
		}
		if existing != nil { // a renegotiation of a session already admitted
			s.send(fmt.Sprintf("client-auth-nt %s %s", cid, kid))
			return
		}
		var sess *guard.Session
		if s.m.guard != nil {
			var err error
			sess, err = s.m.guard.Admit(u.Email, ip, s.spec.Tag, func() { go s.send("client-kill " + cid) })
			if err != nil {
				reason := "your plan does not allow this connection"
				if errors.Is(err, guard.ErrIPLimit) {
					reason = "too many devices are connected"
				} else if errors.Is(err, guard.ErrBlocked) {
					reason = "your traffic or time has run out"
				}
				s.send(fmt.Sprintf(`client-deny %s %s "%s"`, cid, kid, reason))
				return
			}
		}
		s.mu.Lock()
		s.clients[cid] = &client{email: u.Email, ip: ip, session: sess}
		s.mu.Unlock()
		s.send(fmt.Sprintf("client-auth-nt %s %s", cid, kid))
	case "DISCONNECT":
		s.mu.Lock()
		c := s.clients[cid]
		delete(s.clients, cid)
		s.mu.Unlock()
		if c == nil {
			return
		}
		// The final counts come with the disconnect.
		in, _ := strconv.ParseInt(env["bytes_received"], 10, 64)
		out, _ := strconv.ParseInt(env["bytes_sent"], 10, 64)
		if up, down := in-c.in, out-c.out; up > 0 || down > 0 {
			s.m.addTraffic(c.email, max(up, 0), max(down, 0))
		}
		if c.session != nil {
			c.session.Release()
		}
		if len(c.vaddr) > 0 {
			s.publishAddrs()
		}
	}
}
