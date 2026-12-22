// Package guard enforces per-user limits inside the node's Xray: speed,
// simultaneous addresses, remaining traffic and end date. It sits in front of
// Xray's dispatcher, which every inbound hands its connections to, so it sees
// each connection with its user and source address before any data moves.
//
// It also keeps track of every user's open connections, so a user who is
// removed or runs out is cut off at once instead of keeping the connections
// they already had.
package guard

import (
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Limit is what the guard enforces for one user. Zero values mean no limit.
type Limit struct {
	// SpeedUp and SpeedDown are bytes per second for all of the user's
	// connections together.
	SpeedUp, SpeedDown int64
	// IPs is how many source addresses may be connected at once.
	IPs int
	// RemoteIPs are addresses the user is connected from elsewhere (other
	// nodes); they count toward IPs.
	RemoteIPs []string
	// Quota is how many bytes the user may still move; nil means no limit.
	// The caller compares it with the usage it counts (see Enforce).
	Quota *int64
	// Expire is when the user's time ends; zero means never.
	Expire time.Time
}

// Errors returned for refused connections.
var (
	ErrBlocked = errors.New("guard: user is out of traffic or time")
	ErrIPLimit = errors.New("guard: too many addresses for this user")
)

// DefaultIPWindow is how long an address still counts as the user's after
// its last connection closed. Apps reconnect often; without it a second
// device could slip in between two connections of the first.
const DefaultIPWindow = 30 * time.Second

var ipWindow atomic.Int64

func init() { ipWindow.Store(int64(DefaultIPWindow)) }

// SetIPWindow changes the window for every guard (tests use a short one).
func SetIPWindow(d time.Duration) { ipWindow.Store(int64(d)) }

func window() time.Duration { return time.Duration(ipWindow.Load()) }

// Guard holds the limits and the open connections.
type Guard struct {
	mu      sync.Mutex
	limits  map[string]Limit
	users   map[string]*user
	blocked map[string]string // email -> "traffic" or "time"
	// exact is true when users with a traffic limit must not use splice,
	// which moves data in the kernel and is counted only when the
	// connection closes.
	exact    bool
	rejected map[string]int
	cut      []string
	now      func() time.Time
	// weights are the traffic multipliers of inbounds whose multiplier is
	// not 1, by tag. Connections on them are counted here and the
	// difference from Xray's own count is reported by TakeExtra.
	weights map[string]float64
	extra   map[string]*extraBytes
	// sources are the users of inbounds whose connections carry no user
	// (OpenVPN's tunnel), by tag and then by the user's tunnel address.
	sources map[string]map[string]string
}

// extraBytes is what the multipliers added to (or, below 1, took from) a
// user's traffic since the last TakeExtra.
type extraBytes struct{ up, down atomic.Int64 }

type user struct {
	conns    map[*conn]struct{}
	ips      map[string]*ipState
	up, down *rate.Limiter
	// quota is the user's quota or -1. base is their usage at the last
	// Enforce and live what passed through the guard since, so a quota is
	// met the moment it is reached, not at the next Enforce.
	quota, base, live atomic.Int64
}

// add counts n bytes and reports whether the user is now out of quota.
func (u *user) add(n int64) bool {
	live := u.live.Add(n)
	q := u.quota.Load()
	return q >= 0 && u.base.Load()+live >= q
}

type ipState struct {
	open int
	last time.Time
}

type conn struct {
	tag   string
	raw   net.Conn
	links []any
	// dead stops the guard's own readers and writers, for connections
	// (WireGuard) that have no raw connection to close.
	dead atomic.Bool
}

// New returns a guard with no limits. Exact accounting is on.
func New() *Guard {
	return &Guard{limits: map[string]Limit{}, users: map[string]*user{}, blocked: map[string]string{},
		rejected: map[string]int{}, exact: true, now: time.Now, weights: map[string]float64{}, extra: map[string]*extraBytes{},
		sources: map[string]map[string]string{}}
}

// SetSources tells the guard which user each tunnel address of an inbound
// belongs to, for inbounds whose connections reach Xray without a user
// (OpenVPN). Their speed limits then apply. An empty map forgets the tag.
func (g *Guard) SetSources(tag string, byAddr map[string]string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(byAddr) == 0 {
		delete(g.sources, tag)
		return
	}
	g.sources[tag] = byAddr
}

// speedTicket returns a ticket that only applies the speed limit of the
// user a connection without a user comes from, or nil. Such a connection
// is already admitted and counted outside Xray.
func (g *Guard) speedTicket(tag, ip string) *ticket {
	g.mu.Lock()
	defer g.mu.Unlock()
	email := g.sources[tag][ip]
	if email == "" {
		return nil
	}
	l, ok := g.limits[email]
	if !ok || (l.SpeedUp <= 0 && l.SpeedDown <= 0) {
		return nil
	}
	u := g.users[email]
	if u == nil {
		u = &user{conns: map[*conn]struct{}{}, ips: map[string]*ipState{}}
		u.quota.Store(-1)
		g.users[email] = u
		g.updateRates(email, u)
	}
	return &ticket{g: g, email: email, c: &conn{tag: tag}, u: u, up: u.up, down: u.down, weight: 1, noSplice: true}
}

// SetWeights sets the traffic multiplier of each inbound by tag. Inbounds
// left out, or with 1, count as Xray counts them.
func (g *Guard) SetWeights(w map[string]float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.weights = map[string]float64{}
	for tag, m := range w {
		if m >= 0 && m != 1 {
			g.weights[tag] = m
		}
	}
}

// TakeExtra returns and clears, per user, the bytes the inbound multipliers
// add to Xray's count (negative for multipliers below 1).
func (g *Guard) TakeExtra() map[string][2]int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string][2]int64{}
	for email, x := range g.extra {
		up, down := x.up.Swap(0), x.down.Swap(0)
		if up != 0 || down != 0 {
			out[email] = [2]int64{up, down}
		}
		if _, live := g.users[email]; !live && up == 0 && down == 0 {
			delete(g.extra, email)
		}
	}
	return out
}

// SetExact turns exact accounting on or off.
func (g *Guard) SetExact(on bool) {
	g.mu.Lock()
	g.exact = on
	g.mu.Unlock()
}

// SetLimits replaces all limits. Users without an entry have none.
func (g *Guard) SetLimits(limits map[string]Limit) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.limits = limits
	for email, u := range g.users {
		g.updateRates(email, u)
	}
	g.recheckLocked()
}

// UpdateLimits changes the limits of some users and removes others.
func (g *Guard) UpdateLimits(set map[string]Limit, remove []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, e := range remove {
		delete(g.limits, e)
		if u := g.users[e]; u != nil {
			g.updateRates(e, u)
		}
	}
	for e, l := range set {
		g.limits[e] = l
		if u := g.users[e]; u != nil {
			g.updateRates(e, u)
		}
	}
	g.recheckLocked()
}

// Limits returns a copy of the current limits.
func (g *Guard) Limits() map[string]Limit {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]Limit, len(g.limits))
	for k, v := range g.limits {
		out[k] = v
	}
	return out
}

// recheckLocked lifts blocks the new limits no longer justify. Quota blocks
// are lifted by the next Enforce.
func (g *Guard) recheckLocked() {
	now := g.now()
	for email, why := range g.blocked {
		l, ok := g.limits[email]
		if why == "time" && (!ok || l.Expire.IsZero() || now.Before(l.Expire)) {
			delete(g.blocked, email)
		}
		if why == "traffic" && (!ok || l.Quota == nil) {
			delete(g.blocked, email)
		}
	}
}

// Enforce cuts off users whose time ended or whose usage reached their
// quota, and lets back those who got more. usage returns the bytes a user
// moved since the quota was set.
func (g *Guard) Enforce(usage func(email string) int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for email, l := range g.limits {
		used := int64(0)
		if l.Quota != nil {
			used = usage(email)
			if u := g.users[email]; u != nil {
				u.base.Store(used)
				u.live.Store(0)
			}
		}
		why := ""
		switch {
		case !l.Expire.IsZero() && !now.Before(l.Expire):
			why = "time"
		case l.Quota != nil && used >= *l.Quota:
			why = "traffic"
		}
		if why == "" {
			delete(g.blocked, email)
			continue
		}
		if g.blocked[email] == "" {
			g.cut = append(g.cut, email)
		}
		g.blocked[email] = why
		g.killLocked(email, "")
	}
}

// cutTraffic blocks a user whose live count reached the quota.
func (g *Guard) cutTraffic(email string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked[email] == "" {
		g.blocked[email] = "traffic"
		g.cut = append(g.cut, email)
	}
	g.killLocked(email, "")
}

// Kill closes a user's connections, on one inbound tag or on all when tag is
// empty.
func (g *Guard) Kill(email, tag string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.killLocked(email, tag)
}

func (g *Guard) killLocked(email, tag string) {
	u := g.users[email]
	if u == nil {
		return
	}
	for c := range u.conns {
		if tag != "" && c.tag != tag {
			continue
		}
		c.close()
	}
}

func (c *conn) close() {
	c.dead.Store(true)
	for _, l := range c.links {
		if i, ok := l.(interface{ Interrupt() }); ok {
			i.Interrupt()
		} else if cl, ok := l.(interface{ Close() error }); ok {
			cl.Close() //nolint:errcheck
		}
	}
	if c.raw != nil {
		c.raw.Close() //nolint:errcheck
	}
}

// Report returns and clears the refused-connection counts and the users cut
// off since the last call.
func (g *Guard) Report() (rejected map[string]int, cut []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rejected, cut = g.rejected, g.cut
	g.rejected, g.cut = map[string]int{}, nil
	return rejected, cut
}

// Connections returns how many connections each user has open.
func (g *Guard) Connections() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]int{}
	for e, u := range g.users {
		if len(u.conns) > 0 {
			out[e] = len(u.conns)
		}
	}
	return out
}

// ticket is one admitted connection.
type ticket struct {
	g        *Guard
	email    string
	ip       string
	c        *conn
	u        *user
	up, down *rate.Limiter
	// counted is set for users with a quota: their bytes are counted as
	// they pass.
	counted bool
	// noSplice is set when the data must pass through Xray's buffers to be
	// limited or counted as it moves.
	noSplice bool
	// weight is the inbound's traffic multiplier; extra, set when it is not
	// 1, collects the difference it makes.
	weight float64
	extra  *extraBytes
	once   sync.Once
}

// weigh records n raw bytes in the direction given and returns the bytes
// the user is charged for them.
func (t *ticket) weigh(n int64, down bool) int64 {
	if t.extra == nil {
		return n
	}
	w := int64(math.Round(float64(n) * t.weight))
	if down {
		t.extra.down.Add(w - n)
	} else {
		t.extra.up.Add(w - n)
	}
	return w
}

// admit decides whether a new connection of a user from ip may start and
// registers it.
func (g *Guard) admit(email, ip, tag string, raw net.Conn) (*ticket, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked[email] != "" {
		return nil, ErrBlocked
	}
	l, limited := g.limits[email]
	now := g.now()
	if limited && !l.Expire.IsZero() && !now.Before(l.Expire) {
		g.blocked[email] = "time"
		g.cut = append(g.cut, email)
		return nil, ErrBlocked
	}
	u := g.users[email]
	if u == nil {
		u = &user{conns: map[*conn]struct{}{}, ips: map[string]*ipState{}}
		u.quota.Store(-1)
		g.users[email] = u
		g.updateRates(email, u)
	}
	if limited && l.IPs > 0 && ip != "" {
		active := map[string]bool{}
		for a, s := range u.ips {
			if s.open > 0 || now.Sub(s.last) < window() {
				active[a] = true
			}
		}
		for _, a := range l.RemoteIPs {
			active[a] = true
		}
		if !active[ip] && len(active) >= l.IPs {
			g.rejected[email]++
			return nil, ErrIPLimit
		}
	}
	if ip != "" {
		s := u.ips[ip]
		if s == nil {
			s = &ipState{}
			u.ips[ip] = s
		}
		s.open++
		s.last = now
	}
	c := &conn{tag: tag, raw: raw}
	u.conns[c] = struct{}{}
	t := &ticket{g: g, email: email, ip: ip, c: c, u: u, up: u.up, down: u.down, weight: 1}
	t.counted = limited && l.Quota != nil && g.exact
	if w, ok := g.weights[tag]; ok {
		// A weighted inbound is always counted here: splice would hide the
		// bytes until the connection closes.
		t.weight = w
		x := g.extra[email]
		if x == nil {
			x = &extraBytes{}
			g.extra[email] = x
		}
		t.extra = x
	}
	t.noSplice = t.extra != nil || limited && (l.SpeedUp > 0 || l.SpeedDown > 0 || t.counted)
	return t, nil
}

// updateRates sets the user's speed limiters from their limit. Limiters are
// shared by all of the user's connections and keep working when the rate
// changes.
func (g *Guard) updateRates(email string, u *user) {
	l := g.limits[email]
	u.up = setRate(u.up, l.SpeedUp)
	u.down = setRate(u.down, l.SpeedDown)
	if l.Quota != nil {
		u.quota.Store(*l.Quota)
	} else {
		u.quota.Store(-1)
	}
}

func setRate(lim *rate.Limiter, bps int64) *rate.Limiter {
	if bps <= 0 {
		if lim != nil {
			lim.SetLimit(rate.Inf) // open connections hold it; let them run free
		}
		return lim
	}
	burst := int(bps / 4)
	if burst < 64<<10 {
		burst = 64 << 10
	}
	if lim == nil {
		return rate.NewLimiter(rate.Limit(bps), burst)
	}
	lim.SetLimit(rate.Limit(bps))
	lim.SetBurst(burst)
	return lim
}

// track remembers the link of a connection so Kill can stop it.
func (t *ticket) track(links ...any) {
	t.g.mu.Lock()
	t.c.links = append(t.c.links, links...)
	t.g.mu.Unlock()
}

// release forgets the connection; the address counts for the IP window more.
func (t *ticket) release() {
	t.once.Do(func() {
		g := t.g
		g.mu.Lock()
		defer g.mu.Unlock()
		u := g.users[t.email]
		if u == nil {
			return
		}
		delete(u.conns, t.c)
		if s := u.ips[t.ip]; s != nil {
			s.open--
			s.last = g.now()
		}
		g.gcLocked(t.email, u)
	})
}

// gcLocked drops what a user with no connections no longer needs.
func (g *Guard) gcLocked(email string, u *user) {
	now := g.now()
	for a, s := range u.ips {
		if s.open <= 0 && now.Sub(s.last) >= window() {
			delete(u.ips, a)
		}
	}
	if len(u.conns) == 0 && len(u.ips) == 0 {
		if _, limited := g.limits[email]; !limited {
			delete(g.users, email)
		}
	}
}

// wait blocks until the limiter allows n bytes, in steps no larger than its
// burst.
func wait(ctx context.Context, lim *rate.Limiter, n int) error {
	for n > 0 {
		step := min(n, lim.Burst())
		if err := lim.WaitN(ctx, step); err != nil {
			return err
		}
		n -= step
	}
	return nil
}

// Session is a connection the guard admitted from outside Xray (OpenVPN).
type Session struct{ t *ticket }

// Release ends the session's hold on its address.
func (s *Session) Release() { s.t.release() }

type killer func()

func (k killer) Close() error {
	k()
	return nil
}

// Admit decides, as for Xray connections, whether a user may start a session
// from ip on an inbound outside Xray, and registers it; kill ends the session
// when the user is cut off.
func (g *Guard) Admit(email, ip, tag string, kill func()) (*Session, error) {
	t, err := g.admit(email, ip, tag, nil)
	if err != nil {
		return nil, err
	}
	t.track(killer(kill))
	return &Session{t: t}, nil
}
