package guard

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Xray builds its features from typed protobuf messages. The guard's
// dispatcher takes the place of the default one under a message type Xray
// itself does not use; its value names the guard.
var (
	regMu    sync.Mutex
	registry = map[string]*Guard{}
	regSeq   int
)

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(ctx context.Context, config any) (any, error) {
		regMu.Lock()
		g := registry[config.(*wrapperspb.StringValue).GetValue()]
		regMu.Unlock()
		inner, err := common.CreateObject(ctx, &dispatcher.Config{})
		if err != nil {
			return nil, err
		}
		return &Dispatcher{inner: inner.(routing.Dispatcher), g: g, ctx: ctx}, nil
	}))
}

// Install puts the guard in front of Xray's dispatcher in a built config.
func Install(cfg *core.Config, g *Guard) {
	if g == nil {
		return
	}
	regMu.Lock()
	id := ""
	for k, v := range registry {
		if v == g {
			id = k
		}
	}
	if id == "" {
		regSeq++
		id = time.Now().Format("150405.000000") + "-" + string(rune('a'+regSeq%26))
		registry[id] = g
	}
	regMu.Unlock()
	marker := serial.ToTypedMessage(wrapperspb.String(id))
	want := serial.GetMessageType(&dispatcher.Config{})
	for i, app := range cfg.App {
		if app.Type == want {
			cfg.App[i] = marker
			return
		}
	}
	cfg.App = append([]*serial.TypedMessage{marker}, cfg.App...)
}

// Dispatcher is Xray's dispatcher with the guard in front.
type Dispatcher struct {
	inner routing.Dispatcher
	g     *Guard
	ctx   context.Context
}

// Background returns a context Xray's components can run in, for
// connections that come from outside Xray (the node's WireGuard server).
func (d *Dispatcher) Background() context.Context { return core.ToBackgroundDetachedContext(d.ctx) }

// Type implements common.HasType.
func (*Dispatcher) Type() any { return routing.DispatcherType() }

// Start implements common.Runnable.
func (d *Dispatcher) Start() error { return nil }

// Close implements common.Closable.
func (d *Dispatcher) Close() error { return nil }

func (d *Dispatcher) admit(ctx context.Context) (*ticket, error) {
	if d.g == nil {
		return nil, nil
	}
	ib := session.InboundFromContext(ctx)
	if ib == nil {
		return nil, nil
	}
	if ib.User == nil || ib.User.Email == "" {
		// OpenVPN's tunnel: the user is known by their tunnel address.
		if !ib.Source.IsValid() || !ib.Source.Address.Family().IsIP() {
			return nil, nil
		}
		t := d.g.speedTicket(ib.Tag, ib.Source.Address.String())
		if t == nil {
			return nil, nil
		}
		ib.CanSpliceCopy = 3
		context.AfterFunc(ctx, t.release)
		return t, nil
	}
	ip := ""
	if ib.Source.IsValid() {
		ip = ib.Source.Address.String()
	}
	t, err := d.g.admit(ib.User.Email, ip, ib.Tag, ib.Conn)
	if err != nil {
		return nil, err
	}
	if t.noSplice {
		ib.CanSpliceCopy = 3
	}
	context.AfterFunc(ctx, t.release)
	return t, nil
}

// Dispatch implements routing.Dispatcher. The returned link's Reader carries
// data to the user (download) and its Writer data from the user (upload).
func (d *Dispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	t, err := d.admit(ctx)
	if err != nil {
		return nil, err
	}
	link, err := d.inner.Dispatch(ctx, dest)
	if err != nil || t == nil {
		if t != nil {
			t.release()
		}
		return link, err
	}
	if t.down != nil || t.counted || t.extra != nil {
		link.Reader = &limitReader{Reader: link.Reader, ctx: ctx, lim: t.down, t: t, down: true}
	}
	if t.up != nil || t.counted || t.extra != nil {
		link.Writer = &limitWriter{Writer: link.Writer, ctx: ctx, lim: t.up, t: t}
	}
	t.track(link.Reader, link.Writer)
	return link, nil
}

// DispatchLink implements routing.Dispatcher. Here the inbound's link reads
// from the user (upload) and writes to the user (download).
func (d *Dispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	t, err := d.admit(ctx)
	if err != nil {
		return err
	}
	if t != nil {
		defer t.release()
		if t.up != nil || t.counted || t.extra != nil {
			link.Reader = &limitReader{Reader: link.Reader, ctx: ctx, lim: t.up, t: t}
		}
		if t.down != nil || t.counted || t.extra != nil {
			link.Writer = &limitWriter{Writer: link.Writer, ctx: ctx, lim: t.down, t: t, down: true}
		}
		t.track(link.Reader, link.Writer)
	}
	return d.inner.DispatchLink(ctx, dest, link)
}

// errQuota ends a connection whose user ran out of traffic.
var errQuota = ErrBlocked

// pass counts n bytes of the ticket's user and waits for the speed limit.
// down tells the direction, for the inbound multiplier.
func pass(ctx context.Context, t *ticket, lim *rate.Limiter, n int, down bool) error {
	if t.c.dead.Load() {
		return ErrBlocked
	}
	charged := t.weigh(int64(n), down)
	if t.counted && t.u.add(charged) {
		go t.g.cutTraffic(t.email)
		return errQuota
	}
	if lim != nil {
		return wait(ctx, lim, n)
	}
	return nil
}

type limitReader struct {
	buf.Reader
	ctx context.Context
	lim *rate.Limiter
	t   *ticket
	// down is set when the data goes to the user.
	down bool
}

func (r *limitReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.after(r.Reader.ReadMultiBuffer())
}

func (r *limitReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	tr, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return r.ReadMultiBuffer()
	}
	return r.after(tr.ReadMultiBufferTimeout(d))
}

func (r *limitReader) after(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := mb.Len(); n > 0 {
		if perr := pass(r.ctx, r.t, r.lim, int(n), r.down); perr != nil {
			buf.ReleaseMulti(mb)
			return nil, perr
		}
	}
	return mb, err
}

func (r *limitReader) Interrupt()   { common.Interrupt(r.Reader) }
func (r *limitReader) Close() error { return common.Close(r.Reader) }

type limitWriter struct {
	buf.Writer
	ctx context.Context
	lim *rate.Limiter
	t   *ticket
	// down is set when the data goes to the user.
	down bool
}

func (w *limitWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if n := mb.Len(); n > 0 {
		if err := pass(w.ctx, w.t, w.lim, int(n), w.down); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *limitWriter) Interrupt()   { common.Interrupt(w.Writer) }
func (w *limitWriter) Close() error { return common.Close(w.Writer) }
