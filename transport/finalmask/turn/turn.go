// Package turn is the "turn" UDP mask of Xray-core's finalmask: the datagrams
// reach the server through a TURN relay (RFC 8656), the kind video calls use.
// The client sees and is seen by the TURN server only; the proxy server gets
// plain UDP packets from the relay and needs no setting.
//
//	udp:
//	  - type: turn
//	    settings:
//	      servers:              # tried in this order until one gives a relay
//	        - {server: "turn.example.com:3478", username: user, password: secret}
//	      timeout: 5000         # ms a server has to give the relay or to answer, 500-30000
//	      lifetime: 600         # seconds to ask the relay for, 60-3600; it is renewed
//	      idle: 300             # seconds an unused relay is kept, 1-3600
//	      no-channel-bind: false
//
// The client talks to the TURN server over UDP. A server is "host",
// "host:port" (3478 by default) or a turn: URI.
//
// All the connections of a proxy share one relay, an allocation in the words
// of TURN, and so have one source address for the server. What the server
// sends is given to each of them that is open to its address; the transport
// above picks its own, by the connection ID of QUIC or the conversation of
// mKCP.
//
// The first packets go out as Send indications, which add 44 bytes or more to
// each (56 for an IPv6 server). Then the client binds a channel, which adds 4
// to 7. With no-channel-bind it does not.
package turn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask/mask"
)

func init() {
	mask.RegisterUDP("turn", func(settings map[string]any) (mask.UDPMask, error) {
		return New(settings)
	})
}

// Options are the settings of the mask. What is 0 is left to the default, and
// what is out of bounds is brought within them, as Xray-core does.
type Options struct {
	Servers []ServerOptions `mask:"servers,omitempty"`
	// Timeout is how long a server may take to give the relay, and to answer
	// any later request, in milliseconds.
	Timeout int64 `mask:"timeout,omitempty"`
	// Lifetime of the relay to ask for, in seconds. The server decides.
	Lifetime int64 `mask:"lifetime,omitempty"`
	// Idle is how long the relay is kept without connections, in seconds.
	Idle int64 `mask:"idle,omitempty"`
	// NoChannelBind sends everything in Send indications.
	NoChannelBind bool `mask:"no-channel-bind,omitempty"`
}

// ServerOptions describe a TURN server.
type ServerOptions struct {
	Server   string `mask:"server,omitempty"`
	Username string `mask:"username,omitempty"`
	Password string `mask:"password,omitempty"`
}

type server struct {
	addr, username, password string
}

const (
	defaultLifetime = 600 * time.Second
	// Permissions last 5 minutes on the server and channels 10, both are
	// taken for 5 minutes here.
	grantLifetime = 300 * time.Second
	renewBefore   = 60 * time.Second
	tickInterval  = 2 * time.Second
)

// Mask is a parsed turn mask. It holds the relay its connections share.
type Mask struct {
	mask.CarrierOnly
	servers       []server
	timeout       time.Duration
	lifetime      time.Duration
	idle          time.Duration
	noChannelBind bool

	// how often the relay is looked after and how long its grants last,
	// shorter in tests
	tick, grant, renew time.Duration

	mu       sync.Mutex
	alloc    *allocation // nil when there is none
	building *building   // nil when none is being made
}

// building is an allocation in the making, which every dial meanwhile waits for.
type building struct {
	done  chan struct{}
	alloc *allocation
	err   error
}

var _ mask.UDPCarrier = (*Mask)(nil)

// New builds the mask from its settings.
func New(settings map[string]any) (*Mask, error) {
	var options Options
	if err := mask.Decode(settings, &options); err != nil {
		return nil, err
	}
	if len(options.Servers) == 0 {
		return nil, errors.New("empty servers")
	}
	m := &Mask{noChannelBind: options.NoChannelBind, tick: tickInterval, grant: grantLifetime, renew: renewBefore}
	for _, o := range options.Servers {
		addr, err := parseServer(o.Server)
		if err != nil {
			return nil, fmt.Errorf("server %q: %w", o.Server, err)
		}
		if o.Username == "" || o.Password == "" {
			return nil, fmt.Errorf("server %q: username and password are required", o.Server)
		}
		if len(o.Username) > 512 {
			return nil, fmt.Errorf("server %q: the username is longer than 512 bytes", o.Server)
		}
		m.servers = append(m.servers, server{addr: addr, username: o.Username, password: o.Password})
	}
	for _, v := range []struct {
		name                 string
		value                int64
		unit                 time.Duration
		preset, least, limit time.Duration
		dst                  *time.Duration
	}{
		{"timeout", options.Timeout, time.Millisecond, 5 * time.Second, 500 * time.Millisecond, 30 * time.Second, &m.timeout},
		{"lifetime", options.Lifetime, time.Second, defaultLifetime, time.Minute, time.Hour, &m.lifetime},
		{"idle", options.Idle, time.Second, 300 * time.Second, time.Second, time.Hour, &m.idle},
	} {
		switch {
		case v.value < 0:
			return nil, fmt.Errorf("%s must not be negative", v.name)
		case v.value == 0:
			*v.dst = v.preset
		default:
			// bounded before it is multiplied, which could overflow
			*v.dst = max(time.Duration(min(v.value, int64(v.limit/v.unit)))*v.unit, v.least)
		}
	}
	return m, nil
}

// parseServer returns the host:port of a TURN server.
func parseServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "turns:"):
		return "", errors.New("TURN over TLS is not supported")
	case strings.HasPrefix(low, "stun:"), strings.HasPrefix(low, "stuns:"):
		return "", errors.New("a STUN server does not relay")
	case strings.HasPrefix(low, "turn://"):
		s = s[len("turn://"):]
	case strings.HasPrefix(low, "turn:"):
		s = s[len("turn:"):]
	case strings.Contains(low, "://"):
		return "", errors.New("unsupported scheme")
	}
	s, query, _ := strings.Cut(s, "?")
	for _, item := range strings.Split(query, "&") {
		if key, value, ok := strings.Cut(item, "="); ok && key == "transport" && !strings.EqualFold(value, "udp") {
			return "", errors.New("only transport=udp is supported")
		}
	}
	if strings.ContainsAny(s, "/@") {
		return "", errors.New("want host or host:port")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, "3478"
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", errors.New("no host")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", errors.New("invalid address")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(n))), nil
}

// DialPacketConn returns a connection to dest, the proxy server, through the
// relay, which is made first when there is none.
func (m *Mask) DialPacketConn(ctx context.Context, dialer mask.Dialer, dest netip.AddrPort) (net.PacketConn, error) {
	if !dest.IsValid() || dest.Addr().IsUnspecified() || dest.Port() == 0 {
		return nil, errors.New("turn: no server address to relay to")
	}
	for first := true; ; first = false {
		a, err := m.acquire(ctx, dialer)
		if err != nil {
			return nil, fmt.Errorf("turn: %w", err)
		}
		c, err := a.open(ctx, dest)
		if err == nil {
			return c, nil
		}
		// The server may have lost a relay that was kept for later.
		if !first || !a.closed() || ctx.Err() != nil {
			return nil, fmt.Errorf("turn: %w", err)
		}
	}
}

// acquire returns the shared allocation, to be given back with release. A new
// one is made apart from ctx: when a server is slow the dial that needed the
// allocation may be over before the next server is tried, and the dial after
// it finds the work done.
func (m *Mask) acquire(ctx context.Context, dialer mask.Dialer) (*allocation, error) {
	m.mu.Lock()
	if a := m.alloc; a != nil && !a.closed() {
		a.refs++
		m.mu.Unlock()
		return a, nil
	}
	b := m.building
	if b == nil {
		b = &building{done: make(chan struct{})}
		m.building = b
		go m.build(context.WithoutCancel(ctx), dialer, b)
	}
	m.mu.Unlock()

	select {
	case <-b.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if b.err != nil {
		return nil, b.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.alloc.closed() {
		return nil, b.alloc.closeError()
	}
	b.alloc.refs++
	return b.alloc, nil
}

func (m *Mask) build(ctx context.Context, dialer mask.Dialer, b *building) {
	var failures []string
	for _, s := range m.servers {
		a, err := newAllocation(ctx, m, s, dialer)
		if err == nil {
			b.alloc = a
			break
		}
		failures = append(failures, fmt.Sprintf("%s: %v", s.addr, err))
	}
	m.mu.Lock()
	m.building = nil
	if b.alloc != nil {
		m.alloc = b.alloc
		m.alloc.idleAt = time.Now().Add(m.idle)
		go b.alloc.maintain()
	} else {
		b.err = errors.New(strings.Join(failures, "; "))
	}
	m.mu.Unlock()
	close(b.done)
}

func (m *Mask) release(a *allocation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.refs--
	a.idleAt = time.Now().Add(m.idle)
}

// expire takes a out of use when it has had no connections for long enough.
func (m *Mask) expire(a *allocation, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.refs > 0 || now.Before(a.idleAt) {
		return false
	}
	if m.alloc == a {
		m.alloc = nil
	}
	return true
}

func (m *Mask) forget(a *allocation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alloc == a {
		m.alloc = nil
	}
}
