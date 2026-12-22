package turn

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask/turn/turntest"

	"github.com/stretchr/testify/require"
)

// testDialer opens the sockets to the TURN servers and counts them.
type testDialer struct{ dials atomic.Int32 }

func (d *testDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dials.Add(1)
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}

func (d *testDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	panic("not used")
}

func serverOption(addr string) map[string]any {
	return map[string]any{"server": addr, "username": turntest.User, "password": turntest.Pass}
}

func newMask(t *testing.T, options map[string]any, servers ...string) *Mask {
	t.Helper()
	list := []any{}
	for _, addr := range servers {
		list = append(list, serverOption(addr))
	}
	settings := map[string]any{"servers": list}
	for key, value := range options {
		settings[key] = value
	}
	m, err := New(settings)
	require.NoError(t, err)
	m.tick = 20 * time.Millisecond
	t.Cleanup(func() {
		m.mu.Lock()
		a := m.alloc
		m.mu.Unlock()
		if a != nil {
			a.close(net.ErrClosed)
		}
	})
	return m
}

func dial(t *testing.T, m *Mask, dest netip.AddrPort) *conn {
	t.Helper()
	pc, err := m.DialPacketConn(context.Background(), &testDialer{}, dest)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	return pc.(*conn)
}

// startEcho is the server behind the relay.
func startEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func echo(t *testing.T, c net.PacketConn, dest netip.AddrPort, text string) {
	t.Helper()
	// the address given to WriteTo does not matter
	n, err := c.WriteTo([]byte(text), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 9})
	require.NoError(t, err)
	require.Equal(t, len(text), n)
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 65535)
	n, from, err := c.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, text, string(buf[:n]))
	require.Equal(t, dest.String(), from.String())
}

func eventually(t *testing.T, condition func() bool, msg string) {
	t.Helper()
	require.Eventually(t, condition, 5*time.Second, 5*time.Millisecond, msg)
}

func TestSettings(t *testing.T) {
	with := func(key string, value any) map[string]any {
		return map[string]any{"servers": []any{serverOption("turn.example.com")}, key: value}
	}
	for name, settings := range map[string]map[string]any{
		"nothing":     {},
		"no servers":  {"servers": []any{}},
		"no server":   {"servers": []any{map[string]any{"username": "u", "password": "p"}}},
		"no username": {"servers": []any{map[string]any{"server": "turn.example.com", "password": "p"}}},
		"no password": {"servers": []any{map[string]any{"server": "turn.example.com", "username": "u"}}},
		"long name":   {"servers": []any{map[string]any{"server": "turn.example.com", "username": strings.Repeat("u", 513), "password": "p"}}},
		"timeout":     with("timeout", -1),
		"lifetime":    with("lifetime", -1),
		"idle":        with("idle", -1),
	} {
		_, err := New(settings)
		require.Error(t, err, name)
	}

	m, err := New(with("no-channel-bind", false))
	require.NoError(t, err)
	require.Equal(t, server{addr: "turn.example.com:3478", username: "user", password: "pass"}, m.servers[0])
	require.Equal(t, []time.Duration{5 * time.Second, 600 * time.Second, 300 * time.Second}, []time.Duration{m.timeout, m.lifetime, m.idle})
	require.False(t, m.noChannelBind)

	// the names of Xray-core, values below and above the bounds
	m, err = New(map[string]any{"servers": []any{serverOption("a"), serverOption("b")}, "timeout": 1, "lifetime": 1, "idle": 1, "noChannelBind": true})
	require.NoError(t, err)
	require.Len(t, m.servers, 2)
	require.Equal(t, []time.Duration{500 * time.Millisecond, time.Minute, time.Second}, []time.Duration{m.timeout, m.lifetime, m.idle})
	require.True(t, m.noChannelBind)
	const huge = int64(1) << 62
	m, err = New(map[string]any{"servers": []any{serverOption("a")}, "timeout": huge, "lifetime": huge, "idle": huge})
	require.NoError(t, err)
	require.Equal(t, []time.Duration{30 * time.Second, time.Hour, time.Hour}, []time.Duration{m.timeout, m.lifetime, m.idle})
}

func TestParseServer(t *testing.T) {
	for in, want := range map[string]string{
		"turn.example.com":                "turn.example.com:3478",
		"turn.example.com:3479":           "turn.example.com:3479",
		"turn:turn.example.com:3478":      "turn.example.com:3478",
		"TURN://turn.example.com":         "turn.example.com:3478",
		"turn:1.2.3.4:3478?transport=udp": "1.2.3.4:3478",
		"[::1]:3479":                      "[::1]:3479",
		"[::1]":                           "[::1]:3478",
		"2001:db8::1":                     "[2001:db8::1]:3478",
		" turn.example.com:3478 ":         "turn.example.com:3478",
	} {
		got, err := parseServer(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", "turn:", "turns:example.com:5349", "stun:example.com:3478", "turn:example.com:3478?transport=tcp",
		"http://example.com:3478", "turn:user:pass@example.com:3478", "example.com:0", "example.com:70000", "example.com:x", "a:b:c",
	} {
		_, err := parseServer(in)
		require.Error(t, err, in)
	}
}

// The test vectors of RFC 5769.
func TestSTUNVectors(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		require.NoError(t, err)
		return b
	}
	request := unhex("000100602112a44278ad3433c6ad72c029da412e" +
		"00060012e3839ee38388e383aae38383e382afe382b90000" +
		"0015001c662f2f3439396b39353464364f4c33346f4c394653547679363473410014000b6578616d706c652e6f726700" +
		"00080014f67024656dd64a3e02b8e0712e85c9a28ca89666")
	key := credentialKey("マトリックス", "example.org", "TheMatrIX")
	m, err := parseMessage(request)
	require.NoError(t, err)
	require.True(t, m.verify(key))
	require.False(t, m.verify(credentialKey("マトリックス", "example.org", "thematrix")))

	// written by our side
	b := newMessage(0x0001, 0)
	copy(b.raw[8:], request[8:20])
	for _, attr := range m.attrs[:3] {
		b.add(attr.typ, attr.value)
	}
	b.addIntegrity(key)
	require.Equal(t, request, b.raw)

	// XOR-MAPPED-ADDRESS, of either family
	for text, addr := range map[string]string{
		"0101000c2112a442b7e7a701bc34d686fa87dfae 00200008 0001a147e112a643":                         "192.0.2.1:32853",
		"010100182112a442b7e7a701bc34d686fa87dfae 00200014 0002a1470113a9faa5d3f179bc25f4b5bed2b9d9": "[2001:db8:1234:5678:11:2233:4455:6677]:32853",
	} {
		raw := unhex(text)
		m, err := parseMessage(raw)
		require.NoError(t, err)
		got, ok := m.address(0x0020)
		require.True(t, ok)
		require.Equal(t, addr, got.String())
		b := newMessage(0x0101, 0)
		copy(b.raw[8:], raw[8:20])
		b.addAddress(0x0020, got)
		require.Equal(t, raw, b.raw)
	}

	// whatever is cut or changed, nothing panics
	for i := range request {
		_, err := parseMessage(request[:i])
		require.Error(t, err)
		for _, v := range []byte{0, 0xFF, request[i] + 4} {
			broken := append([]byte(nil), request...)
			broken[i] = v
			if m, err := parseMessage(broken); err == nil {
				_ = m.verify(key)
				_, _ = m.address(attrRealm)
				_ = m.serverError().Error()
			}
		}
	}
}

func TestChannelData(t *testing.T) {
	for size := 0; size < 9; size++ {
		payload := []byte("12345678")[:size]
		raw := appendChannelData(nil, 0x4001, payload)
		require.Equal(t, 4+(size+3)/4*4, len(raw))
		channel, got, ok := parseChannelData(raw)
		require.True(t, ok)
		require.Equal(t, uint16(0x4001), channel)
		require.Equal(t, string(payload), string(got))
	}
	for _, raw := range []string{"", "\x40\x00\x00", "\x40\x00\x00\x01", "\x3f\xff\x00\x00", "\x80\x00\x00\x00"} {
		_, _, ok := parseChannelData([]byte(raw))
		require.False(t, ok, "%x", raw)
	}
}

func TestEcho(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	c := dial(t, newMask(t, nil, s.Addr), dest)
	for i := 0; i < 10; i++ {
		echo(t, c, dest, strings.Repeat("x", i+1))
	}
	eventually(t, func() bool { return s.Count("channel") == 1 }, "a channel is bound")
	before := s.Count("indication")
	require.GreaterOrEqual(t, before, bindAfter)
	eventually(t, func() bool { echo(t, c, dest, "bound"); return s.Count("channel-data") > 0 }, "the channel is used")
	n := s.Count("indication")
	echo(t, c, dest, strings.Repeat("large", 280))
	require.Equal(t, n, s.Count("indication"))
	require.Equal(t, 1, s.Count("permission"))
	require.NotEqual(t, dest.String(), c.LocalAddr().String())
	_, err := c.WriteTo(make([]byte, maxPayload+1), nil)
	require.Error(t, err)
}

func TestNoChannelBind(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	c := dial(t, newMask(t, map[string]any{"no-channel-bind": true}, s.Addr), dest)
	for i := 0; i < 10; i++ {
		echo(t, c, dest, "indication")
	}
	require.Equal(t, 10, s.Count("indication"))
	require.Zero(t, s.Count("channel"))
	require.Zero(t, c.peer.channel)
}

func TestRefusedChannel(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	s.Update(func(s *turntest.Server) { s.RefuseChannels = true })
	c := dial(t, newMask(t, nil, s.Addr), dest)
	for i := 0; i < 10; i++ {
		echo(t, c, dest, "still there")
	}
	require.Equal(t, 10, s.Count("indication"))
}

// The connections of a mask share the relay, and each gets what comes from
// its server.
func TestSharedAllocation(t *testing.T) {
	s, dest, other := turntest.Start(t), startEcho(t), startEcho(t)
	m := newMask(t, nil, s.Addr)
	d := &testDialer{}
	conns := make(chan net.PacketConn, 8)
	for i := 0; i < cap(conns); i++ {
		go func() {
			c, err := m.DialPacketConn(context.Background(), d, dest)
			if err != nil {
				t.Error(err)
			}
			conns <- c
		}()
	}
	var last net.PacketConn
	for i := 0; i < cap(conns); i++ {
		last = <-conns
		require.NotNil(t, last)
		defer last.Close()
	}
	require.Equal(t, 1, s.Count("allocate"))
	require.EqualValues(t, 1, d.dials.Load())
	echo(t, last, dest, "to all of them")

	c := dial(t, m, other)
	echo(t, c, other, "to one")
	require.Equal(t, 1, s.Allocations())
	require.NoError(t, last.Close())
	echo(t, c, other, "the others stay")
	require.Len(t, c.readCh, 0)
}

func TestFailover(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer silent.Close()
	s, dest := turntest.Start(t), startEcho(t)
	m := newMask(t, map[string]any{"timeout": 500}, silent.LocalAddr().String(), s.Addr)

	// The dial is over before the first server has been given up. The next
	// one gets the relay that is made meanwhile.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = m.DialPacketConn(ctx, &testDialer{}, dest)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	c := dial(t, m, dest)
	echo(t, c, dest, "failover")
	require.Equal(t, 1, s.Count("allocate"))
}

func TestDialFails(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	fails := func(m *Mask, dest netip.AddrPort, reason string) {
		t.Helper()
		_, err := m.DialPacketConn(context.Background(), &testDialer{}, dest)
		require.ErrorContains(t, err, reason)
	}
	m, err := New(map[string]any{"servers": []any{map[string]any{"server": s.Addr, "username": turntest.User, "password": "wrong"}}})
	require.NoError(t, err)
	fails(m, dest, "wrong username or password")
	require.Zero(t, s.Allocations())

	m = newMask(t, map[string]any{"timeout": 500}, s.Addr)
	fails(m, netip.AddrPort{}, "no server address")
	fails(m, netip.MustParseAddrPort("[2001:db8::1]:443"), "other family")

	silent := turntest.Start(t)
	silent.Update(func(s *turntest.Server) { s.Mute = true })
	fails(newMask(t, map[string]any{"timeout": 500}, silent.Addr), dest, "does not answer")

	// what the server grants without knowing the password does not count
	unsigned := turntest.Start(t)
	unsigned.Update(func(s *turntest.Server) { s.UnsignedGrants = true })
	fails(newMask(t, map[string]any{"timeout": 500}, unsigned.Addr), dest, "does not answer")
}

// Everything the server grants runs out in a second or two and is renewed,
// with the nonce going stale in between.
func TestRenewal(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	s.Update(func(s *turntest.Server) { s.Lifetime, s.PermissionTime = time.Second, time.Second })
	m := newMask(t, nil, s.Addr)
	m.grant, m.renew = time.Second, 500*time.Millisecond
	c := dial(t, m, dest)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		echo(t, c, dest, "renewed")
		if s.Count("refresh") == 1 {
			s.NewNonce()
		}
	}
	require.Equal(t, 1, s.Count("allocate"))
	require.GreaterOrEqual(t, s.Count("refresh"), 3)
	require.GreaterOrEqual(t, s.Count("permission"), 3)
	require.GreaterOrEqual(t, s.Count("channel"), 3)
	require.Positive(t, s.Count("stale"))
	require.Zero(t, s.Count("not-permitted"))
}

// A server that has lost the allocation: the connections end, and a new one
// gets a new relay at the first attempt.
func TestServerRestart(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	m := newMask(t, nil, s.Addr)
	c := dial(t, m, dest)
	echo(t, c, dest, "before")
	s.Forget()
	c.alloc.heard.Store(0) // as if some time had passed
	next := dial(t, m, dest)
	echo(t, next, dest, "after")
	require.Equal(t, 2, s.Count("allocate"))
	require.NoError(t, c.SetReadDeadline(time.Time{}))
	_, _, err := c.ReadFrom(make([]byte, 100))
	require.ErrorContains(t, err, "437")
	_, err = c.WriteTo([]byte("x"), nil)
	require.ErrorContains(t, err, "437")
}

// A server that stops answering is given up after a few requests.
func TestServerGone(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	m := newMask(t, map[string]any{"timeout": 500}, s.Addr)
	m.grant, m.renew = time.Second, 2*time.Second // always due
	c := dial(t, m, dest)
	echo(t, c, dest, "before")
	s.Update(func(s *turntest.Server) { s.Mute = true })
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _, err := c.ReadFrom(make([]byte, 100))
	require.ErrorIs(t, err, errTimeout)
}

func TestDeadlinesAndClose(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	c := dial(t, newMask(t, nil, s.Addr), dest)
	buf := make([]byte, 100)
	require.NoError(t, c.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
	_, _, err := c.ReadFrom(buf)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, c.SetWriteDeadline(time.Now().Add(-time.Second)))
	_, err = c.WriteTo(buf, nil)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, c.SetDeadline(time.Time{}))
	echo(t, c, dest, "after a deadline")

	require.NoError(t, c.SetDeadline(time.Time{}))
	done := make(chan error, 1)
	go func() { _, _, err := c.ReadFrom(buf); done <- err }()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, c.Close())
	require.NoError(t, c.Close())
	require.ErrorIs(t, <-done, net.ErrClosed)
	_, err = c.WriteTo(buf, nil)
	require.ErrorIs(t, err, net.ErrClosed)
}

// The relay is given back once it has not been used for the idle time, and
// nothing is left running.
func TestIdleRelease(t *testing.T) {
	s, dest := turntest.Start(t), startEcho(t)
	running := runtime.NumGoroutine()
	m := newMask(t, map[string]any{"idle": 1}, s.Addr)
	c := dial(t, m, dest)
	time.Sleep(1200 * time.Millisecond)
	echo(t, c, dest, "in use for longer than the idle time")
	require.NoError(t, c.Close())
	again := dial(t, m, dest)
	echo(t, again, dest, "the same relay")
	require.Equal(t, 1, s.Count("allocate"))
	require.NoError(t, again.Close())
	eventually(t, func() bool { return s.Allocations() == 0 }, "the relay is released")
	require.Equal(t, 1, s.Count("release"))
	// not with Eventually, which has goroutines of its own
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > running && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > running {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines, want %d:\n%s", n, running, buf[:runtime.Stack(buf, true)])
	}

	next := dial(t, m, dest)
	echo(t, next, dest, "a new relay")
	require.Equal(t, 2, s.Count("allocate"))
}
