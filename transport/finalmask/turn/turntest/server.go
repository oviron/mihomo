// Package turntest is a small TURN server (RFC 8656, UDP only) for the tests
// of the turn mask and of xraytest. It reads and writes the messages with code
// of its own, so that a mistake in the client's is not made twice, and
// counts what does not have the form a real server asks for.
package turntest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

const (
	Realm = "turn.test"
	User  = "user"
	Pass  = "pass"
)

// Server is the TURN server. The exported fields are set before the clients
// come, or through Update.
type Server struct {
	Addr string // host:port to give to the client

	Lifetime       time.Duration // of an allocation, 10 minutes by default
	PermissionTime time.Duration // 5 minutes by default
	RefuseChannels bool
	UnsignedGrants bool // success responses have no MESSAGE-INTEGRITY
	Mute           bool // the server takes packets and does not answer

	mu      sync.Mutex
	pc      net.PacketConn
	nonce   string
	nonces  int
	clients map[string]*client
	counts  map[string]int
	bad     []string
}

type client struct {
	addr        net.Addr
	request     string // the transaction ID of the Allocate request
	relay       net.PacketConn
	expires     time.Time
	permissions map[netip.Addr]time.Time
	channels    map[uint16]netip.AddrPort
}

// Start runs a server on the loopback address until the test ends. It fails
// the test when a client sent something malformed.
func Start(t testing.TB) *Server {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Addr: pc.LocalAddr().String(), Lifetime: 10 * time.Minute, PermissionTime: 5 * time.Minute,
		pc: pc, clients: map[string]*client{}, counts: map[string]int{},
	}
	s.NewNonce()
	go s.serve()
	t.Cleanup(func() {
		_ = pc.Close()
		s.Forget()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, reason := range s.bad {
			t.Errorf("TURN server: %s", reason)
		}
	})
	return s
}

// Update changes the fields while the server runs.
func (s *Server) Update(change func(*Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// NewNonce makes the nonce the clients have stale.
func (s *Server) NewNonce() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces++
	s.nonce = fmt.Sprintf("nonce-%d", s.nonces)
}

// Forget drops every allocation, as a restart does.
func (s *Server) Forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, c := range s.clients {
		_ = c.relay.Close()
		delete(s.clients, key)
	}
}

// Allocations is the number of relays in use.
func (s *Server) Allocations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Count tells how often something happened: the granted requests "allocate",
// "refresh", "release", "permission" and "channel", "stale" for a request with
// an old nonce, and the datagrams relayed, "indication" and "channel-data"
// from the client, "received" from the peers.
func (s *Server) Count(what string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[what]
}

func (s *Server) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		if !s.Mute {
			s.handle(append([]byte(nil), buf[:n]...), from)
		}
		s.mu.Unlock()
	}
}

func (s *Server) malformed(format string, args ...any) {
	s.bad = append(s.bad, fmt.Sprintf(format, args...))
}

func (s *Server) handle(p []byte, from net.Addr) {
	c := s.clients[from.String()]
	if c != nil && time.Now().After(c.expires) {
		_ = c.relay.Close()
		delete(s.clients, from.String())
		c = nil
	}
	if len(p) >= 4 && p[0]>>6 == 1 {
		size := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) != 4+(size+3)/4*4 {
			s.malformed("channel data of %d bytes in a packet of %d", size, len(p))
			return
		}
		if c != nil {
			if to, ok := c.channels[binary.BigEndian.Uint16(p)]; ok {
				s.relay(c, to, p[4:4+size], "channel-data")
			}
		}
		return
	}

	if len(p) < 28 || binary.BigEndian.Uint32(p[4:]) != 0x2112A442 || int(binary.BigEndian.Uint16(p[2:])) != len(p)-20 || len(p)%4 != 0 {
		s.malformed("not a STUN message: %x", p)
		return
	}
	attrs := map[uint16][]byte{}
	signedLen := 0
	for rest := p[20:]; len(rest) > 0; {
		typ, size := binary.BigEndian.Uint16(rest), int(binary.BigEndian.Uint16(rest[2:]))
		if typ == 0x0008 {
			signedLen = len(p) - len(rest)
		}
		attrs[typ] = rest[4 : 4+size]
		rest = rest[4+(size+3)/4*4:]
	}
	if crc := attrs[0x8028]; len(crc) != 4 || binary.BigEndian.Uint32(crc) != crc32.ChecksumIEEE(p[:len(p)-8])^0x5354554E {
		s.malformed("wrong fingerprint in %x", p)
		return
	}

	typ := binary.BigEndian.Uint16(p)
	peer := func() netip.AddrPort {
		v := append([]byte(nil), attrs[0x0012]...)
		if len(v) != 8 && len(v) != 20 {
			return netip.AddrPort{}
		}
		for i := range v[4:] {
			v[4+i] ^= p[4+i]
		}
		ip, _ := netip.AddrFromSlice(v[4:])
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(v[2:])^0x2112)
	}
	if typ == 0x0016 { // Send indication
		if c != nil {
			s.relay(c, peer(), attrs[0x0013], "indication")
		}
		return
	}

	key := md5.Sum([]byte(User + ":" + Realm + ":" + Pass))
	answer := func(class uint16, signed bool, attrs ...[]byte) {
		out := binary.BigEndian.AppendUint16(nil, typ|class)
		out = append(out, 0, 0)
		out = append(out, p[4:20]...)
		out = append(out, bytes.Join(attrs, nil)...)
		if signed && !s.UnsignedGrants {
			binary.BigEndian.PutUint16(out[2:], uint16(len(out)-20+24))
			out = append(out, attr(0x0008, sign(key[:], out))...)
		}
		binary.BigEndian.PutUint16(out[2:], uint16(len(out)-20))
		_, _ = s.pc.WriteTo(out, from)
	}
	refuse := func(code int, reason string, attrs ...[]byte) {
		value := append([]byte{0, 0, byte(code / 100), byte(code % 100)}, reason...)
		answer(0x0110, false, append([][]byte{attr(0x0009, value)}, attrs...)...)
	}
	challenge := func(code int, reason string) {
		refuse(code, reason, attr(0x0014, []byte(Realm)), attr(0x0015, []byte(s.nonce)))
	}

	if signedLen == 0 {
		challenge(401, "Unauthorized")
		return
	}
	signed := append([]byte(nil), p[:signedLen]...)
	binary.BigEndian.PutUint16(signed[2:], uint16(signedLen-20+24))
	if string(attrs[0x0006]) != User || string(attrs[0x0014]) != Realm || !hmac.Equal(attrs[0x0008], sign(key[:], signed)) {
		challenge(401, "Unauthorized")
		return
	}
	if string(attrs[0x0015]) != s.nonce {
		s.counts["stale"]++
		challenge(438, "Stale Nonce")
		return
	}
	allocated := func() {
		answer(0x0100, true, address(0x0016, c.relay.LocalAddr().(*net.UDPAddr).AddrPort()), attr(0x000D, seconds(s.Lifetime)))
	}
	if typ == 0x0003 && c != nil && c.request == string(p[8:20]) {
		allocated() // the request was sent again
		return
	}
	if (typ == 0x0003) != (c == nil) {
		refuse(437, "Allocation Mismatch")
		return
	}

	switch typ {
	case 0x0003: // Allocate
		if !bytes.Equal(attrs[0x0019], []byte{17, 0, 0, 0}) {
			refuse(442, "Unsupported Transport Protocol")
			return
		}
		relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			refuse(508, "Insufficient Capacity")
			return
		}
		c = &client{addr: from, request: string(p[8:20]), relay: relay, expires: time.Now().Add(s.Lifetime), permissions: map[netip.Addr]time.Time{}, channels: map[uint16]netip.AddrPort{}}
		s.clients[from.String()] = c
		s.counts["allocate"]++
		go s.receive(c)
		allocated()
	case 0x0004: // Refresh
		if v := attrs[0x000D]; len(v) == 4 && binary.BigEndian.Uint32(v) == 0 {
			_ = c.relay.Close()
			delete(s.clients, from.String())
			s.counts["release"]++
			answer(0x0100, true, attr(0x000D, seconds(0)))
			return
		}
		c.expires = time.Now().Add(s.Lifetime)
		s.counts["refresh"]++
		answer(0x0100, true, attr(0x000D, seconds(s.Lifetime)))
	case 0x0008: // CreatePermission
		if !peer().IsValid() {
			refuse(400, "Bad Request")
			return
		}
		c.permissions[peer().Addr()] = time.Now().Add(s.PermissionTime)
		s.counts["permission"]++
		answer(0x0100, true)
	case 0x0009: // ChannelBind
		v := attrs[0x000C]
		if s.RefuseChannels || len(v) != 4 || !peer().IsValid() {
			refuse(400, "Bad Request")
			return
		}
		number := binary.BigEndian.Uint16(v)
		for other, to := range c.channels {
			if (other == number) != (to == peer()) {
				refuse(400, "Bad Request")
				return
			}
		}
		if number < 0x4000 || number > 0x7FFF {
			refuse(400, "Bad Request")
			return
		}
		c.channels[number] = peer()
		c.permissions[peer().Addr()] = time.Now().Add(s.PermissionTime)
		s.counts["channel"]++
		answer(0x0100, true)
	default:
		s.malformed("message type %#x", typ)
	}
}

func (s *Server) relay(c *client, to netip.AddrPort, data []byte, how string) {
	if time.Now().After(c.permissions[to.Addr()]) {
		s.counts["not-permitted"]++
		return
	}
	s.counts[how]++
	_, _ = c.relay.WriteTo(data, net.UDPAddrFromAddrPort(to))
}

// receive passes what the peers send to the relay on to the client.
func (s *Server) receive(c *client) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.relay.ReadFrom(buf)
		if err != nil {
			return
		}
		from := addr.(*net.UDPAddr).AddrPort()
		s.mu.Lock()
		if s.Mute || time.Now().After(c.permissions[from.Addr()]) {
			s.mu.Unlock()
			continue
		}
		s.counts["received"]++
		var out []byte
		for number, peer := range c.channels {
			if peer == from {
				out = binary.BigEndian.AppendUint16(nil, number)
				out = binary.BigEndian.AppendUint16(out, uint16(n))
				out = append(out, buf[:n]...)
			}
		}
		s.mu.Unlock()
		if out == nil {
			body := append(address(0x0012, from), attr(0x0013, buf[:n])...)
			out = binary.BigEndian.AppendUint16([]byte{0x00, 0x17}, uint16(len(body)))
			out = append(out, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
			out = append(out, body...)
		}
		_, _ = s.pc.WriteTo(out, c.addr)
	}
}

func sign(key, data []byte) []byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func seconds(d time.Duration) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(d/time.Second))
}

func attr(typ uint16, value []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	out = append(out, value...)
	return append(out, make([]byte, (4-len(value)%4)%4)...)
}

// address is an attribute with an IPv4 address, XORed with the magic cookie.
func address(typ uint16, addr netip.AddrPort) []byte {
	ip := addr.Addr().Unmap().As4()
	value := binary.BigEndian.AppendUint16([]byte{0, 1}, addr.Port()^0x2112)
	value = binary.BigEndian.AppendUint32(value, binary.BigEndian.Uint32(ip[:])^0x2112A442)
	return attr(typ, value)
}
