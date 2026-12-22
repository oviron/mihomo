package socks

import (
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/stretchr/testify/require"
)

type userTunnel struct{ users chan string }

func (userTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) { _ = conn.Close() }
func (t userTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	packet.Drop()
	t.users <- metadata.InUser
}
func (userTunnel) NatTable() C.NatTable { return nil }

type socksServer struct {
	addr  string
	users chan string
}

func startSocks(t *testing.T, names ...string) socksServer {
	t.Helper()
	var users []auth.AuthUser
	for _, name := range names {
		users = append(users, auth.AuthUser{User: name, Pass: "pass"})
	}
	config := LC.AuthServer{Enable: true, Listen: "127.0.0.1:0", AuthStore: authStore.NewAuthStore(auth.NewAuthenticator(users))}
	tunnel := userTunnel{users: make(chan string, 16)}
	addition := inbound.WithInName("test")
	tcp, err := NewWithConfig(config, inbound.NewListenConfig(), tunnel, addition)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcp.Close() })
	config.Listen = tcp.Address() // UDP on the port of TCP, as in a real config
	udp, err := NewUDPWithConfig(config, inbound.NewListenConfig(), tunnel, addition)
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	return socksServer{addr: tcp.Address(), users: tunnel.users}
}

func (s socksServer) associate(t *testing.T, user string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", s.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = socks5.ClientHandshake(conn, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate, &socks5.User{Username: user, Password: "pass"})
	require.NoError(t, err)
	return conn
}

func (s socksServer) send(t *testing.T) {
	t.Helper()
	conn, err := net.Dial("udp", s.addr)
	require.NoError(t, err)
	defer conn.Close()
	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddr("192.0.2.1:53"), []byte("query"))
	require.NoError(t, err)
	_, err = conn.Write(packet)
	require.NoError(t, err)
}

func (s socksServer) requireUser(t *testing.T, want string) {
	t.Helper()
	s.send(t)
	select {
	case got := <-s.users:
		require.Equal(t, want, got)
	case <-time.After(2 * time.Second):
		t.Fatal("the datagram was dropped")
	}
}

func (s socksServer) requireDropped(t *testing.T) {
	t.Helper()
	s.send(t)
	select {
	case user := <-s.users:
		t.Fatalf("relayed a datagram without an association, user %q", user)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestUDPNeedsAssociation(t *testing.T) {
	server := startSocks(t, "alice", "bob")
	server.requireDropped(t)

	alice := server.associate(t, "alice")
	server.requireUser(t, "alice")

	// the newest user wins, the one before is back when it leaves
	bob := server.associate(t, "bob")
	server.requireUser(t, "bob")
	_ = bob.Close()
	require.Eventually(t, func() bool {
		server.send(t)
		return <-server.users == "alice"
	}, 2*time.Second, 10*time.Millisecond)

	_ = alice.Close()
	require.Eventually(t, func() bool {
		associationMu.RLock()
		defer associationMu.RUnlock()
		return len(associations) == 0
	}, 2*time.Second, 10*time.Millisecond)
	server.requireDropped(t)
}

func TestUDPAssociationOfAnotherListener(t *testing.T) {
	first, second := startSocks(t, "alice"), startSocks(t, "bob")
	first.associate(t, "alice")
	first.requireUser(t, "alice")
	second.requireDropped(t)
}

// The association is there before the client reads the reply.
func TestUDPRightAfterReply(t *testing.T) {
	server := startSocks(t, "alice")
	for i := 0; i < 200; i++ {
		conn := server.associate(t, "alice")
		server.requireUser(t, "alice")
		_ = conn.Close()
		require.Eventually(t, func() bool {
			associationMu.RLock()
			defer associationMu.RUnlock()
			return len(associations) == 0
		}, 2*time.Second, time.Millisecond)
	}
}

func TestUDPWithoutAuthentication(t *testing.T) {
	startSocks(t).requireUser(t, "")
}
