package inbound_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/require"
)

// testSessionReset: a reset fails the open conns of the session at once instead
// of leaving them to the idle timeout, and the next dial opens a new session.
func testSessionReset(t *testing.T, tunnel *TestTunnel, out C.ProxyAdapter) {
	for i := 0; i < 2; i++ {
		tunnel.DoSequentialTest(t, out)
		conn, err := out.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
		require.NoError(t, err)
		defer conn.Close()
		read := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 1))
			read <- err
		}()
		out.(C.SessionResetter).ResetSession("test")
		select {
		case err := <-read:
			require.Error(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("a conn of the old session is still open")
		}
	}
	tunnel.DoSequentialTest(t, out)
}

func TestSessionReset_Hysteria2(t *testing.T) {
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	in, err := inbound.NewHysteria2(&inbound.Hysteria2Option{
		BaseOption:  inbound.BaseOption{NameStr: "hysteria2_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:       map[string]string{"test": userUUID},
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
	})
	require.NoError(t, err)
	require.NoError(t, in.Listen(tunnel))
	defer in.Close()
	addr := netip.MustParseAddrPort(in.Address())
	out, err := outbound.NewHysteria2(outbound.Hysteria2Option{
		BasicOption: outbound.BasicOption{DialerForAPI: tunnel.NewDialer(), TunnelForAPI: tunnel},
		Name:        "hysteria2_outbound",
		Server:      addr.Addr().String(),
		Port:        int(addr.Port()),
		Password:    userUUID,
		Fingerprint: tlsFingerprint,
	})
	require.NoError(t, err)
	defer out.Close()
	testSessionReset(t, tunnel, out)
}

func TestSessionReset_Tuic(t *testing.T) {
	for _, version := range []string{"v4", "v5"} {
		t.Run(version, func(t *testing.T) {
			tunnel := NewHttpTestTunnel()
			defer tunnel.Close()
			in, err := inbound.NewTuic(&inbound.TuicOption{
				BaseOption:            inbound.BaseOption{NameStr: "tuic_inbound", Listen: "127.0.0.1", Port: "0"},
				Users:                 map[string]string{userUUID: userUUID},
				Token:                 []string{userUUID},
				Certificate:           tlsCertificate,
				PrivateKey:            tlsPrivateKey,
				AuthenticationTimeout: 5000,
			})
			require.NoError(t, err)
			require.NoError(t, in.Listen(tunnel))
			defer in.Close()
			addr := netip.MustParseAddrPort(in.Address())
			option := outbound.TuicOption{
				BasicOption: outbound.BasicOption{DialerForAPI: tunnel.NewDialer(), TunnelForAPI: tunnel},
				Name:        "tuic_outbound",
				Server:      addr.Addr().String(),
				Port:        int(addr.Port()),
				Fingerprint: tlsFingerprint,
			}
			if version == "v4" {
				option.Token = userUUID
			} else {
				option.UUID, option.Password = userUUID, userUUID
			}
			out, err := outbound.NewTuic(option)
			require.NoError(t, err)
			defer out.Close()
			testSessionReset(t, tunnel, out)
		})
	}
}
