package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/masque"

	"github.com/metacubex/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

// The IP stack outlives the tunnel: the first packet after a reconnect must go
// into the new tunnel, not to a reader left over from the closed one.
func TestMasqueReconnectKeepsFirstPacket(t *testing.T) {
	for _, mode := range []string{"mips", "gvisor"} {
		t.Run(mode, func(t *testing.T) {
			testMasqueReconnect(t, mode)
		})
	}
}

func testMasqueReconnect(t *testing.T, mode string) {
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert, err := masque.GenerateCert(serverKey)
	require.NoError(t, err)

	received := make(chan string, 16)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// one IP packet per tunnel, then the server closes it
		reader := quicvarint.NewReader(r.Body)
		if _, err := quicvarint.Read(reader); err != nil {
			return
		}
		size, err := quicvarint.Read(reader)
		if err != nil {
			return
		}
		packet := make([]byte, size)
		if _, err = io.ReadFull(reader, packet); err != nil {
			return
		}
		received <- string(packet[int(packet[0]&0x0f)*4+8:]) // the UDP payload
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: cert, PrivateKey: serverKey}}}
	server.StartTLS()
	defer server.Close()

	privateKey, err := x509.MarshalECPrivateKey(clientKey)
	require.NoError(t, err)
	publicKey, err := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	require.NoError(t, err)
	option := MasqueOption{
		Name:       "masque",
		Server:     "127.0.0.1",
		Port:       server.Listener.Addr().(*net.TCPAddr).Port,
		PrivateKey: base64.StdEncoding.EncodeToString(privateKey),
		PublicKey:  base64.StdEncoding.EncodeToString(publicKey),
		Ip:         "10.0.0.2",
		UDP:        true,
		Network:    "h2",
	}
	option.IPStack.Mode = mode
	if err = option.IPStack.validate(); err != nil {
		t.Skip(err) // a build without the tag with_gvisor
	}
	outbound, err := NewMasque(option)
	require.NoError(t, err)
	defer outbound.Close()

	target := netip.MustParseAddrPort("192.0.2.1:53")
	for i := 0; i < 4; i++ {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pc, err := outbound.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: target.Addr(), DstPort: target.Port()})
			require.NoError(t, err)
			defer pc.Close()

			payload := fmt.Sprintf("tunnel %d", i)
			_, err = pc.WriteTo([]byte(payload), net.UDPAddrFromAddrPort(target))
			require.NoError(t, err)
			select {
			case got := <-received:
				require.Equal(t, payload, got)
			case <-time.After(3 * time.Second):
				t.Fatalf("the first packet of tunnel %d is lost", i)
			}
			require.Eventually(t, func() bool { return !outbound.running.Load() }, 3*time.Second, time.Millisecond)
		}()
	}
}
