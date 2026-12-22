package proxyprotocol

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
)

func TestWrapConn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	for _, c := range []struct {
		settings map[string]any
		version  byte
	}{
		{nil, 2},
		{map[string]any{"version": 1}, 1},
		{map[string]any{"version": 2}, 2},
	} {
		m, err := New(c.settings)
		require.NoError(t, err)
		client, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		defer client.Close()
		server, err := listener.Accept()
		require.NoError(t, err)
		defer server.Close()

		wrapped, err := m.WrapConn(client)
		require.NoError(t, err)
		_, err = wrapped.Write([]byte("payload\n"))
		require.NoError(t, err)

		require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
		reader := bufio.NewReader(server)
		header, err := proxyproto.Read(reader)
		require.NoError(t, err)
		require.Equal(t, c.version, header.Version)
		require.Equal(t, proxyproto.PROXY, header.Command)
		require.Equal(t, client.LocalAddr().String(), header.SourceAddr.String())
		require.Equal(t, listener.Addr().String(), header.DestinationAddr.String())
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "payload\n", line)
	}

	_, err = New(map[string]any{"version": 3})
	require.Error(t, err)
}
