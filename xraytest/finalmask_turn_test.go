package xraytest

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/finalmask/turn/turntest"

	"github.com/stretchr/testify/require"
)

// The turn mask: the client reaches the Xray inbound through a TURN server,
// which is made here. The mask is for the client alone, Xray refuses it on an
// inbound: it sees plain UDP packets from the relay.

func fmTurn(servers ...string) obj {
	list := []obj{}
	for _, server := range servers {
		list = append(list, obj{"server": server, "username": turntest.User, "password": turntest.Pass})
	}
	return fmMask("turn", obj{"servers": list, "timeout": 1000})
}

func TestFinalmaskTurn(t *testing.T) {
	tg := startTargets(t)
	check := func(t *testing.T, proxy C.Proxy) {
		t.Helper()
		checkTCP(t, proxy, tg)
		checkUDP(t, proxy, tg)
	}

	t.Run("hysteria", func(t *testing.T) {
		s := turntest.Start(t)
		port := freePort(t)
		startXray(t, fmHysteriaInbound(port))
		check(t, fmHysteria(t, port, nil, fmTurn(s.Addr)))
		require.Equal(t, 1, s.Count("allocate"))
		require.Equal(t, 1, s.Count("channel"))
		require.Greater(t, s.Count("channel-data"), 100)
		require.Greater(t, s.Count("received"), 100)
		require.Less(t, s.Count("indication"), 100, "the packets go through the channel once it is bound")
	})

	t.Run("under-salamander-no-channel", func(t *testing.T) {
		s := turntest.Start(t)
		port := freePort(t)
		salamander := fmMask("salamander", obj{"password": "obfs-password"})
		startXray(t, fmHysteriaInbound(port, salamander))
		turn := fmTurn("turn:" + s.Addr + "?transport=udp")
		turn["settings"].(obj)["noChannelBind"] = true
		check(t, fmHysteria(t, port, nil, salamander, turn))
		require.Zero(t, s.Count("channel"))
		require.Greater(t, s.Count("indication"), 100)
	})

	// Every connection of mKCP opens a socket of its own. They share the
	// relay, each picks its packets by the conversation ID.
	t.Run("mkcp-connections-share-the-relay", func(t *testing.T) {
		s := turntest.Start(t)
		port := freePort(t)
		legacy := fmMask("mkcp-legacy", obj{"value": "seed"})
		startXray(t, fmKCPInbound(port, legacy))
		proxy := fmKCP(t, port, obj{"raw": true}, legacy, fmTurn(s.Addr))
		var wg sync.WaitGroup
		conns := make([]net.Conn, 4)
		for i := range conns {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			conn, err := proxy.DialContext(ctx, tcpMetadata(tg.tcp))
			require.NoError(t, err)
			defer conn.Close()
			conns[i] = conn
		}
		for _, conn := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				echoRoundTrip(t, conn, 64<<10)
			}()
		}
		wg.Wait()
		checkUDP(t, proxy, tg)
		require.Equal(t, 1, s.Count("allocate"))
	})

	t.Run("wireguard", func(t *testing.T) {
		s := turntest.Start(t)
		// an inner MTU that leaves room for a Send indication
		tg := tg.at(hostAddr(t))
		proxy := fmWireguard(t, nil, []obj{fmTurn(s.Addr)})
		checkTCP(t, proxy, tg)
		checkUDP(t, proxy, tg)
		require.Equal(t, 1, s.Count("allocate"))
	})

	t.Run("second-server", func(t *testing.T) {
		silent, s := turntest.Start(t), turntest.Start(t)
		silent.Update(func(s *turntest.Server) { s.Mute = true })
		port := freePort(t)
		startXray(t, fmHysteriaInbound(port))
		check(t, fmHysteria(t, port, nil, fmTurn(silent.Addr, s.Addr)))
	})

	t.Run("wrong-password", func(t *testing.T) {
		s := turntest.Start(t)
		port := freePort(t)
		startXray(t, fmHysteriaInbound(port))
		turn := fmTurn(s.Addr)
		turn["settings"].(obj)["servers"].([]obj)[0]["password"] = "wrong"
		fmCheckFails(t, fmHysteria(t, port, nil, turn), tg)
		require.Zero(t, s.Count("allocate"))
	})
}

// The client of Xray itself, through the same TURN server: what the server
// of these tests takes for well-formed is what Xray sends.
func TestFinalmaskTurnXrayClient(t *testing.T) {
	tg := startTargets(t)
	s := turntest.Start(t)
	port, socks := freePort(t), freePort(t)
	startXray(t, fmKCPInbound(port))
	startXrayConfig(t, obj{
		"log":      obj{"loglevel": "debug"},
		"inbounds": []obj{fmInbound("socks", socks, obj{"udp": false}, nil)},
		"outbounds": []obj{{
			"protocol": "vmess",
			"settings": obj{"address": "127.0.0.1", "port": port, "id": userUUID, "security": "auto"},
			"streamSettings": obj{
				"network": "kcp", "kcpSettings": obj{},
				"finalmask": obj{"udp": []obj{fmTurn(s.Addr)}},
			},
		}},
	})
	checkTCP(t, fmProxy(t, obj{"type": "socks5", "port": socks}), tg)
	require.Equal(t, 1, s.Count("allocate"))
	require.Equal(t, 1, s.Count("channel"))
	require.Greater(t, s.Count("channel-data"), 100)
}

func TestFinalmaskTurnRejectsBadOptions(t *testing.T) {
	turn := fmTurn("turn.example.org")
	for name, masks := range map[string][]obj{
		"no servers":     {fmMask("turn", nil)},
		"tls":            {fmTurn("turns:turn.example.org")},
		"no credentials": {fmMask("turn", obj{"servers": []obj{{"server": "turn.example.org"}}})},
		"not the last":   {turn, fmMask("salamander", obj{"password": "x"})},
		"twice":          {turn, turn},
	} {
		_, err := adapter.ParseProxy(obj{
			"name": "xray", "type": "hysteria2", "server": "127.0.0.1", "port": 443, "password": "x",
			"finalmask": obj{"udp": masks},
		})
		require.Error(t, err, name)
	}
}
