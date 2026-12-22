package xraytest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// The xmc mask: the connection logs in like a Minecraft client before it
// carries anything. Every connection takes about half a second of scheduled
// pauses and a few hundred kilobytes of padding, and the first one to a server
// is preceded by a status request over a connection of its own.

// fmXMCProfile is a player profile in the names of Xray's JSON, which mihomo
// accepts as well.
func fmXMCProfile(username string) obj {
	digest := sha256.Sum256([]byte(username))
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
	return obj{
		"username":          username,
		"uuid":              uuid,
		"texturesValue":     base64.StdEncoding.EncodeToString(bytes.Repeat(digest[:], 12)),
		"texturesSignature": base64.StdEncoding.EncodeToString(bytes.Repeat(digest[:], 16)),
	}
}

func fmXMCSettings(password, hostname string, usernames ...string) obj {
	profiles := make([]obj, len(usernames))
	for i, username := range usernames {
		profiles[i] = fmXMCProfile(username)
	}
	settings := obj{"password": password, "profiles": profiles}
	if hostname != "" {
		settings["hostname"] = hostname
	}
	return settings
}

// fmXMCStart runs a VLESS inbound of Xray under the xmc mask with the server
// settings and returns it with a mihomo outbound that has the client
// settings and goes through a tap.
func fmXMCStart(t *testing.T, flow string, tls bool, server, client obj) (*xray, C.Proxy, *fmTap) {
	t.Helper()
	port := freePort(t)
	stream := obj{"network": "raw", "finalmask": obj{"tcp": []obj{fmMask("xmc", server)}}}
	if tls {
		stream["security"] = "tls"
		stream["tlsSettings"] = tlsSettings()
	}
	x := startXray(t, fmInbound("vless", port, fmVlessSettings(flow), stream))
	tap := fmStartTap(t, port)
	mapping := obj{
		"type": "vless", "port": tap.port, "uuid": userUUID, "udp": true,
		"finalmask": obj{"tcp": []obj{fmMask("xmc", client)}},
	}
	if flow != "" {
		mapping["flow"] = flow
	}
	if tls {
		mapping["tls"] = true
		mapping["skip-cert-verify"] = true
		mapping["servername"] = "example.org"
	}
	return x, fmProxy(t, mapping), tap
}

// fmXMCClientStream returns what the client of the first connection sent so
// far, however TCP cut it into reads. The tap keeps the first 64 reads.
func fmXMCClientStream(tap *fmTap) (stream []byte, complete bool) {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	return bytes.Join(tap.reads, nil), len(tap.reads) < 64
}

// fmXMCCheckHandshakePacket expects the connection to begin with the
// Handshake packet of a Minecraft client of the given protocol version that
// wants to log in to host and the port it dialed. The packet is not encrypted.
func fmXMCCheckHandshakePacket(t *testing.T, tap *fmTap, version uint64, host string) {
	t.Helper()
	want := append(binary.AppendUvarint([]byte{0x00}, version), byte(len(host)))
	want = append(want, host...)
	want = append(want, byte(tap.port>>8), byte(tap.port), 0x02)
	// a packet is its length as a varint and that many bytes
	stream, _ := fmXMCClientStream(tap)
	length, size := binary.Uvarint(stream)
	require.Greater(t, size, 0, "the connection begins with %x", stream)
	require.GreaterOrEqual(t, uint64(len(stream)-size), length)
	require.Equal(t, want, stream[size:size+int(length)])
}

// fmXMCDialError returns the error of a connection that must not work.
func fmXMCDialError(t *testing.T, proxy C.ProxyAdapter, tg targets) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(ctx, tcpMetadata(tg.tcp))
	if err != nil {
		return err
	}
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	if _, err = conn.Write([]byte("ping")); err != nil {
		return err
	}
	_, err = conn.Read(make([]byte, 4))
	require.Error(t, err, "the connection must not work")
	return err
}

func TestFinalmaskXMC(t *testing.T) {
	tg := startTargets(t)

	// A password of 8 bytes, the address the client dials as the server
	// address of the Handshake packet.
	t.Run("plain", func(t *testing.T) {
		settings := fmXMCSettings("8-bytes!", "", "Player_One")
		_, proxy, tap := fmXMCStart(t, "", false, settings, settings)
		checkTCP(t, proxy, tg)
		checkUDP(t, proxy, tg)
		fmXMCCheckHandshakePacket(t, tap, 777, "127.0.0.1")
	})

	// A password of 32 bytes, a hostname, two profiles on both sides, TLS
	// inside the mask.
	t.Run("tls-hostname-two-profiles", func(t *testing.T) {
		settings := fmXMCSettings("0123456789abcdef0123456789abcdef", "mc.example.org", "Player_One", "second_player")
		_, proxy, tap := fmXMCStart(t, "", true, settings, settings)
		checkTCP(t, proxy, tg)
		checkUDP(t, proxy, tg)
		fmXMCCheckHandshakePacket(t, tap, 777, "mc.example.org")
	})

	// The client logs in as a profile from the end of the server's list;
	// its settings are spelled the mihomo way. A password of 41 bytes.
	t.Run("kebab-case-last-profile", func(t *testing.T) {
		password := strings.Repeat("41 bytes ", 5)[:41]
		server := fmXMCSettings(password, "", "Player_One", "second_player", "third")
		third := fmXMCProfile("third")
		client := obj{"password": password, "profiles": []obj{{
			"username": "third", "uuid": strings.ReplaceAll(third["uuid"].(string), "-", ""),
			"textures-value": third["texturesValue"], "textures-signature": third["texturesSignature"],
		}}}
		_, proxy, _ := fmXMCStart(t, "", false, server, client)
		checkTCP(t, proxy, tg)
	})

	// Vision writes to the connection under TLS, which is the mask.
	t.Run("vision", func(t *testing.T) {
		settings := fmXMCSettings("vision-password", "mc.example.org", "Player_One")
		_, proxy, _ := fmXMCStart(t, "xtls-rprx-vision", true, settings, settings)
		checkTCP(t, proxy, tg)
		checkTLS(t, proxy, tg)
		checkUDP(t, proxy, tg)
	})

	// The server sends a keep-alive packet every 15 seconds, and both sides a
	// packet per tick. The caller gives up on a Read after 16 seconds of that,
	// and the stream goes on.
	t.Run("keep-alive", func(t *testing.T) {
		settings := fmXMCSettings("keep-alive", "", "Player_One")
		_, proxy, _ := fmXMCStart(t, "", false, settings, settings)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		conn, err := proxy.DialContext(ctx, tcpMetadata(tg.tcp))
		require.NoError(t, err)
		defer conn.Close()
		echoRoundTrip(t, conn, 4)

		require.NoError(t, conn.SetReadDeadline(time.Now().Add(16*time.Second)))
		_, err = conn.Read(make([]byte, 4))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, conn.SetReadDeadline(time.Time{}))

		echoRoundTrip(t, conn, 4)
		echoRoundTrip(t, conn, 100_000)
	})

	// The server presents an older version: the client learns it from the
	// status. Its Login Success has no session ID.
	t.Run("older-version", func(t *testing.T) {
		server := fmXMCSettings("older version", "", "Player_One")
		server["protocolVersion"] = 775
		_, proxy, tap := fmXMCStart(t, "", false, server, fmXMCSettings("older version", "", "Player_One"))
		checkTCP(t, proxy, tg)
		fmXMCCheckHandshakePacket(t, tap, 775, "127.0.0.1")
	})

	// A configured version is taken as it is, and a server of another one
	// refuses the client.
	t.Run("fixed-version", func(t *testing.T) {
		server := fmXMCSettings("fixed version", "", "Player_One")
		server["protocolVersion"] = 776
		_, proxy, tap := fmXMCStart(t, "", false, server, server)
		checkTCP(t, proxy, tg)
		fmXMCCheckHandshakePacket(t, tap, 776, "127.0.0.1")

		client := fmXMCSettings("fixed version", "", "Player_One")
		client["protocol-version"] = 777
		x, proxy, _ := fmXMCStart(t, "", false, server, client)
		require.ErrorContains(t, fmXMCDialError(t, proxy, tg), "multiplayer.disconnect.incompatible")
		x.waitCount(t, "unsupported protocol version: 777 (server presents 776)", 1)
	})

	// The padding and the channels can be chosen.
	for name, change := range map[string]obj{
		"no-padding":     {"noPadding": true},
		"empty-paddings": {"paddings": []obj{}},
		"paddings": {"paddings": []obj{
			{"length": "1000-2000", "direction": "c2s"},
			{"length": "300000", "direction": "s2c", "delay": "20"},
			{"length": "40000-50000", "direction": "c2s", "delay": "10-30"},
			{"length": "5", "direction": "s2c"},
		}},
		"channels": {"dataChannel": "my.mod:stream/a", "paddingChannel": "my.mod:sync"},
	} {
		t.Run(name, func(t *testing.T) {
			settings := fmXMCSettings("padding and channels", "", "Player_One")
			for key, value := range change {
				settings[key] = value
			}
			_, proxy, _ := fmXMCStart(t, "", false, settings, settings)
			checkTCP(t, proxy, tg)
			checkUDP(t, proxy, tg)
		})
	}

	// With TCP Fast Open the connection would only be made by the first
	// write; the mask gets a connected one, with the address it names in
	// the Handshake packet.
	t.Run("tfo", func(t *testing.T) {
		port := freePort(t)
		settings := fmXMCSettings("tcp fast open", "", "Player_One")
		startXray(t, fmInbound("vless", port, fmVlessSettings(""), obj{
			"network": "raw", "finalmask": obj{"tcp": []obj{fmMask("xmc", settings)}},
		}))
		tap := fmStartTap(t, port)
		proxy := fmProxy(t, obj{
			"type": "vless", "port": tap.port, "uuid": userUUID, "tfo": true,
			"finalmask": obj{"tcp": []obj{fmMask("xmc", settings)}},
		})
		checkTCP(t, proxy, tg)
		fmXMCCheckHandshakePacket(t, tap, 777, "127.0.0.1")
	})

	// The client derives another key than the server shows and stops before
	// it sends anything secret.
	t.Run("wrong-password", func(t *testing.T) {
		_, proxy, _ := fmXMCStart(t, "", false,
			fmXMCSettings("server password", "", "Player_One"),
			fmXMCSettings("client password", "", "Player_One"))
		require.ErrorContains(t, fmXMCDialError(t, proxy, tg), "server public key mismatch")
	})

	t.Run("unknown-profile", func(t *testing.T) {
		x, proxy, _ := fmXMCStart(t, "", false,
			fmXMCSettings("same password", "", "Player_One"),
			fmXMCSettings("same password", "", "stranger"))
		err := fmXMCDialError(t, proxy, tg)
		require.ErrorContains(t, err, "the server refused the login")
		require.ErrorContains(t, err, "multiplayer.disconnect.not_whitelisted")
		x.waitCount(t, "authentication rejected", 1)
	})

	t.Run("no-mask-on-the-client", func(t *testing.T) {
		port := freePort(t)
		settings := fmXMCSettings("same password", "", "Player_One")
		startXray(t, fmInbound("vless", port, fmVlessSettings(""), obj{
			"network": "raw", "finalmask": obj{"tcp": []obj{fmMask("xmc", settings)}},
		}))
		proxy := fmProxy(t, obj{"type": "vless", "port": port, "uuid": userUUID})
		require.Error(t, fmXMCDialError(t, proxy, tg))
	})
}

// Xray-core before 26.12 derived a broken key from a password of 33-40, 49-56,
// 65-72, 81-88, 97-104 or 113 bytes, a UUID among them, and refused every
// connection. These passwords work now.
func TestFinalmaskXMCPasswordLengths(t *testing.T) {
	tg := startTargets(t)
	for _, length := range []int{33, 36, 40, 56, 65, 113} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			settings := fmXMCSettings(strings.Repeat(userUUID, 4)[:length], "", "Player_One")
			_, proxy, _ := fmXMCStart(t, "", false, settings, settings)
			checkTCP(t, proxy, tg)
		})
	}
}
