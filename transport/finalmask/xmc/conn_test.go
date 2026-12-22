package xmc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testServer is the server side of the mask as Xray-core's server.go has it,
// as far as the client can tell.
type testServer struct {
	password string
	profiles []profile
	// stopAfterHello makes the server go silent after the Login Start packet.
	stopAfterHello bool
	// chatter makes the server ask for all a login may hold, and compress.
	chatter bool
	version version // the latest one when not set
	// padding is what the server sends after the login, in packets of up to
	// maxPluginMessage bytes.
	padding int

	// what the client sent
	host   string
	port   int
	player string
}

// accept logs the client in and returns the stream that carries the payload.
func (s *testServer) accept(conn net.Conn) (*wire, error) {
	if s.version.number == 0 {
		s.version = latestVersion
	}
	w := &wire{r: conn, w: conn}
	id, data, err := w.readPacket()
	if err != nil || id != idHandshake {
		return nil, fmt.Errorf("handshake packet 0x%x: %v", id, err)
	}
	hello := fields{data: data}
	version := hello.varint()
	s.host = hello.str()
	s.port = int(binary.BigEndian.Uint16(hello.take(2)))
	if state := hello.varint(); hello.err != nil || version != s.version.number || state != stateLogin || len(hello.data) != 0 {
		return nil, fmt.Errorf("bad handshake packet %x", data)
	}

	if id, data, err = w.readPacket(); err != nil || id != idLoginStart {
		return nil, fmt.Errorf("login start packet 0x%x: %v", id, err)
	}
	start := fields{data: data}
	s.player = start.str()
	var uuid [16]byte
	copy(uuid[:], start.take(16))
	if start.err != nil || len(start.data) != 0 {
		return nil, fmt.Errorf("bad login start packet %x", data)
	}
	if s.stopAfterHello {
		return nil, nil
	}

	key := testPrivateKey(s.password)
	public, err := deriveKey(s.password)
	if err != nil {
		return nil, err
	}
	token := []byte{0xde, 0xad, 0xbe, 0xef}
	err = w.writePacket(idEncryption, appendPrefixed(nil, ""), appendPrefixed(nil, string(public.der)),
		appendPrefixed(nil, string(token)), []byte{1})
	if err != nil {
		return nil, err
	}
	if id, data, err = w.readPacket(); err != nil || id != idEncryption {
		return nil, fmt.Errorf("encryption response 0x%x: %v", id, err)
	}
	response := fields{data: data}
	secret, err := rsa.DecryptPKCS1v15(rand.Reader, key, response.bytes())
	if err != nil || len(secret) != 16 {
		return nil, fmt.Errorf("shared secret of %d bytes: %v", len(secret), err)
	}
	proof, err := rsa.DecryptPKCS1v15(rand.Reader, key, response.bytes())
	if err != nil || response.err != nil || len(response.data) != 0 {
		return nil, fmt.Errorf("bad encryption response: %v", err)
	}
	if !bytes.Equal(proof, append(token, s.password...)) {
		return nil, errors.New("verify token or password mismatch")
	}
	if err = w.encrypt(secret); err != nil {
		return nil, err
	}
	if s.chatter {
		if err = s.chat(w); err != nil {
			return nil, err
		}
	}

	var player *profile
	for i := range s.profiles {
		if s.profiles[i].username == s.player && s.profiles[i].uuid == uuid {
			player = &s.profiles[i]
		}
	}
	if player == nil {
		return nil, w.writePacket(idDisconnect, appendPrefixed(nil, `{"translate":"multiplayer.disconnect.not_whitelisted"}`))
	}
	success := append(player.uuid[:len(player.uuid):len(player.uuid)], appendPrefixed(nil, player.username)...)
	if s.chatter { // another property, not signed
		success = append(success, 2, 1, 'x', 1, 'y', 0)
	} else {
		success = append(success, 1)
	}
	success = appendPrefixed(appendPrefixed(success, "textures"), player.texturesValue)
	success = appendPrefixed(append(success, 1), player.texturesSignature)
	if s.version.sessionID {
		success = append(success, make([]byte, 16)...)
	}
	err = w.writePacket(idLoginSuccess, success)
	if err != nil {
		return nil, err
	}
	if id, data, err = w.readPacket(); err != nil || id != idLoginAcknowledged || len(data) != 0 {
		return nil, fmt.Errorf("login acknowledged 0x%x %x: %v", id, data, err)
	}

	for left := s.padding; left > 0; left -= maxPluginMessage {
		if err = w.writePacket(idPayloadFromServer, testField(defaultPaddingChannel), zeros[:min(left, maxPluginMessage)]); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// chat goes through the packets that may come between the encryption and the
// Login Success, and turns the compression on.
func (s *testServer) chat(w *wire) error {
	expect := func(wantID int32, want string) error {
		id, data, err := w.readPacket()
		if err != nil || id != wantID || string(data) != want {
			return fmt.Errorf("answer 0x%x %q: %v", id, data, err)
		}
		return nil
	}
	if err := w.writePacket(idLoginQuery, appendVarint(nil, 300), appendPrefixed(nil, "a:b"), []byte("query")); err != nil {
		return err
	}
	if err := expect(idQueryAnswer, "\xac\x02\x00"); err != nil {
		return err
	}
	if err := w.writePacket(idSetCompression, appendVarint(nil, 256)); err != nil {
		return err
	}
	w.compressed = true
	if err := w.writePacket(idLoginCookieRequest, appendPrefixed(nil, "a:cookie")); err != nil {
		return err
	}
	return expect(idLoginCookieAnswer, "\x08a:cookie\x00")
}

func testField(channel string) []byte {
	return appendPrefixed(nil, channel)
}

// testPacket is a packet of the client: its ID, or its channel and data.
type testPacket struct {
	id      int32
	channel string
	data    []byte
}

func testRead(w *wire) (testPacket, error) {
	id, data, err := w.readPacket()
	if err != nil {
		return testPacket{}, err
	}
	p := testPacket{id: id}
	if id == idPayloadFromClient {
		f := fields{data: data}
		p.channel = f.str()
		data = f.data
	}
	p.data = append([]byte(nil), data...)
	return p, nil
}

// testNext returns the next packet that is not padding.
func testNext(w *wire) (testPacket, error) {
	for {
		if p, err := testRead(w); err != nil || p.channel != defaultPaddingChannel {
			return p, err
		}
	}
}

// testPair returns a client connection under the mask and the server end of
// the TCP connection below it.
func testPair(t *testing.T, settings map[string]any) (*Conn, net.Conn) {
	t.Helper()
	conn, server, _ := testFaultyPair(t, settings)
	return conn, server
}

// testFaultyPair is testPair with the means to disturb the client's side of
// the TCP connection.
func testFaultyPair(t *testing.T, settings map[string]any) (*Conn, net.Conn, *faultyConn) {
	t.Helper()
	m, err := New(settings)
	require.NoError(t, err)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	server, err := l.Accept()
	require.NoError(t, err)
	faulty := &faultyConn{Conn: client}
	conn, err := m.WrapConn(faulty)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		_ = server.Close()
	})
	return conn.(*Conn), server, faulty
}

// faultyConn is a connection whose writes can be held back or made to fail,
// and that remembers its deadlines.
type faultyConn struct {
	net.Conn
	mu          sync.Mutex
	hold        chan struct{} // writes wait until it is closed
	failWritten int           // the next write passes this many bytes on
	failErr     error         // and fails with this
	writes      int
	read, write time.Time
}

func (c *faultyConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	hold, n, err := c.hold, c.failWritten, c.failErr
	c.failErr = nil
	c.writes++
	c.mu.Unlock()
	if hold != nil {
		<-hold
	}
	if err != nil {
		if _, writeErr := c.Conn.Write(p[:n]); writeErr != nil {
			return 0, writeErr
		}
		return n, err
	}
	return c.Conn.Write(p)
}

func (c *faultyConn) set(change func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change()
}

func (c *faultyConn) written() (n int) {
	c.set(func() { n = c.writes })
	return n
}

func (c *faultyConn) SetDeadline(t time.Time) error {
	c.set(func() { c.read, c.write = t, t })
	return c.Conn.SetDeadline(t)
}

func (c *faultyConn) SetReadDeadline(t time.Time) error {
	c.set(func() { c.read = t })
	return c.Conn.SetReadDeadline(t)
}

func (c *faultyConn) SetWriteDeadline(t time.Time) error {
	c.set(func() { c.write = t })
	return c.Conn.SetWriteDeadline(t)
}

func (c *faultyConn) deadlines() (read, write time.Time) {
	c.set(func() { read, write = c.read, c.write })
	return read, write
}

// testEcho sends the payload of the client back until the stream ends.
func testEcho(w *wire) {
	for {
		p, err := testNext(w)
		if err != nil {
			return
		}
		if p.channel == defaultDataChannel && w.writePacket(idPayloadFromServer, testField(defaultDataChannel), p.data) != nil {
			return
		}
	}
}

// testLogin logs conn in to the server and returns the server's end of the
// stream.
func testLogin(t *testing.T, conn *Conn, serverConn net.Conn, server *testServer) *wire {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write(nil)
		done <- err
	}()
	w, err := server.accept(serverConn)
	require.NoError(t, err)
	require.NoError(t, <-done)
	return w
}

func testServerFor(t *testing.T, settings map[string]any) *testServer {
	t.Helper()
	m, err := New(settings)
	require.NoError(t, err)
	return &testServer{password: m.password, profiles: m.profiles}
}

func TestConn(t *testing.T) {
	settings := testSettings("unit-test-password", "first_player", "second_player")
	settings["hostname"] = "mc.example.org"
	conn, serverConn := testPair(t, settings)
	server := testServerFor(t, settings)

	// The mask changes every byte: the relay must not reach below it.
	_, ok := any(conn).(interface{ Upstream() any })
	require.False(t, ok)
	_, ok = any(conn).(interface{ ReaderReplaceable() bool })
	require.False(t, ok)
	_, ok = any(conn).(interface{ WriterReplaceable() bool })
	require.False(t, ok)
	require.Equal(t, serverConn.LocalAddr().String(), conn.RemoteAddr().String())

	// The server pads more than the buffers between the two hold, echoes the
	// payload packet by packet and asks something ahead of every answer.
	server.padding = 12 * 1024 * 1024
	const packets = 40
	var (
		serverErr = make(chan error, 1)
		mu        sync.Mutex
		sizes     []int // of the payload packets of the client
		answered  []testPacket
	)
	go func() {
		serverErr <- func() error {
			w, err := server.accept(serverConn)
			if err != nil {
				return err
			}
			for sent := byte(0); ; {
				p, err := testNext(w)
				if err != nil {
					return err
				}
				mu.Lock()
				if p.id != idPayloadFromClient {
					answered = append(answered, p)
					mu.Unlock()
					continue
				}
				sizes = append(sizes, len(p.data))
				mu.Unlock()
				if p.channel != defaultDataChannel {
					return fmt.Errorf("payload channel %q", p.channel)
				}
				sent++
				for _, err = range []error{
					w.writePacket(idKeepAlive, []byte{0, 0, 0, 0, 0, 0, 0, sent}),
					w.writePacket(idPing, []byte{0, 0, 0, sent}),
					w.writePacket(idCookieRequest, appendPrefixed(nil, "a:b")),
					// skipped: another packet, another channel, an empty payload
					w.writePacket(0x07, []byte("registry")),
					w.writePacket(idPayloadFromServer, testField("minecraft:brand"), []byte("vanilla")),
					w.writePacket(idPayloadFromServer, testField(defaultDataChannel)),
					w.writePacket(idPayloadFromServer, testField(defaultDataChannel), p.data),
				} {
					if err != nil {
						return err
					}
				}
			}
		}()
	}()

	data := make([]byte, packets*maxPayload-100)
	_, _ = rand.Read(data)
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(data[:maxPayload+7])
		if err == nil {
			_, err = conn.Write(data[maxPayload+7:])
		}
		writeErr <- err
	}()
	got := make([]byte, len(data))
	_, err := io.ReadFull(conn, got)
	require.NoError(t, err)
	require.NoError(t, <-writeErr)
	require.True(t, bytes.Equal(data, got))

	// A read that runs into its deadline can be repeated.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = conn.Read(got)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	n, err := conn.Write([]byte("again"))
	require.NoError(t, err)
	require.Equal(t, 5, n)
	_, err = io.ReadFull(conn, got[:5])
	require.NoError(t, err)
	require.Equal(t, "again", string(got[:5]))
	n, err = conn.Read(nil)
	require.NoError(t, err)
	require.Zero(t, n)

	// The end of the stream is a plain EOF.
	time.Sleep(3 * tick)
	require.NoError(t, serverConn.(*net.TCPConn).CloseWrite())
	_, err = conn.Read(got)
	require.Equal(t, io.EOF, err)
	require.NoError(t, conn.Close())
	require.Error(t, <-serverErr)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "mc.example.org", server.host)
	require.Equal(t, serverConn.LocalAddr().(*net.TCPAddr).Port, server.port)
	require.Contains(t, []string{"first_player", "second_player"}, server.player)
	require.Equal(t, len(data)+5, sumOf(sizes))
	for _, size := range sizes {
		require.LessOrEqual(t, size, maxPayload)
	}
	// the answers come in the order of the questions; when the client is
	// flooded with them it leaves some out
	require.NotEmpty(t, answered)
	last := map[int32]byte{}
	for _, p := range answered {
		switch p.id {
		case idKeepAlive, idPing:
			require.Len(t, p.data, map[int32]int{idKeepAlive: 8, idPing: 4}[p.id])
			number := p.data[len(p.data)-1]
			require.Greater(t, number, last[p.id])
			last[p.id] = number
		case idCookieAnswer:
			require.Equal(t, "\x03a:b\x00", string(p.data))
		default:
			t.Fatalf("packet 0x%x", p.id)
		}
	}
}

// Everything a server may put into the login, with compression after it, and
// the versions whose Login Success has no session ID.
func TestConnLoginChatter(t *testing.T) {
	settings := testSettings("password", "player")
	settings["protocol-version"] = 775
	settings["padding-channel"] = "other:pad"
	settings["paddings"] = []any{map[string]any{"length": 20_000, "direction": "c2s"}, map[string]any{"length": 129, "direction": "c2s"}}
	conn, serverConn := testPair(t, settings)
	server := testServerFor(t, settings)
	server.chatter = true
	server.version, _ = versionByNumber(775)
	w := testLogin(t, conn, serverConn, server)

	total := 0
	for total < 20_000-loginAcknowledgedSize+129 {
		p, err := testRead(w)
		require.NoError(t, err)
		require.Equal(t, "other:pad", p.channel)
		require.Empty(t, bytes.Trim(p.data, "\x00"))
		total += messageSize(len(p.channel), len(p.data))
	}
	require.Equal(t, 20_000-loginAcknowledgedSize+129, total)

	data := bytes.Repeat([]byte("payload "), 10_000)
	_, err := conn.Write(data)
	require.NoError(t, err)
	var got []byte
	for len(got) < len(data) {
		p, err := testRead(w)
		require.NoError(t, err)
		if p.channel == defaultDataChannel {
			got = append(got, p.data...)
		}
	}
	require.True(t, bytes.Equal(data, got))
	require.NoError(t, w.writePacket(idConfigurationKicked, appendPrefixed(nil, "bye")))
	_, err = conn.Read(got)
	require.ErrorContains(t, err, "the server closed the connection: bye")
}

// The payload leaves once per tick in one write, and a tick without any has a
// byte of padding.
func TestConnTicks(t *testing.T) {
	settings := testSettings("password", "player")
	settings["no-padding"] = true
	conn, serverConn, lower := testFaultyPair(t, settings)
	w := testLogin(t, conn, serverConn, testServerFor(t, settings))
	before, start := lower.written(), time.Now()
	for i := 0; i < 10; i++ {
		p, err := testRead(w)
		require.NoError(t, err)
		require.Equal(t, testPacket{id: idPayloadFromClient, channel: defaultPaddingChannel, data: []byte{0}}, p)
	}
	require.LessOrEqual(t, lower.written()-before, int(time.Since(start)/tick)+2)

	data := bytes.Repeat([]byte("x"), 3*maxPayload+5)
	_, err := conn.Write(data[:5])
	require.NoError(t, err)
	_, err = conn.Write(data[5:])
	require.NoError(t, err)
	var sizes []int
	for sumOf(sizes) < len(data) {
		p, err := testNext(w)
		require.NoError(t, err)
		sizes = append(sizes, len(p.data))
	}
	require.LessOrEqual(t, len(sizes), 5)

	// Close does not lose what was written before it.
	_, err = conn.Write([]byte("last words"))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	p, err := testNext(w)
	require.NoError(t, err)
	require.Equal(t, "last words", string(p.data))
	_, err = testNext(w)
	require.Error(t, err)
	_, err = conn.Write([]byte("x"))
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestConnUsesRemoteAddress(t *testing.T) {
	settings := testSettings("unit-test-password", "player")
	conn, serverConn := testPair(t, settings)
	server := testServerFor(t, settings)
	server.stopAfterHello = true
	go func() { _, _ = conn.Write([]byte("x")) }()
	_, err := server.accept(serverConn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", server.host)
	require.Equal(t, serverConn.LocalAddr().(*net.TCPAddr).Port, server.port)
	require.Equal(t, "player", server.player)
}

func TestConnHandshakeFailures(t *testing.T) {
	run := func(t *testing.T, client, server map[string]any, change func(*testServer)) error {
		conn, serverConn := testPair(t, client)
		s := testServerFor(t, server)
		if change != nil {
			change(s)
		}
		go func() {
			_, _ = s.accept(serverConn)
			_, _ = io.Copy(io.Discard, serverConn)
		}()
		_, err := conn.Write([]byte("payload"))
		require.Error(t, err)
		// the failure stays: the stream is not read or written again
		_, again := conn.Read(make([]byte, 1))
		require.Equal(t, err, again)
		_, again = conn.Write(nil)
		require.Equal(t, err, again)
		return err
	}

	t.Run("another password", func(t *testing.T) {
		err := run(t, testSettings("client-password", "player"), testSettings("server-password", "player"), nil)
		require.ErrorContains(t, err, "server public key mismatch")
	})
	t.Run("unknown profile", func(t *testing.T) {
		err := run(t, testSettings("password", "stranger"), testSettings("password", "player"), nil)
		require.ErrorContains(t, err, "the server refused the login")
		require.ErrorContains(t, err, "multiplayer.disconnect.not_whitelisted")
	})
	t.Run("another profile confirmed", func(t *testing.T) {
		settings := testSettings("password", "player")
		err := run(t, settings, settings, func(s *testServer) { s.profiles[0].texturesSignature += "x" })
		require.ErrorContains(t, err, "login profile mismatch")
	})
	t.Run("deadline of the caller", func(t *testing.T) {
		settings := testSettings("password", "player")
		conn, _ := testPair(t, settings)
		require.NoError(t, conn.SetDeadline(time.Now().Add(50*time.Millisecond)))
		start := time.Now()
		_, err := conn.Read(make([]byte, 1))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Less(t, time.Since(start), 5*time.Second)
	})
}

func TestConnCloseInterruptsHandshake(t *testing.T) {
	settings := testSettings("password", "player")
	conn, serverConn := testPair(t, settings)
	server := testServerFor(t, settings)
	server.stopAfterHello = true
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("payload"))
		done <- err
	}()
	// the client now waits for the Encryption Request
	_, err := server.accept(serverConn)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, conn.Close())
	select {
	case err = <-done:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the handshake")
	}
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, net.ErrClosed)
	// the pauses of the padding end as well
	require.ErrorIs(t, conn.sleep(time.Hour), net.ErrClosed)
}

// A caller waits for a handshake somebody else started no longer than its own
// deadline allows, and the handshake goes on without it.
func TestConnDeadlineBoundsWaitForHandshake(t *testing.T) {
	settings := testSettings("password", "player")
	conn, serverConn, lower := testFaultyPair(t, settings)
	server := testServerFor(t, settings)
	release := make(chan struct{})
	go func() {
		<-release
		if w, err := server.accept(serverConn); err == nil {
			testEcho(w)
		}
	}()

	// A Read without a deadline starts the handshake and waits for the server.
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		got <- string(buf[:n])
	}()
	isTimeout := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		var netErr net.Error
		require.True(t, errors.As(err, &netErr) && netErr.Timeout())
	}

	start := time.Now()
	require.NoError(t, conn.SetWriteDeadline(start.Add(50*time.Millisecond)))
	n, err := conn.Write([]byte("early"))
	isTimeout(err)
	require.Zero(t, n)
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
	require.Less(t, time.Since(start), 2*time.Second)

	// A deadline set while the Write waits counts as well.
	require.NoError(t, conn.SetWriteDeadline(time.Time{}))
	waiting := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("early"))
		waiting <- err
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(20*time.Millisecond)))
	select {
	case err = <-waiting:
		isTimeout(err)
	case <-time.After(2 * time.Second):
		t.Fatal("the Write waits past its deadline")
	}

	// Meanwhile the connection below has the deadline of the handshake.
	read, write := lower.deadlines()
	require.WithinDuration(t, time.Now().Add(handshakeTimeout), read, 5*time.Second)
	require.True(t, read.Equal(write))

	// The handshake was not harmed: once the server answers, the connection
	// works, without a deadline of the handshake.
	far := time.Now().Add(time.Hour)
	require.NoError(t, conn.SetWriteDeadline(far))
	close(release)
	_, err = conn.Write([]byte("late"))
	require.NoError(t, err)
	require.Equal(t, "late", <-got)
	read, write = lower.deadlines()
	require.True(t, read.IsZero() && write.IsZero())

	// And a Read waits for the handshake within the read deadline.
	conn, _, _ = testFaultyPair(t, settings)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = conn.Read(make([]byte, 1))
	isTimeout(err)
}

// Read hands the answer to a keep-alive packet over and goes on, whatever
// keeps the writing side busy.
func TestConnKeepAliveDoesNotBlockRead(t *testing.T) {
	settings := testSettings("password", "player")
	conn, serverConn, lower := testFaultyPair(t, settings)
	w := testLogin(t, conn, serverConn, testServerFor(t, settings))

	hold := make(chan struct{})
	lower.set(func() { lower.hold = hold })
	for number := byte(1); number <= 3; number++ {
		require.NoError(t, w.writePacket(idKeepAlive, []byte{0, 0, 0, 0, 0, 0, 0, number}))
	}
	require.NoError(t, w.writePacket(idPayloadFromServer, testField(defaultDataChannel), []byte("data")))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	require.NoError(t, err, "Read must not wait for the answer to be written")
	require.Equal(t, "data", string(buf[:n]))

	// The answers leave when the writing side can write, in order.
	lower.set(func() { lower.hold = nil })
	close(hold)
	for number := byte(1); number <= 3; number++ {
		p, err := testNext(w)
		require.NoError(t, err)
		require.Equal(t, testPacket{id: idKeepAlive, data: []byte{0, 0, 0, 0, 0, 0, 0, number}}, p)
	}
}

// While the server does not take anything a Write only waits once the queue is
// full, within its deadline, and Close does not wait for long.
func TestConnWriteQueue(t *testing.T) {
	settings := testSettings("password", "player")
	settings["no-padding"] = true
	conn, serverConn, lower := testFaultyPair(t, settings)
	w := testLogin(t, conn, serverConn, testServerFor(t, settings))
	hold := make(chan struct{})
	lower.set(func() { lower.hold = hold })
	require.Eventually(t, func() bool { // a tick is stuck
		free := conn.writeMu.TryLock()
		if free {
			conn.writeMu.Unlock()
		}
		return !free
	}, 10*time.Second, tick)
	time.Sleep(2 * tick) // and has taken the queue

	data := bytes.Repeat([]byte("x"), maxQueued)
	_, err := conn.Write(data)
	require.NoError(t, err)
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(50*time.Millisecond)))
	n, err := conn.Write([]byte("no room"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Zero(t, n)
	// the deadline is over, and the ticks go on in spite of it
	lower.set(func() { lower.hold = nil })
	close(hold)
	for got := 0; got < len(data); {
		p, err := testNext(w)
		require.NoError(t, err)
		got += len(p.data)
	}
	_, err = conn.Write([]byte("late"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetWriteDeadline(time.Time{}))
	_, err = conn.Write([]byte("in time"))
	require.NoError(t, err)
	p, err := testNext(w)
	require.NoError(t, err)
	require.Equal(t, "in time", string(p.data))

	// The server stops reading: the buffers between fill up, then the queue.
	// Close ends a Write that waits, and itself after closeTimeout.
	waiting := make(chan error, 1)
	go func() {
		for {
			if _, err := conn.Write(data); err != nil {
				waiting <- err
				return
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)
	start := time.Now()
	require.NoError(t, errorUnlessClosed(conn.Close()))
	require.Less(t, time.Since(start), closeTimeout+2*time.Second)
	select {
	case err = <-waiting:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the Write goes on after Close")
	}
}

// errorUnlessClosed drops the error of closing a connection twice, which
// Close of a stuck connection does.
func errorUnlessClosed(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// A failed write ends the writing: the calls after it report the failure.
func TestConnWriteFailure(t *testing.T) {
	settings := testSettings("password", "player")
	conn, serverConn, lower := testFaultyPair(t, settings)
	testLogin(t, conn, serverConn, testServerFor(t, settings))
	lower.set(func() { lower.failWritten, lower.failErr = 3, io.ErrClosedPipe })
	require.Eventually(t, func() bool {
		_, err := conn.Write([]byte("lost"))
		return errors.Is(err, io.ErrClosedPipe)
	}, 5*time.Second, 10*time.Millisecond)
	_, err := conn.Write([]byte("never sent"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

// The data of one Write is not mixed with that of another.
func TestConnWritesDoNotInterleave(t *testing.T) {
	settings := testSettings("password", "player")
	conn, serverConn := testPair(t, settings)
	w := testLogin(t, conn, serverConn, testServerFor(t, settings))

	const writers, size = 4, 6*maxPayload + 100
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		go func(fill byte) {
			_, err := conn.Write(bytes.Repeat([]byte{fill}, size))
			errs <- err
		}(byte('a' + i))
	}
	var stream []byte
	for len(stream) < writers*size {
		p, err := testNext(w)
		require.NoError(t, err)
		stream = append(stream, p.data...)
	}
	for i := 0; i < writers; i++ {
		require.NoError(t, <-errs)
		block := stream[i*size : (i+1)*size]
		require.Equal(t, size, bytes.Count(block, block[:1]), "write %d is mixed with another", i)
	}
}

// testStatusServer answers status requests with the given JSON, or not at all
// when it is empty, and counts them.
func testStatusServer(t *testing.T, status string) (address string, asked func() []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var hosts []string
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				w := &wire{r: conn, w: conn}
				_, data, err := w.readPacket()
				if err != nil {
					return
				}
				hello := fields{data: data}
				number, host := hello.varint(), hello.str()
				_ = hello.take(2)
				state := hello.varint()
				id, data, err := w.readPacket()
				if err != nil || id != idStatus || len(data) != 0 || state != stateStatus || number != latestVersion.number {
					return
				}
				mu.Lock()
				hosts = append(hosts, host)
				mu.Unlock()
				if status != "" {
					_ = w.writePacket(idStatus, appendPrefixed(nil, status))
				}
				_, _, _ = w.readPacket()
			}()
		}
	}()
	return l.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), hosts...)
	}
}

type testDialer struct{ net.Dialer }

func (testDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.New("not a UDP mask")
}

func TestDetectVersion(t *testing.T) {
	m, err := New(testSettings("password", "player"))
	require.NoError(t, err)
	wrap := func(m *Mask, address string, timeout time.Duration) (version, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		conn, err := m.WrapConnTo(ctx, client, &testDialer{}, address)
		if err != nil {
			return version{}, err
		}
		return conn.(*Conn).version, nil
	}

	address, asked := testStatusServer(t, `{"description":"x","version":{"name":"26.1","protocol":775}}`)
	for i := 0; i < 3; i++ {
		v, err := wrap(m, address, 5*time.Second)
		require.NoError(t, err)
		require.EqualValues(t, 775, v.number)
	}
	require.Equal(t, []string{"127.0.0.1"}, asked(), "the answer is kept")
	forgetProbes()
	settings := testSettings("password", "player")
	settings["hostname"] = "mc.example.org"
	named, err := New(settings)
	require.NoError(t, err)
	_, err = wrap(named, address, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.1", "mc.example.org"}, asked())

	// a configured version is not asked for
	settings["protocol-version"] = 767
	fixed, err := New(settings)
	require.NoError(t, err)
	v, err := wrap(fixed, address, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, versions[0], v)
	require.Len(t, asked(), 2)

	address, _ = testStatusServer(t, `{"version":{"name":"1.8","protocol":47}}`)
	_, err = wrap(m, address, 5*time.Second)
	require.ErrorContains(t, err, `the server presents Minecraft "1.8": protocol version 47 is not supported`)

	// without a usable answer it is the latest version
	for _, status := range []string{"", "{}", "no json"} {
		address, asked = testStatusServer(t, status)
		v, err = wrap(m, address, time.Second)
		require.NoError(t, err)
		require.Equal(t, latestVersion, v)
		require.Len(t, asked(), 1)
	}
}

func TestDeadlines(t *testing.T) {
	lower := &faultyConn{Conn: deadlineSink{}}
	d := &deadlines{conn: lower, changed: make(chan struct{})}
	done := make(chan struct{})

	// Before the handshake is over the deadlines only bound the wait for it.
	far, soon := time.Now().Add(time.Hour), time.Now().Add(30*time.Millisecond)
	require.NoError(t, d.set(&soon, &far))
	read, write := lower.deadlines()
	require.True(t, read.IsZero() && write.IsZero())
	require.ErrorIs(t, d.wait(done, true), os.ErrDeadlineExceeded)
	require.GreaterOrEqual(t, time.Until(soon), -time.Second)
	require.False(t, time.Now().Before(soon))
	// the write deadline is an hour away: this wait ends with the handshake
	waited := make(chan error, 1)
	go func() { waited <- d.wait(done, false) }()
	select {
	case err := <-waited:
		t.Fatalf("the wait ended early: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	require.NoError(t, d.handOver())
	close(done)
	require.NoError(t, <-waited)
	require.NoError(t, d.wait(done, true))

	// From then on the read deadline is that of the connection.
	read, write = lower.deadlines()
	require.True(t, read.Equal(soon) && write.IsZero())
	require.False(t, d.writeExpired())
	require.NoError(t, d.set(&far, &soon))
	read, write = lower.deadlines()
	require.True(t, read.Equal(far) && write.IsZero())
	require.True(t, d.writeExpired())
}

// deadlineSink takes deadlines and does nothing else.
type deadlineSink struct {
	net.Conn
}

func (deadlineSink) SetDeadline(time.Time) error      { return nil }
func (deadlineSink) SetReadDeadline(time.Time) error  { return nil }
func (deadlineSink) SetWriteDeadline(time.Time) error { return nil }
