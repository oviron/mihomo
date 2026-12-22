package xmc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask/mask"
)

const (
	defaultPort = 25565

	// The states the Handshake packet asks for.
	stateStatus = 1
	stateLogin  = 2

	// Packets of the handshake and status states.
	idHandshake = 0x00
	idStatus    = 0x00 // the request of the client, the response of the server
	// Packets of the login state.
	idLoginStart          = 0x00
	idDisconnect          = 0x00
	idEncryption          = 0x01 // the request of the server, the response of the client
	idLoginSuccess        = 0x02
	idQueryAnswer         = 0x02
	idSetCompression      = 0x03
	idLoginAcknowledged   = 0x03
	idLoginQuery          = 0x04
	idLoginCookieAnswer   = 0x04
	idLoginCookieRequest  = 0x05
	maxLoginProperties    = 16
	maxPacketsBeforeLogin = 64
	// Packets of the configuration state, which carries the payload.
	idCookieRequest       = 0x00
	idCookieAnswer        = 0x01
	idPayloadFromServer   = 0x01
	idPayloadFromClient   = 0x02
	idConfigurationKicked = 0x02
	idKeepAlive           = 0x04
	idPing                = 0x05

	// maxPayload is how much of the payload goes into one packet.
	maxPayload = 24 * 1024
	// tick is the clock of the game. The payload leaves once per tick, and a
	// tick without any still sends a packet with a byte of padding.
	tick = 50 * time.Millisecond
	// maxQueued is how much payload may wait for the next tick before Write
	// blocks.
	maxQueued = 4 * 1024 * 1024
	// writePiece is how much is encrypted and written in one go.
	writePiece = 64 * 1024

	// handshakeTimeout bounds the login and the padding together.
	handshakeTimeout = 2 * time.Minute
	// closeTimeout is how long Close tries to send what is queued.
	closeTimeout = time.Second
)

// Conn is a connection under the mask. Every byte it carries is framed and
// encrypted for as long as it lives, so it gives the relay no way to the
// connection it wraps: no Upstream, ReaderReplaceable or WriterReplaceable.
type Conn struct {
	conn      net.Conn
	mask      *Mask
	version   version
	wire      wire
	deadlines deadlines

	handshakeOnce sync.Once
	handshakeDone chan struct{} // closed when the handshake is over
	handshakeErr  error         // set before that

	readMu  sync.Mutex
	pending []byte // payload of the last packet not yet returned
	readErr error  // a packet that ended the reading

	writeMu sync.Mutex  // held while something is written after the handshake
	answers chan answer // to be written ahead of the next tick

	queueMu  sync.Mutex
	queue    []byte        // payload that waits for the next tick
	spare    []byte        // the queue of the tick before, to be used again
	room     chan struct{} // closed when the queue was emptied or writing ended
	queueErr error         // why writing ended

	closeOnce sync.Once
	closeErr  error
	stateMu   sync.Mutex
	running   bool // the handshake is done and writeLoop was started
	closed    chan struct{}
}

var _ net.Conn = (*Conn)(nil)

// handshake waits until the connection is logged in and the padding is
// exchanged, which the first Read or Write starts. The caller waits no longer
// than its deadline allows, the read or the write one; the handshake goes on
// without it and may be waited for again. A failed handshake is final: the
// stream is in an unknown state after it.
func (c *Conn) handshake(read bool) error {
	select {
	case <-c.handshakeDone:
		return c.handshakeErr
	default:
	}
	c.handshakeOnce.Do(func() { go c.runHandshake() })
	if err := c.deadlines.wait(c.handshakeDone, read); err != nil {
		return err
	}
	return c.handshakeErr
}

// runHandshake ends when the handshake is done, the time for it is over or
// the connection is closed.
func (c *Conn) runHandshake() {
	err := c.conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err == nil {
		err = c.login()
	}
	if err == nil {
		// The padding of the server has to be read while the client sends its
		// own: neither side waits for the other, and both would be stuck once
		// the buffers between them are full.
		go c.drain()
		if err = c.pad(c.mask.turns()); err != nil {
			_ = c.conn.Close() // ends drain
		}
	}
	_ = c.deadlines.handOver()

	c.stateMu.Lock()
	select {
	case <-c.closed:
		err = net.ErrClosed
	default:
		if err == nil {
			c.running = true
			go c.writeLoop()
		}
	}
	c.stateMu.Unlock()
	if err != nil {
		c.handshakeErr = fmt.Errorf("xmc handshake: %w", err)
	}
	close(c.handshakeDone)
}

// login plays the client from the Handshake packet to Login Acknowledged.
func (c *Conn) login() error {
	m, w := c.mask, &c.wire

	var player profile
	leave := func() {}
	ctx := context.Background()
	if m.account == nil {
		player = m.profiles[mask.RandBetween(0, int64(len(m.profiles)))]
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		go func() { // Close ends the requests to the API
			select {
			case <-c.closed:
				cancel()
			case <-ctx.Done():
			}
		}()
		// One login per account at a time. This and the login to the account
		// come first: the server gives a client 30 seconds from its Handshake
		// packet on.
		select {
		case m.account.turn <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		var once sync.Once
		leave = func() { once.Do(func() { <-m.account.turn }) }
		defer leave()
		var err error
		if player, err = m.account.currentPlayer(ctx, m.client); err != nil {
			return fmt.Errorf("yggdrasil: %w", err)
		}
	}

	host, port := "", defaultPort
	if addr := c.conn.RemoteAddr(); addr != nil {
		host, port = splitAddress(addr.String())
	}
	if m.hostname != "" {
		host = m.hostname
	}
	if err := w.writePacket(idHandshake, helloPacket(c.version, host, port, stateLogin)); err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}

	// Login Start: the name and UUID of the player.
	if err := w.writePacket(idLoginStart, appendPrefixed(nil, player.username), player.uuid[:]); err != nil {
		return fmt.Errorf("write login start: %w", err)
	}

	// From here on the server leads. It asks for the encryption, may ask for
	// compression and may put queries in between, and ends with Login Success.
	for i := 0; i < maxPacketsBeforeLogin; i++ {
		id, data, err := w.readPacket()
		if err != nil {
			return fmt.Errorf("read login packet: %w", err)
		}
		request := fields{data: data}
		switch id {
		case idEncryption:
			if w.enc != nil {
				return errors.New("a second encryption request")
			}
			player, err = c.answerEncryption(ctx, &request, player)
		case idSetCompression:
			// a negative threshold leaves the compression off
			if threshold := request.varint(); request.err == nil && threshold >= 0 {
				w.compressed = true
			}
			err = request.err
		case idLoginQuery:
			// as a client that does not know the query
			if number := request.varint(); request.err == nil {
				err = w.writePacket(idQueryAnswer, appendVarint(nil, number), []byte{0})
			} else {
				err = request.err
			}
		case idLoginCookieRequest:
			// as a client that has no such cookie
			if key := request.str(); request.err == nil {
				err = w.writePacket(idLoginCookieAnswer, appendPrefixed(nil, key), []byte{0})
			} else {
				err = request.err
			}
		case idDisconnect:
			reason := request.str()
			if isVersionRefusal(reason) {
				forgetProbes()
			}
			return fmt.Errorf("the server refused the login: %s", reason)
		case idLoginSuccess:
			if w.enc == nil {
				return errors.New("the server did not ask for encryption")
			}
			leave() // the server has asked the API
			if err = c.checkLogin(ctx, &request, player); err != nil {
				return err
			}
			if err = w.writePacket(idLoginAcknowledged); err != nil {
				return fmt.Errorf("write login acknowledged: %w", err)
			}
			return nil
		default:
			return fmt.Errorf("unexpected login packet 0x%02x", id)
		}
		if err != nil {
			return fmt.Errorf("login packet 0x%02x: %w", id, err)
		}
	}
	return errors.New("the login does not end")
}

// answerEncryption handles the Encryption Request: server ID, public key,
// verify token, whether to authenticate with the session server. It returns
// the player, which an account may have changed.
func (c *Conn) answerEncryption(ctx context.Context, request *fields, player profile) (profile, error) {
	m, w := c.mask, &c.wire
	serverID := request.str()
	publicKey := request.bytes()
	token := append([]byte(nil), request.bytes()...)
	authenticate := request.boolean()
	if request.err != nil {
		return player, request.err
	}
	var key *rsa.PublicKey
	if m.account == nil {
		// The key is derived from the password: a server that has another
		// password, or is not this mask at all, shows another key.
		if !bytes.Equal(publicKey, m.key.der) {
			return player, errors.New("server public key mismatch: the password differs from the server's")
		}
		key = m.key.public
		token = append(token, m.password...)
	} else {
		// Any key will do: the hash given to the API covers it.
		if !authenticate {
			return player, errors.New("the server does not ask for an account")
		}
		var err error
		if key, err = parseRSAKey(publicKey); err != nil {
			return player, fmt.Errorf("server public key: %w", err)
		}
	}

	// Encryption Response: the session key, and the verify token, with the
	// password after it if there is one, each encrypted with the key of the
	// server.
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return player, err
	}
	encryptedSecret, err := rsa.EncryptPKCS1v15(rand.Reader, key, secret)
	if err != nil {
		return player, fmt.Errorf("encrypt shared secret: %w", err)
	}
	encryptedToken, err := rsa.EncryptPKCS1v15(rand.Reader, key, token)
	if err != nil {
		return player, fmt.Errorf("encrypt verify token: %w", err)
	}
	var hash string
	if m.account != nil {
		hash = joinHash(serverID, secret, publicKey)
	}
	err = w.writePacket(idEncryption, appendPrefixed(nil, string(encryptedSecret)), appendPrefixed(nil, string(encryptedToken)))
	if err != nil {
		return player, err
	}
	if err = w.encrypt(secret); err != nil || m.account == nil {
		return player, err
	}
	if player, err = m.account.join(ctx, m.client, hash); err != nil {
		return player, fmt.Errorf("yggdrasil: %w", err)
	}
	return player, nil
}

// checkLogin reads the Login Success packet, the UUID and name of the player
// and its properties, and compares it with the profile the client logged in
// as. What follows the known fields is ignored: releases add to this packet.
func (c *Conn) checkLogin(ctx context.Context, reply *fields, player profile) error {
	var confirmed profile
	copy(confirmed.uuid[:], reply.take(len(confirmed.uuid)))
	confirmed.username = reply.str()
	count := reply.varint()
	if reply.err == nil && (count < 0 || count > maxLoginProperties) {
		return fmt.Errorf("login success with %d properties", count)
	}
	textures := false
	for ; count > 0 && reply.err == nil; count-- {
		name, value, signature := reply.str(), reply.str(), ""
		if reply.boolean() {
			signature = reply.str()
		}
		if name == "textures" && !textures {
			textures = true
			confirmed.texturesValue, confirmed.texturesSignature = value, signature
		}
	}
	if c.version.sessionID {
		_ = reply.take(16)
	}
	if reply.err != nil {
		return fmt.Errorf("read login success: %w", reply.err)
	}
	if c.mask.account != nil {
		// the textures are only known from here, but the API signed them
		player.texturesValue, player.texturesSignature = confirmed.texturesValue, confirmed.texturesSignature
	}
	if confirmed != player {
		return errors.New("login profile mismatch")
	}
	if c.mask.account != nil {
		if err := c.mask.account.checkTextures(ctx, c.mask.client, confirmed); err != nil {
			return fmt.Errorf("yggdrasil: %w", err)
		}
	}
	return nil
}

// sleep pauses for d, or less if the connection is closed.
func (c *Conn) sleep(d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.closed:
		return net.ErrClosed
	}
}

// drain reads until the first payload arrives, whether or not somebody calls
// Read. When it is interrupted, by a read deadline for one, Read goes on where
// it stopped and meets the same failure.
func (c *Conn) drain() {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.pending) == 0 {
		if c.receive() != nil {
			return
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if err := c.handshake(true); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.pending) == 0 {
		if err := c.receive(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// receive reads one packet. Payload goes to c.pending, what a client answers
// is answered and everything else, padding above all, is skipped. The caller
// holds readMu.
func (c *Conn) receive() error {
	if c.readErr != nil {
		return c.readErr
	}
	id, data, err := c.wire.readPacket()
	if err != nil {
		return err
	}
	packet := fields{data: data}
	switch id {
	case idPayloadFromServer:
		if channel := packet.str(); packet.err == nil && channel == c.mask.dataChannel {
			c.pending = packet.data
		}
	case idKeepAlive: // a number every 15 seconds
		c.answer(idKeepAlive, packet.take(8))
	case idPing:
		c.answer(idPing, packet.take(4))
	case idCookieRequest:
		if key := packet.str(); packet.err == nil {
			c.answer(idCookieAnswer, append(appendPrefixed(nil, key), 0))
		}
	case idConfigurationKicked:
		c.readErr = fmt.Errorf("xmc: the server closed the connection: %s", packet.str())
		return c.readErr
	}
	if packet.err != nil {
		c.readErr = fmt.Errorf("xmc: packet 0x%02x: %w", id, packet.err)
	}
	return c.readErr
}

// answer is a packet the client owes the server.
type answer struct {
	id   int32
	data []byte
}

// answer has a packet sent. Read does not wait for that: the writing side may
// be stuck, and the read deadline does not reach there.
func (c *Conn) answer(id int32, data []byte) {
	select {
	case c.answers <- answer{id, append([]byte(nil), data...)}:
	default: // nothing was written for long, one answer more or less does not matter
	}
}

// writeLoop writes everything that leaves after the handshake. It ends when
// the connection is closed or a write failed.
func (c *Conn) writeLoop() {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		var err error
		select {
		case <-c.closed:
			return
		case a := <-c.answers:
			c.writeMu.Lock()
			err = c.wire.writePacket(a.id, a.data)
			c.writeMu.Unlock()
		case <-ticker.C:
			err = c.flush(true)
		}
		if err != nil {
			c.stopWriting(err)
			return
		}
	}
}

// flush sends the queued payload, and the padding of the tick when it is one,
// at once.
func (c *Conn) flush(ticked bool) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.queueMu.Lock()
	data := c.queue
	c.queue, c.spare = c.spare, nil
	if len(data) > 0 {
		close(c.room)
		c.room = make(chan struct{})
	}
	c.queueMu.Unlock()

	w := &c.wire
	for rest := data; len(rest) > 0; {
		n := min(len(rest), maxPayload)
		w.add(idPayloadFromClient, c.mask.dataField, rest[:n])
		rest = rest[n:]
		// Xray-core sends the packets one by one when they are compressed. In
		// a long queue the pieces follow each other without a pause, and a
		// connection that was closed meanwhile ends it early.
		if w.compressed || len(w.out) >= writePiece {
			if err := w.flush(); err != nil {
				return err
			}
		}
	}
	if ticked {
		w.add(idPayloadFromClient, c.mask.paddingField, zeros[:1])
	}
	if cap(data) <= maxKeptBuffer {
		c.queueMu.Lock()
		c.spare = data[:0]
		c.queueMu.Unlock()
	}
	if len(w.out) == 0 {
		return nil
	}
	return w.flush()
}

// stopWriting makes every Write from now on fail with err.
func (c *Conn) stopWriting(err error) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.queueErr != nil {
		return
	}
	c.queueErr = err
	c.queue, c.spare = nil, nil
	close(c.room)
}

// Write queues p for the next tick. It waits while too much is queued already,
// no longer than the write deadline allows; a failure to send is reported by
// the calls after it.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.handshake(false); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.deadlines.writeExpired() {
		return 0, os.ErrDeadlineExceeded
	}
	for {
		c.queueMu.Lock()
		if err := c.queueErr; err != nil {
			c.queueMu.Unlock()
			return 0, err
		}
		if len(c.queue) < maxQueued {
			c.queue = append(c.queue, p...)
			c.queueMu.Unlock()
			return len(p), nil
		}
		room := c.room
		c.queueMu.Unlock()
		if err := c.deadlines.wait(room, false); err != nil {
			return 0, err
		}
	}
}

// Close sends what is queued, for which it takes a second at most, and closes
// the connection. A handshake in progress fails.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.stateMu.Lock()
		close(c.closed)
		running := c.running
		c.stateMu.Unlock()
		if running {
			// a write in progress may be stuck, closing the connection ends it
			timer := time.AfterFunc(closeTimeout, func() { _ = c.conn.Close() })
			_ = c.flush(false)
			timer.Stop()
			c.stopWriting(net.ErrClosed)
		}
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *Conn) SetDeadline(t time.Time) error {
	return c.deadlines.set(&t, &t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.deadlines.set(&t, nil)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.deadlines.set(nil, &t)
}

// deadlines are the deadlines of the caller. While the handshake runs the
// connection has the deadline of the handshake, and the caller's only bound
// how long its Read or Write waits for the handshake to end. After it the read
// deadline is that of the connection. The write deadline never is: it bounds
// the wait of a Write for room in the queue, and the ticks, which go on
// between the calls of Write, must not fail because of it.
type deadlines struct {
	mu      sync.Mutex
	conn    net.Conn
	read    time.Time
	write   time.Time
	applied bool          // the handshake is over
	changed chan struct{} // closed when a deadline is set
}

// set changes the deadlines of the caller that are not nil.
func (d *deadlines) set(read, write *time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if read != nil {
		d.read = *read
	}
	if write != nil {
		d.write = *write
	}
	// whoever waits looks at its deadline again
	close(d.changed)
	d.changed = make(chan struct{})
	if d.applied && read != nil {
		return d.conn.SetReadDeadline(d.read)
	}
	return nil
}

// handOver gives the connection the read deadline of the caller.
func (d *deadlines) handOver() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied = true
	if err := d.conn.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	return d.conn.SetReadDeadline(d.read)
}

func (d *deadlines) writeExpired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.write.IsZero() && !time.Now().Before(d.write)
}

// wait returns when done is closed, or with a timeout error when the read or
// the write deadline of the caller passes first.
func (d *deadlines) wait(done <-chan struct{}, read bool) error {
	for {
		d.mu.Lock()
		deadline, changed := d.write, d.changed
		if read {
			deadline = d.read
		}
		d.mu.Unlock()
		timer := time.NewTimer(time.Until(deadline))
		expired := timer.C
		if deadline.IsZero() {
			expired = nil // no deadline
		}
		select {
		case <-done:
			timer.Stop()
			return nil
		case <-expired:
			select {
			case <-done: // both happened: the caller looks at the deadline again
				return nil
			default:
				return os.ErrDeadlineExceeded
			}
		case <-changed:
			timer.Stop()
		}
	}
}
