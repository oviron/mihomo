package turn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/finalmask/mask"
)

const (
	firstRetransmit = 400 * time.Millisecond
	maxRetransmit   = 2 * time.Second
	// maxFailures is how many requests in a row may stay without an answer
	// before the allocation is given up.
	maxFailures = 3
	// bindAfter is the packet to a peer that makes the client bind a channel.
	bindAfter = 4
	// bindRetry is how long the client waits after a channel was refused.
	bindRetry = 30 * time.Second
	// heardLately is how fresh a packet of the server has to be to take it for
	// alive without asking.
	heardLately = 10 * time.Second
	// maxPayload is the largest datagram the relay is given.
	maxPayload = 65507 - 64
)

var errTimeout = errors.New("the server does not answer")

// allocation is a relay on a TURN server and the socket that leads to it.
type allocation struct {
	mask    *Mask
	server  server
	conn    net.Conn
	relayed netip.AddrPort

	refs   int       // connections, guarded by mask.mu
	idleAt time.Time // when to give the relay back if refs is 0, guarded by mask.mu

	refreshAt time.Time     // used by maintain once the allocation is made
	lifetime  time.Duration // likewise

	authMu       sync.Mutex
	realm, nonce string
	key          []byte // nil until the server has asked for credentials

	requestMu sync.Mutex
	requests  map[transactionID]request

	peerMu      sync.Mutex
	peers       map[netip.AddrPort]*peer
	channels    map[uint16]*peer
	nextChannel uint16

	heard    atomic.Int64 // when the server last sent something, Unix nanoseconds
	failures atomic.Int32

	closeOnce sync.Once
	closeErr  error // set before done is closed
	done      chan struct{}
}

// request is a request that waits for its response.
type request struct {
	method uint16
	key    []byte // the response has to be signed with, nil when it needs not
	ch     chan *message
}

// peer is an address the relay sends to. All of it is guarded by peerMu.
type peer struct {
	addr      netip.AddrPort
	conns     map[*conn]struct{}
	permitted time.Time // end of the permission

	// channel is the number the peer has for good, 0 when it has none: the
	// server does not let a peer or a number change hands for a while.
	channel uint16
	bound   time.Time // end of the binding
	bindAt  time.Time // no attempt to bind before
	binding bool
	sent    int
}

// newAllocation asks a server for a relay. The whole of it, finding the
// address of the server included, takes the timeout of the mask at most.
func newAllocation(ctx context.Context, m *Mask, s server, dialer mask.Dialer) (*allocation, error) {
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "udp", s.addr)
	if err != nil {
		return nil, err
	}
	a := &allocation{
		mask:        m,
		server:      s,
		conn:        conn,
		requests:    make(map[transactionID]request),
		peers:       make(map[netip.AddrPort]*peer),
		channels:    make(map[uint16]*peer),
		nextChannel: minChannel,
		done:        make(chan struct{}),
	}
	go a.read()
	resp, err := a.call(ctx, methodAllocate, func(b *builder) {
		b.addUint32(attrRequestedTransport, transportUDP<<24)
		b.addUint32(attrLifetime, uint32(m.lifetime/time.Second))
	})
	if err == nil {
		var ok bool
		if a.relayed, ok = resp.address(attrXORRelayedAddress); !ok {
			err = errors.New("the server did not tell the relayed address")
		}
	}
	if err != nil {
		a.close(err)
		return nil, err
	}
	a.granted(resp)
	return a, nil
}

// granted takes the lifetime out of a response and plans the next refresh.
func (a *allocation) granted(resp *message) {
	if seconds, ok := resp.uint32(attrLifetime); ok && seconds > 0 {
		a.lifetime = min(time.Duration(seconds)*time.Second, time.Hour)
	} else if a.lifetime == 0 {
		a.lifetime = defaultLifetime
	}
	a.refreshAt = time.Now().Add(a.lifetime * 2 / 3)
}

// call sends a request and returns the success response to it. It answers
// the demand for credentials and for a newer nonce.
func (a *allocation) call(ctx context.Context, method uint16, attrs func(b *builder)) (*message, error) {
	for attempt := 1; ; attempt++ {
		b := newMessage(method, 256)
		if attrs != nil {
			attrs(b)
		}
		a.authMu.Lock()
		realm, nonce, key := a.realm, a.nonce, a.key
		a.authMu.Unlock()
		if key != nil {
			b.add(attrUsername, []byte(a.server.username))
			b.add(attrRealm, []byte(realm))
			b.add(attrNonce, []byte(nonce))
			b.addIntegrity(key)
		}
		b.addFingerprint()
		resp, err := a.roundTrip(ctx, b, request{method: method, key: key, ch: make(chan *message, 1)})
		if err != nil {
			return nil, err
		}
		if resp.typ&classMask == classSuccess {
			return resp, nil
		}
		refusal := resp.serverError()
		switch {
		case refusal.code == codeUnauthorized && key != nil:
			return nil, fmt.Errorf("wrong username or password: %w", refusal)
		case (refusal.code == codeUnauthorized || refusal.code == codeStaleNonce) && attempt < 3:
			if err = a.authorize(resp); err != nil {
				return nil, err
			}
			continue
		case refusal.code == codeAllocationMismatch:
			// The server does not know the allocation, it was restarted
			// perhaps. Nothing gets through any more.
			a.close(refusal)
		}
		return nil, refusal
	}
}

// authorize takes the realm and the nonce of an error response.
func (a *allocation) authorize(resp *message) error {
	realm, _ := resp.get(attrRealm)
	nonce, _ := resp.get(attrNonce)
	if len(nonce) == 0 || len(nonce) > maxAuthValueSize || len(realm) > maxAuthValueSize {
		return errors.New("the server asks for credentials without a valid nonce and realm")
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	if len(realm) > 0 {
		a.realm = string(realm)
	}
	if a.realm == "" {
		return errors.New("the server asks for credentials without a realm")
	}
	a.nonce = string(nonce)
	a.key = credentialKey(a.server.username, a.realm, a.server.password)
	return nil
}

// roundTrip sends a request until its response comes.
func (a *allocation) roundTrip(ctx context.Context, b *builder, r request) (*message, error) {
	id := b.id()
	a.requestMu.Lock()
	a.requests[id] = r
	a.requestMu.Unlock()
	defer func() {
		a.requestMu.Lock()
		delete(a.requests, id)
		a.requestMu.Unlock()
	}()
	timeout := time.NewTimer(a.mask.timeout)
	defer timeout.Stop()
	for interval := firstRetransmit; ; interval = min(2*interval, maxRetransmit) {
		if _, err := a.conn.Write(b.raw); err != nil {
			return nil, err
		}
		again := time.NewTimer(interval)
		select {
		case resp := <-r.ch:
			again.Stop()
			a.failures.Store(0)
			return resp, nil
		case <-again.C:
			continue
		case <-a.done:
			again.Stop()
			return nil, a.closeErr
		case <-timeout.C:
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				again.Stop()
				return nil, ctx.Err()
			}
		}
		again.Stop()
		if a.failures.Add(1) >= maxFailures {
			a.close(errTimeout)
		}
		return nil, errTimeout
	}
}

func (a *allocation) read() {
	buf := mask.GetBuffer()
	defer mask.PutBuffer(buf)
	for {
		n, err := a.conn.Read(buf)
		if err != nil {
			a.close(err)
			return
		}
		if isMessage(buf[:n]) {
			// a response is kept by who waits for it
			if m, err := parseMessage(append([]byte(nil), buf[:n]...)); err == nil {
				a.heard.Store(time.Now().UnixNano())
				a.receive(m)
			}
		} else if channel, payload, ok := parseChannelData(buf[:n]); ok {
			a.heard.Store(time.Now().UnixNano())
			a.peerMu.Lock()
			a.deliver(a.channels[channel], payload)
			a.peerMu.Unlock()
		}
	}
}

func (a *allocation) receive(m *message) {
	if m.typ == dataIndication {
		addr, ok := m.address(attrXORPeerAddress)
		payload, hasData := m.get(attrData)
		if ok && hasData {
			a.peerMu.Lock()
			a.deliver(a.peers[addr], payload)
			a.peerMu.Unlock()
		}
		return
	}
	class := m.typ & classMask
	if class != classSuccess && class != classError {
		return
	}
	a.requestMu.Lock()
	r, ok := a.requests[m.id]
	a.requestMu.Unlock()
	if !ok || m.typ&^classMask != r.method {
		return
	}
	// The server can't sign the refusal of a signature, but it has to sign
	// what it grants.
	if class == classSuccess && r.key != nil && !m.verify(r.key) {
		log.Debugln("[finalmask] turn: %s sent a response that is not signed with the password, dropped", a.server.addr)
		return
	}
	select {
	case r.ch <- m:
	default:
	}
}

// deliver gives a datagram of a peer to its connections. It is called with
// peerMu held and does not wait; p is nil for a peer nobody asked for.
func (a *allocation) deliver(p *peer, payload []byte) {
	if p == nil || len(p.conns) == 0 {
		return
	}
	payload = append([]byte(nil), payload...)
	for c := range p.conns {
		select {
		case c.readCh <- payload:
		default: // the reader is behind, as with a full socket buffer
		}
	}
}

// open makes a connection to dest and has the relay let its packets in. It
// takes over the reference to the allocation.
func (a *allocation) open(ctx context.Context, dest netip.AddrPort) (*conn, error) {
	addr := netip.AddrPortFrom(dest.Addr().Unmap().WithZone(""), dest.Port())
	if addr.Addr().Is4() != a.relayed.Addr().Is4() {
		a.mask.release(a)
		return nil, fmt.Errorf("the relay %s can't reach %s, an address of the other family", a.relayed.Addr(), addr.Addr())
	}
	a.peerMu.Lock()
	p := a.peers[addr]
	if p == nil {
		p = &peer{addr: addr, conns: make(map[*conn]struct{})}
		a.peers[addr] = p
	}
	c := newConn(a, p, dest)
	p.conns[c] = struct{}{}
	permitted := time.Until(p.permitted) > a.mask.renew
	a.peerMu.Unlock()

	if permitted && time.Since(time.Unix(0, a.heard.Load())) < heardLately {
		return c, nil
	}
	if err := a.permit(ctx, p); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (a *allocation) permit(ctx context.Context, p *peer) error {
	_, err := a.call(ctx, methodCreatePermission, func(b *builder) { b.addAddress(attrXORPeerAddress, p.addr) })
	if err != nil {
		return fmt.Errorf("permission for %s: %w", p.addr, err)
	}
	a.peerMu.Lock()
	p.permitted = time.Now().Add(a.mask.grant)
	a.peerMu.Unlock()
	return nil
}

// detach removes a closed connection. A peer that has a channel stays, to
// keep the number.
func (a *allocation) detach(c *conn) {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	delete(c.peer.conns, c)
	if len(c.peer.conns) == 0 && c.peer.channel == 0 {
		delete(a.peers, c.peer.addr)
	}
}

// send passes a datagram to the relay.
func (a *allocation) send(p *peer, payload []byte) error {
	if len(payload) > maxPayload {
		return fmt.Errorf("turn: a datagram of %d bytes is too large, the limit is %d", len(payload), maxPayload)
	}
	now := time.Now()
	a.peerMu.Lock()
	p.sent++
	channel := p.channel
	if !now.Before(p.bound) {
		channel = 0
	}
	if channel == 0 && !a.mask.noChannelBind && p.sent >= bindAfter && !p.binding && !now.Before(p.bindAt) && a.numberLocked(p) {
		p.binding = true
		go a.bind(p)
	}
	a.peerMu.Unlock()

	var packet []byte
	if channel != 0 {
		packet = appendChannelData(make([]byte, 0, channelHeader+len(payload)+3), channel, payload)
	} else {
		b := newMessage(sendIndication, len(payload)+48)
		b.add(attrData, payload)
		b.addAddress(attrXORPeerAddress, p.addr)
		b.addFingerprint()
		packet = b.raw
	}
	_, err := a.conn.Write(packet)
	return err
}

// numberLocked gives the peer a channel number if it has none.
func (a *allocation) numberLocked(p *peer) bool {
	if p.channel == 0 {
		if a.nextChannel > maxChannel {
			return false
		}
		p.channel = a.nextChannel
		a.nextChannel++
		a.channels[p.channel] = p // the server may use it before its response is here
	}
	return true
}

// bind binds the channel of a peer, or renews the binding.
func (a *allocation) bind(p *peer) {
	a.peerMu.Lock()
	channel := p.channel
	a.peerMu.Unlock()
	_, err := a.call(context.Background(), methodChannelBind, func(b *builder) {
		b.addUint32(attrChannelNumber, uint32(channel)<<16)
		b.addAddress(attrXORPeerAddress, p.addr)
	})
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	p.binding = false
	if err != nil {
		p.bindAt = time.Now().Add(bindRetry)
		log.Debugln("[finalmask] turn: %s does not bind a channel to %s: %v", a.server.addr, p.addr, err)
		return
	}
	p.bound = time.Now().Add(a.mask.grant)
}

// maintain renews the allocation and what it was granted, and gives it back
// when it is not used any more.
func (a *allocation) maintain() {
	ticker := time.NewTicker(a.mask.tick)
	defer ticker.Stop()
	refused := 0
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
		}
		now := time.Now()
		if a.mask.expire(a, now) {
			// a lifetime of 0 ends the allocation
			_, _ = a.call(context.Background(), methodRefresh, func(b *builder) { b.addUint32(attrLifetime, 0) })
			a.close(net.ErrClosed)
			return
		}
		if !now.Before(a.refreshAt) {
			resp, err := a.call(context.Background(), methodRefresh, func(b *builder) {
				b.addUint32(attrLifetime, uint32(a.mask.lifetime/time.Second))
			})
			if err != nil {
				if refused++; refused >= maxFailures {
					a.close(fmt.Errorf("the relay is not renewed: %w", err))
					return
				}
				continue
			}
			refused = 0
			a.granted(resp)
		}
		a.renewPeers(now)
	}
}

func (a *allocation) renewPeers(now time.Time) {
	var permit, bind []*peer
	a.peerMu.Lock()
	for _, p := range a.peers {
		if len(p.conns) == 0 {
			continue
		}
		if p.permitted.Sub(now) < a.mask.renew {
			permit = append(permit, p)
		}
		// a binding that has run out is renewed by the next packet
		if now.Before(p.bound) && p.bound.Sub(now) < a.mask.renew && !p.binding && !now.Before(p.bindAt) {
			p.binding = true
			bind = append(bind, p)
		}
	}
	a.peerMu.Unlock()
	for _, p := range permit {
		if err := a.permit(context.Background(), p); err != nil {
			log.Debugln("[finalmask] turn: %s: %v", a.server.addr, err)
		}
	}
	for _, p := range bind {
		a.bind(p)
	}
}

func (a *allocation) closed() bool {
	select {
	case <-a.done:
		return true
	default:
		return false
	}
}

func (a *allocation) closeError() error {
	<-a.done
	return a.closeErr
}

// close ends the allocation and with it every connection. It must not be
// called with one of the locks held.
func (a *allocation) close(err error) {
	a.closeOnce.Do(func() {
		a.closeErr = err
		close(a.done)
		_ = a.conn.Close()
		a.mask.forget(a)
	})
}
