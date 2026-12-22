package turn

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
)

// readQueue is how many datagrams may wait to be read. More are dropped.
const readQueue = 512

// conn is a connection to one peer through the relay. It sends to that peer
// whatever address it is given.
type conn struct {
	alloc *allocation
	peer  *peer
	dest  net.Addr

	readCh        chan []byte // the datagrams are shared, not to be written to
	readDeadline  deadline.PipeDeadline
	writeDeadline deadline.PipeDeadline
	closeOnce     sync.Once
	closeCh       chan struct{}
}

func newConn(a *allocation, p *peer, dest netip.AddrPort) *conn {
	return &conn{
		alloc:         a,
		peer:          p,
		dest:          net.UDPAddrFromAddrPort(dest),
		readCh:        make(chan []byte, readQueue),
		readDeadline:  deadline.MakePipeDeadline(),
		writeDeadline: deadline.MakePipeDeadline(),
		closeCh:       make(chan struct{}),
	}
}

// check returns the error of a connection that is closed, has lost its relay
// or is past the deadline.
func (c *conn) check(expired <-chan struct{}) error {
	select {
	case <-c.closeCh:
		return net.ErrClosed
	default:
	}
	select {
	case <-c.alloc.done:
		return fmt.Errorf("turn: the relay is gone: %w", c.alloc.closeErr)
	default:
	}
	select {
	case <-expired:
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	expired := c.readDeadline.Wait()
	if err := c.check(expired); err != nil {
		return 0, nil, err
	}
	select {
	case datagram := <-c.readCh:
		return copy(p, datagram), c.dest, nil
	case <-c.closeCh:
	case <-c.alloc.done:
	case <-expired:
	}
	return 0, nil, c.check(expired)
}

func (c *conn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if err := c.check(c.writeDeadline.Wait()); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil // Xray-core does not relay an empty datagram either
	}
	if err := c.alloc.send(c.peer, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close leaves the relay to the other connections and to those to come.
func (c *conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.alloc.detach(c)
		c.alloc.mask.release(c.alloc)
	})
	return nil
}

// LocalAddr is the address the server sees.
func (c *conn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.alloc.relayed)
}

func (c *conn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	c.writeDeadline.Set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return nil
}

// SetReadBuffer and SetWriteBuffer size the socket the connections share.
func (c *conn) SetReadBuffer(bytes int) error {
	if s, ok := c.alloc.conn.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(bytes)
	}
	return nil
}

func (c *conn) SetWriteBuffer(bytes int) error {
	if s, ok := c.alloc.conn.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(bytes)
	}
	return nil
}
