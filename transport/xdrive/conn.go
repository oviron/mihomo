package xdrive

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
)

var placeholderAddr = &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0}

// Conn is a session: a writer of segments and a reader of them.
type Conn struct {
	cancel context.CancelFunc
	writer *walWriter
	reader *walReader

	readMu  sync.Mutex
	readBuf []byte

	readDeadline  deadline.PipeDeadline
	writeDeadline deadline.PipeDeadline

	closing   chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func newConn(ctx context.Context, storage Storage, writePrefix, readPrefix string, p params) *Conn {
	ctx, cancel := context.WithCancel(ctx)
	return &Conn{
		cancel: cancel,
		writer: newWALWriter(ctx, storage, writePrefix, p),
		reader: newWALReader(ctx, storage, readPrefix, p),

		readDeadline:  deadline.MakePipeDeadline(),
		writeDeadline: deadline.MakePipeDeadline(),
		closing:       make(chan struct{}),
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	expired := c.readDeadline.Wait()
	if isClosed(c.closing) {
		return 0, io.ErrClosedPipe
	}
	if isClosed(expired) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(b) == 0 {
		return 0, nil
	}
	if len(c.readBuf) == 0 {
		select {
		case data, ok := <-c.reader.ch:
			if !ok {
				return 0, c.reader.Err()
			}
			c.readBuf = data
		case <-c.closing:
			return 0, io.ErrClosedPipe
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	if len(c.readBuf) == 0 {
		c.readBuf = nil // let go of the segment
	}
	return n, nil
}

func (c *Conn) Write(b []byte) (int, error) {
	n, err := c.writer.writeUntil(b, c.writeDeadline.Wait(), c.closing)
	if err == errWriteStopped {
		if isClosed(c.closing) {
			err = io.ErrClosedPipe
		} else {
			err = os.ErrDeadlineExceeded
		}
	}
	if n > 0 {
		c.reader.Wake() // an answer is likely to follow
	}
	return n, err
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// closeWait bounds how long Close keeps storing what is still buffered.
const closeWait = 10 * time.Second

// Close stores what is still buffered and the end mark, then stops reading.
// A storage that does not keep up is given closeWait; after that the session
// is dropped as it is and the server ends it by its own timeout.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closing)
		done := make(chan error, 1)
		go func() { done <- c.writer.Close() }()
		select {
		case c.closeErr = <-done:
		case <-time.After(closeWait):
			c.closeErr = os.ErrDeadlineExceeded
		}
		c.cancel()
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr  { return placeholderAddr }
func (c *Conn) RemoteAddr() net.Addr { return placeholderAddr }

func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	c.writeDeadline.Set(t)
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return nil
}
