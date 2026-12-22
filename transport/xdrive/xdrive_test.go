package xdrive

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session of the client against the other end of the same storage: what one
// side writes the other reads, in order.
func TestSessionOverLocalStorage(t *testing.T) {
	folder := t.TempDir()
	client, err := NewClient(Config{Service: "local", RemoteFolder: folder, SegmentBytes: 4096, PollIntervalMs: 5})
	require.NoError(t, err)
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)

	announced, err := os.ReadDir(filepath.Join(folder, sessionsDir))
	require.NoError(t, err)
	require.Len(t, announced, 1)
	_, id, ok := cutLast(announced[0].Name(), '-')
	require.True(t, ok)
	require.Len(t, id, 32)

	// the server side of the session: the prefixes the other way round
	storage, err := newLocalStorage(folder)
	require.NoError(t, err)
	server := newConn(context.Background(), storage, streamsDir+"/"+id+"/"+downlinkDir, streamsDir+"/"+id+"/"+uplinkDir, client.params)

	data := make([]byte, 100_000)
	_, _ = rand.Read(data)
	go func() {
		_, _ = conn.Write(data)
		_ = conn.Close()
	}()
	got, err := io.ReadAll(server)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, got))

	_, err = server.Write([]byte("answer"))
	require.NoError(t, err)
	require.NoError(t, server.Close())

	// deleting is up to the server
	left, err := os.ReadDir(filepath.Join(folder, streamsDir, id, uplinkDir))
	require.NoError(t, err)
	assert.Len(t, left, 100_000/4096+2)
}

func cutLast(s string, sep byte) (string, string, bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == sep {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func TestReadDeadline(t *testing.T) {
	client, err := NewClient(Config{Service: "local", RemoteFolder: t.TempDir()})
	require.NoError(t, err)
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestServices(t *testing.T) {
	_, err := NewClient(Config{Service: "google-drive"})
	require.ErrorContains(t, err, "not supported")
	_, err = NewClient(Config{Service: "ftp"})
	require.ErrorContains(t, err, "unknown service")
	_, err = NewClient(Config{Service: "s3", RemoteFolder: "x", Secrets: []string{"a", "b"}})
	require.Error(t, err) // no s3 block
	_, err = NewClient(Config{Service: "template", Template: `{"put":{"url":"http://x/{name}"}}`, HTTPClient: nil})
	require.Error(t, err)
}

// slowStorage stores nothing until released.
type slowStorage struct {
	Storage
	release chan struct{}
}

func (s *slowStorage) Put(ctx context.Context, name string, data []byte) error {
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A writer faster than the storage is held back: it has a segment on its way
// for each upload and one in the buffer. A deadline, Close or the end of the
// session lets it go.
func TestWriterIsHeldBack(t *testing.T) {
	const taken = 1024 * (2 + 1)
	start := func(t *testing.T) (*Conn, context.CancelFunc) {
		storage, err := newLocalStorage(t.TempDir())
		require.NoError(t, err)
		slow := &slowStorage{Storage: storage, release: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return newConn(ctx, slow, "streams/x/c2s", "streams/x/s2c", paramsFromConfig(&Config{SegmentBytes: 1024, Concurrency: 2})), cancel
	}
	for name, test := range map[string]struct {
		release func(*Conn, context.CancelFunc)
		want    error
	}{
		"deadline": {func(c *Conn, _ context.CancelFunc) { _ = c.SetWriteDeadline(time.Now()) }, os.ErrDeadlineExceeded},
		"close":    {func(c *Conn, _ context.CancelFunc) { go c.Close() }, io.ErrClosedPipe},
		"session":  {func(_ *Conn, cancel context.CancelFunc) { cancel() }, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			conn, cancel := start(t)
			type result struct {
				n   int
				err error
			}
			wrote := make(chan result, 1)
			go func() {
				n, err := conn.Write(make([]byte, 10*1024))
				wrote <- result{n, err}
			}()
			select {
			case <-wrote:
				t.Fatal("the writer was not held back")
			case <-time.After(200 * time.Millisecond):
			}
			test.release(conn, cancel)
			select {
			case got := <-wrote:
				assert.Equal(t, taken, got.n)
				assert.ErrorIs(t, got.err, test.want)
			case <-time.After(3 * time.Second):
				t.Fatal("the writer was not let go")
			}
		})
	}
}

// A deadline set, or Close called, during a Read ends it.
func TestReadIsLetGo(t *testing.T) {
	client, err := NewClient(Config{Service: "local", RemoteFolder: t.TempDir()})
	require.NoError(t, err)
	defer client.Close()
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	read := make(chan error, 1)
	wait := func(want error) {
		t.Helper()
		go func() {
			_, err := conn.Read(make([]byte, 1))
			read <- err
		}()
		time.Sleep(50 * time.Millisecond)
		if want == os.ErrDeadlineExceeded {
			_ = conn.SetReadDeadline(time.Now())
		} else {
			_ = conn.Close()
		}
		select {
		case err := <-read:
			require.ErrorIs(t, err, want)
		case <-time.After(3 * time.Second):
			t.Fatal("Read did not end")
		}
	}
	wait(os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	wait(io.ErrClosedPipe)
}

// Close of the client ends its sessions.
func TestClientCloseEndsSessions(t *testing.T) {
	client, err := NewClient(Config{Service: "local", RemoteFolder: t.TempDir()})
	require.NoError(t, err)
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	require.NoError(t, client.Close())
	select {
	case err := <-read:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not end with the client")
	}
}
