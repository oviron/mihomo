package gun

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
)

// A server that accepted the stream but never sends response headers must not
// keep it open after the client closed the conn.
func TestConnCloseCancelsPendingStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	arrived := make(chan struct{})
	cancelled := make(chan struct{})
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Protocols: protocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			<-r.Context().Done()
			close(cancelled)
		}),
	}
	go server.Serve(ln)
	defer server.Close()

	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	transport := NewTransport(dialer, nil, &Config{Host: ln.Addr().String()})
	defer transport.Close()

	conn, err := transport.Dial()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("stream never reached the server")
	}

	_ = conn.Close()

	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("closed conn left its stream open on the server")
	}
}
