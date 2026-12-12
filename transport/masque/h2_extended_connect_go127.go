//go:build go1.27 && !http2legacy

package masque

// On Go 1.27 golang.org/x/net/http2 sends its requests through net/http,
// which refuses the :protocol pseudo-header of an extended CONNECT as an
// invalid header field name. The tag http2legacy keeps the client of x/net.
const h2ExtendedConnect = false
