//go:build !go1.27 || http2legacy

package masque

// h2ExtendedConnect reports whether golang.org/x/net/http2 sends the
// :protocol pseudo-header of an extended CONNECT (RFC 8441). Its own client
// does; see h2_extended_connect_go127.go for the one that does not.
const h2ExtendedConnect = true
