// Package proxyprotocol is the "proxy-protocol" TCP mask of Xray-core's
// finalmask: the client starts the connection with a PROXY protocol header
// that names its two addresses. A server with the mask requires the header and
// takes the source of the connection from it. The header is not encrypted.
package proxyprotocol

import (
	"errors"
	"fmt"
	"net"

	"github.com/metacubex/mihomo/transport/finalmask/mask"

	"github.com/pires/go-proxyproto"
)

func init() {
	mask.RegisterTCP("proxy-protocol", func(settings map[string]any) (mask.TCPMask, error) {
		return New(settings)
	})
}

// Options are the settings of the mask.
type Options struct {
	// Version of the header, 1 (text) or 2 (binary, the default).
	Version int `mask:"version,omitempty"`
}

// Mask is a parsed proxy-protocol mask.
type Mask struct {
	version byte
}

// New builds the mask from its settings.
func New(settings map[string]any) (*Mask, error) {
	var options Options
	if err := mask.Decode(settings, &options); err != nil {
		return nil, err
	}
	switch options.Version {
	case 0:
		return &Mask{version: 2}, nil
	case 1, 2:
		return &Mask{version: byte(options.Version)}, nil
	}
	return nil, errors.New("version must be 1 or 2")
}

// WrapConn writes the header; the connection itself is left as it is.
func (m *Mask) WrapConn(conn net.Conn) (net.Conn, error) {
	header := proxyproto.HeaderProxyFromAddrs(m.version, conn.LocalAddr(), conn.RemoteAddr())
	if _, err := header.WriteTo(conn); err != nil {
		return nil, fmt.Errorf("write the PROXY header: %w", err)
	}
	return conn, nil
}
