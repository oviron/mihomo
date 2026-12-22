package vless

import (
	"net"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/transport/vless/vision"

	"github.com/gofrs/uuid/v5"
)

const (
	XRO = "xtls-rprx-origin"
	XRD = "xtls-rprx-direct"
	XRS = "xtls-rprx-splice"
	XRV = "xtls-rprx-vision"

	Version byte = 0 // protocol version. preview version is 0
)

// Command types
const (
	CommandTCP byte = 1
	CommandUDP byte = 2
	CommandMux byte = 3
	CommandRvs byte = 4 // reverse proxy: the server opens Mux.Cool sessions to the client
)

// ReverseDestination is the destination that stands for the reverse command,
// as in Xray-core.
const ReverseDestination = "v1.rvs.cool"

// Addr types
const (
	AtypIPv4       byte = 1
	AtypDomainName byte = 2
	AtypIPv6       byte = 3
)

// DstAddr store destination address
type DstAddr struct {
	UDP      bool
	AddrType byte
	Addr     []byte
	Port     uint16
	Mux      bool // CommandMux, no address: XUDP and Mux.Cool
	Reverse  bool // CommandRvs, no address
}

// Client is vless connection generator
type Client struct {
	uuid   uuid.UUID
	Addons *Addons

	Testseed *vision.Testseed // nil keeps the built-in vision padding
}

// StreamConn return a Conn with net.Conn and DstAddr
func (c *Client) StreamConn(conn net.Conn, dst *DstAddr) (net.Conn, error) {
	return newConn(conn, c, dst)
}

func (c *Client) PacketConn(conn net.Conn, rAddr net.Addr) net.PacketConn {
	return &PacketConn{conn, rAddr}
}

// NewClient return Client instance
func NewClient(uuidStr string, addons *Addons) (*Client, error) {
	uid := utils.UUIDMap(uuidStr)

	return &Client{
		uuid:   uid,
		Addons: addons,
	}, nil
}
