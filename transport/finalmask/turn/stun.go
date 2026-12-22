package turn

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
)

// The STUN messages (RFC 8489) TURN (RFC 8656) is made of, as far as a client
// of a UDP relay needs them.

const (
	headerSize       = 20
	magicCookie      = 0x2112A442
	fingerprintXOR   = 0x5354554E
	integritySize    = sha1.Size
	channelHeader    = 4
	minChannel       = 0x4000
	maxChannel       = 0x7FFF
	transportUDP     = 17
	maxAuthValueSize = 763 // of a realm or a nonce
)

// message types: a method and the class of the message
const (
	methodAllocate         = 0x0003
	methodRefresh          = 0x0004
	methodCreatePermission = 0x0008
	methodChannelBind      = 0x0009
	sendIndication         = 0x0016
	dataIndication         = 0x0017

	classMask    = 0x0110
	classSuccess = 0x0100
	classError   = 0x0110
)

const (
	attrUsername           = 0x0006
	attrMessageIntegrity   = 0x0008
	attrErrorCode          = 0x0009
	attrChannelNumber      = 0x000C
	attrLifetime           = 0x000D
	attrXORPeerAddress     = 0x0012
	attrData               = 0x0013
	attrRealm              = 0x0014
	attrNonce              = 0x0015
	attrXORRelayedAddress  = 0x0016
	attrRequestedTransport = 0x0019
	attrFingerprint        = 0x8028
)

const (
	codeUnauthorized       = 401
	codeAllocationMismatch = 437
	codeStaleNonce         = 438
)

type transactionID [12]byte

// builder writes a message. The length in the header is right after every add.
type builder struct {
	raw []byte
}

func newMessage(typ uint16, size int) *builder {
	b := &builder{raw: make([]byte, headerSize, headerSize+size)}
	binary.BigEndian.PutUint16(b.raw, typ)
	binary.BigEndian.PutUint32(b.raw[4:], magicCookie)
	_, _ = rand.Read(b.raw[8:headerSize])
	return b
}

func (b *builder) id() transactionID {
	return transactionID(b.raw[8:headerSize])
}

func (b *builder) add(attr uint16, value []byte) {
	b.raw = binary.BigEndian.AppendUint16(b.raw, attr)
	b.raw = binary.BigEndian.AppendUint16(b.raw, uint16(len(value)))
	b.raw = append(b.raw, value...)
	for len(b.raw)%4 != 0 {
		b.raw = append(b.raw, 0)
	}
	binary.BigEndian.PutUint16(b.raw[2:], uint16(len(b.raw)-headerSize))
}

func (b *builder) addUint32(attr uint16, value uint32) {
	b.add(attr, binary.BigEndian.AppendUint32(nil, value))
}

func (b *builder) addAddress(attr uint16, addr netip.AddrPort) {
	ip := addr.Addr().Unmap().AsSlice()
	value := make([]byte, 4+len(ip))
	value[1] = 1
	if len(ip) == 16 {
		value[1] = 2
	}
	binary.BigEndian.PutUint16(value[2:], addr.Port()^(magicCookie>>16))
	for i := range ip {
		value[4+i] = ip[i] ^ b.raw[4+i] // the cookie and the transaction ID
	}
	b.add(attr, value)
}

// addIntegrity signs what is there so far, with the length the header has
// once the signature is in.
func (b *builder) addIntegrity(key []byte) {
	b.add(attrMessageIntegrity, make([]byte, integritySize))
	offset := len(b.raw) - integritySize
	copy(b.raw[offset:], integrity(key, b.raw[:offset-4]))
}

func (b *builder) addFingerprint() {
	b.addUint32(attrFingerprint, 0)
	offset := len(b.raw) - 4
	binary.BigEndian.PutUint32(b.raw[offset:], crc32.ChecksumIEEE(b.raw[:offset-4])^fingerprintXOR)
}

func integrity(key, signed []byte) []byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(signed)
	return mac.Sum(nil)
}

// credentialKey is the key of the long-term credentials.
func credentialKey(username, realm, password string) []byte {
	sum := md5.Sum([]byte(username + ":" + realm + ":" + password))
	return sum[:]
}

type attribute struct {
	typ   uint16
	value []byte
}

// message is a parsed message. It points into the packet it was read from.
type message struct {
	typ   uint16
	id    transactionID
	attrs []attribute
	raw   []byte
	// signed is the length of what MESSAGE-INTEGRITY covers, 0 without one.
	signed int
}

var errMalformed = errors.New("malformed STUN message")

func isMessage(b []byte) bool {
	return len(b) >= headerSize && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:]) == magicCookie
}

func parseMessage(raw []byte) (*message, error) {
	if !isMessage(raw) || int(binary.BigEndian.Uint16(raw[2:])) != len(raw)-headerSize {
		return nil, errMalformed
	}
	m := &message{typ: binary.BigEndian.Uint16(raw), id: transactionID(raw[8:headerSize]), raw: raw}
	for offset := headerSize; offset < len(raw); {
		if len(raw)-offset < 4 {
			return nil, errMalformed
		}
		typ, size := binary.BigEndian.Uint16(raw[offset:]), int(binary.BigEndian.Uint16(raw[offset+2:]))
		end := offset + 4 + (size+3)&^3
		if end > len(raw) {
			return nil, errMalformed
		}
		value := raw[offset+4 : offset+4+size]
		if typ == attrMessageIntegrity {
			if size != integritySize {
				return nil, errMalformed
			}
			// what follows is not signed and does not count
			m.signed = offset
			m.attrs = append(m.attrs, attribute{typ: typ, value: value})
			return m, nil
		}
		m.attrs = append(m.attrs, attribute{typ: typ, value: value})
		offset = end
	}
	return m, nil
}

func (m *message) get(typ uint16) ([]byte, bool) {
	for _, attr := range m.attrs {
		if attr.typ == typ {
			return attr.value, true
		}
	}
	return nil, false
}

// verify tells whether the message is signed with key.
func (m *message) verify(key []byte) bool {
	value, ok := m.get(attrMessageIntegrity)
	if !ok {
		return false
	}
	signed := append([]byte(nil), m.raw[:m.signed]...)
	binary.BigEndian.PutUint16(signed[2:], uint16(m.signed+4+integritySize-headerSize))
	return hmac.Equal(value, integrity(key, signed))
}

func (m *message) address(typ uint16) (netip.AddrPort, bool) {
	value, ok := m.get(typ)
	if !ok || len(value) < 4 {
		return netip.AddrPort{}, false
	}
	ip := append([]byte(nil), value[4:]...)
	if !(value[1] == 1 && len(ip) == 4 || value[1] == 2 && len(ip) == 16) {
		return netip.AddrPort{}, false
	}
	for i := range ip {
		ip[i] ^= m.raw[4+i]
	}
	addr, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(value[2:])^(magicCookie>>16)), true
}

func (m *message) uint32(typ uint16) (uint32, bool) {
	value, ok := m.get(typ)
	if !ok || len(value) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(value), true
}

// serverError is an error response of the server.
type serverError struct {
	code   int
	reason string
}

func (e *serverError) Error() string {
	return fmt.Sprintf("the server answered %d %q", e.code, e.reason)
}

func (m *message) serverError() *serverError {
	value, ok := m.get(attrErrorCode)
	if !ok || len(value) < 4 {
		return &serverError{}
	}
	return &serverError{code: int(value[2]&7)*100 + int(value[3]), reason: string(value[4:])}
}

// appendChannelData appends payload the way a channel carries it, padded to
// a multiple of 4 bytes as Xray-core does it over UDP too.
func appendChannelData(b []byte, channel uint16, payload []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, channel)
	b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
	b = append(b, payload...)
	return append(b, make([]byte, -len(payload)&3)...)
}

func parseChannelData(b []byte) (channel uint16, payload []byte, ok bool) {
	if len(b) < channelHeader {
		return 0, nil, false
	}
	channel = binary.BigEndian.Uint16(b)
	size := int(binary.BigEndian.Uint16(b[2:]))
	if channel < minChannel || channel > maxChannel || size > len(b)-channelHeader {
		return 0, nil, false
	}
	return channel, b[channelHeader : channelHeader+size], true
}
