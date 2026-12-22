package xmc

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
)

// The Minecraft protocol is a stream of packets: the length of what follows
// as a varint, the packet ID as a varint, the fields. A varint is a 32 bit
// number in groups of 7 bits, the lowest first, with the high bit of a byte
// telling that another byte follows. A string or byte array is its length as
// a varint and the bytes.

const (
	maxPacketData       = 1024 * 1024       // the fields of a packet
	maxPacketBody       = maxPacketData + 5 // and its ID
	maxCompressedPacket = 1<<21 - 1
	maxString           = 4096
	maxByteArray        = 1023

	readBuffer    = 16 * 1024
	maxKeptBuffer = 128 * 1024 // a larger buffer is dropped once it is empty
)

func varintSize(value int32) int {
	size := 1
	for v := uint32(value) >> 7; v != 0; v >>= 7 {
		size++
	}
	return size
}

func appendVarint(dst []byte, value int32) []byte {
	v := uint32(value)
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// appendPrefixed appends a string or a byte array.
func appendPrefixed(dst []byte, data string) []byte {
	return append(appendVarint(dst, int32(len(data))), data...)
}

// parseVarint reads the varint data begins with and returns it with its
// encoded size, which is 0 when data ends before the varint does. Only the
// shortest encoding of a number is accepted.
func parseVarint(data []byte) (value int32, size int, err error) {
	var v uint32
	for i := 0; i < 5; i++ {
		if i == len(data) {
			return 0, 0, nil
		}
		b := data[i]
		if i == 4 && b&0xf0 != 0 {
			break
		}
		v |= uint32(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			if i+1 != varintSize(int32(v)) {
				return 0, 0, errors.New("non-canonical varint")
			}
			return int32(v), i + 1, nil
		}
	}
	return 0, 0, errors.New("varint is too large")
}

// fields reads the fields of a packet one after another. After a failure
// every read returns a zero value and err tells what went wrong.
type fields struct {
	data []byte
	err  error
}

func (f *fields) take(n int) []byte {
	if f.err != nil {
		return nil
	}
	if n < 0 || n > len(f.data) {
		f.err = io.ErrUnexpectedEOF
		return nil
	}
	out := f.data[:n]
	f.data = f.data[n:]
	return out
}

func (f *fields) varint() int32 {
	if f.err != nil {
		return 0
	}
	value, size, err := parseVarint(f.data)
	if err == nil && size == 0 {
		err = io.ErrUnexpectedEOF
	}
	f.data, f.err = f.data[size:], err
	return value
}

func (f *fields) prefixed(max int32) []byte {
	length := f.varint()
	if f.err == nil && (length < 0 || length > max) {
		f.err = fmt.Errorf("bad length %d", length)
	}
	return f.take(int(length))
}

func (f *fields) str() string {
	return string(f.prefixed(maxString))
}

func (f *fields) bytes() []byte {
	return f.prefixed(maxByteArray)
}

func (f *fields) boolean() bool {
	b := f.take(1)
	if b == nil {
		return false
	}
	if b[0] > 1 {
		f.err = fmt.Errorf("bad boolean %d", b[0])
	}
	return b[0] == 1
}

// wire is the connection as the protocol sees it: packets, compressed and
// encrypted once the server asked for that. Reading and writing are
// independent; each takes one goroutine at a time.
type wire struct {
	r   io.Reader
	w   io.Writer
	dec *cfb8
	enc *cfb8
	// compressed selects the framing that follows a Set Compression packet:
	// the length of the uncompressed body goes ahead of the body.
	compressed bool

	in         []byte // in[start:end] is read and decrypted, but not parsed yet
	start, end int
	out        []byte // what is being written
	writeErr   error  // the failure that ended the writing
}

// encrypt turns the encryption on. As in the game the session key is the IV
// too.
func (w *wire) encrypt(secret []byte) (err error) {
	if w.enc, err = newCFB8(secret, secret, false); err != nil {
		return err
	}
	if w.dec, err = newCFB8(secret, secret, true); err != nil {
		return err
	}
	early := w.in[w.start:w.end]
	w.dec.crypt(early, early)
	return nil
}

// readPacket reads one packet. The fields are valid until the next call. A
// read that ran into its deadline can be repeated: the part of a packet that
// has arrived is kept.
func (w *wire) readPacket() (id int32, data []byte, err error) {
	for {
		body, size, err := w.cut(w.in[w.start:w.end])
		if err != nil {
			return 0, nil, fmt.Errorf("xmc: read packet: %w", err)
		}
		if size > 0 {
			packet := fields{data: body}
			id = packet.varint()
			if packet.err != nil {
				return 0, nil, fmt.Errorf("xmc: read packet ID: %w", packet.err)
			}
			if len(packet.data) > maxPacketData {
				return 0, nil, fmt.Errorf("xmc: bad packet data length %d", len(packet.data))
			}
			w.start += size
			return id, packet.data, nil
		}
		if err = w.fill(); err != nil {
			return 0, nil, err
		}
	}
}

// cut returns the body of the packet in begins with and how many bytes of in
// the packet takes, 0 when it is not complete.
func (w *wire) cut(in []byte) (body []byte, size int, err error) {
	limit := maxPacketBody
	if w.compressed {
		limit = maxCompressedPacket
	}
	length, header, err := parseVarint(in)
	if err != nil || header == 0 {
		return nil, 0, err
	}
	if length < 1 || int(length) > limit {
		return nil, 0, fmt.Errorf("bad length %d", length)
	}
	size = header + int(length)
	if size > len(in) {
		return nil, 0, nil
	}
	body = in[header:size]
	if !w.compressed {
		return body, size, nil
	}

	packet := fields{data: body}
	unpacked := packet.varint()
	if packet.err != nil {
		return nil, 0, packet.err
	}
	if unpacked == 0 { // sent as it is
		return packet.data, size, nil
	}
	if unpacked < 0 || unpacked > maxPacketBody {
		return nil, 0, fmt.Errorf("bad uncompressed length %d", unpacked)
	}
	z, err := zlib.NewReader(bytes.NewReader(packet.data))
	if err != nil {
		return nil, 0, err
	}
	defer z.Close()
	body = make([]byte, unpacked)
	if _, err = io.ReadFull(z, body); err != nil {
		return nil, 0, fmt.Errorf("decompress: %w", err)
	}
	return body, size, nil
}

// fill reads what the connection has. The buffer grows with what has arrived,
// not with the length a packet claims.
func (w *wire) fill() error {
	if w.start == w.end {
		w.start, w.end = 0, 0
		if len(w.in) > maxKeptBuffer {
			w.in = nil
		}
	}
	switch {
	case w.in == nil:
		w.in = make([]byte, readBuffer)
	case w.end < len(w.in):
	case w.start > 0:
		w.end = copy(w.in, w.in[w.start:])
		w.start = 0
	default:
		w.in = append(w.in, make([]byte, len(w.in))...)
	}
	n, err := w.r.Read(w.in[w.end:])
	if n > 0 {
		arrived := w.in[w.end : w.end+n]
		if w.dec != nil {
			w.dec.crypt(arrived, arrived)
		}
		w.end += n
		return nil // an error is there on the next read as well
	}
	if err == io.EOF && w.start < w.end {
		return io.ErrUnexpectedEOF
	}
	return err
}

// add appends a packet to w.out. Packets are never compressed, as in
// Xray-core: the padding is there for its size, and the payload is encrypted
// already.
func (w *wire) add(id int32, parts ...[]byte) {
	length := varintSize(id)
	for _, part := range parts {
		length += len(part)
	}
	if w.compressed {
		w.out = append(appendVarint(w.out, int32(length+1)), 0)
	} else {
		w.out = appendVarint(w.out, int32(length))
	}
	w.out = appendVarint(w.out, id)
	for _, part := range parts {
		w.out = append(w.out, part...)
	}
}

// flush sends w.out as one write. After a failure nothing more is written: a
// part of the data may be on its way, and the cipher has moved past it.
func (w *wire) flush() error {
	if w.writeErr != nil {
		return w.writeErr
	}
	if w.enc != nil {
		w.enc.crypt(w.out, w.out)
	}
	_, w.writeErr = w.w.Write(w.out)
	if w.out = w.out[:0]; cap(w.out) > maxKeptBuffer {
		w.out = nil
	}
	return w.writeErr
}

// writePacket sends a packet as one write.
func (w *wire) writePacket(id int32, parts ...[]byte) error {
	w.add(id, parts...)
	return w.flush()
}
