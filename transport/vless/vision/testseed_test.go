package vision

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/metacubex/mihomo/common/buf"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTestseed(t *testing.T) {
	seed, err := NewTestseed([]uint32{901, 501, 902, 257, 1})
	require.NoError(t, err)
	assert.Equal(t, Testseed{901, 501, 902, 257}, *seed)
	assert.Equal(t, 1403, seed.maxPadding())

	// like Xray-core: fewer than four values are its defaults, large ones are capped
	seed, err = NewTestseed([]uint32{1})
	require.NoError(t, err)
	assert.Equal(t, DefaultTestseed, *seed)
	seed, err = NewTestseed([]uint32{1 << 31, 9000, 1 << 31, 9000})
	require.NoError(t, err)
	assert.Equal(t, Testseed{xrayBufSize, xrayBufSize, xrayBufSize, xrayBufSize}, *seed)
	assert.Equal(t, xrayBufSize-PaddingHeaderLen, seed.maxPadding())
	assert.Equal(t, int32(xrayBufSize-PaddingHeaderLen-100), seed.paddingLen(100, true))

	for _, values := range [][]uint32{{900, 0, 900, 256}, {900, 500, 900, 0}} {
		_, err = NewTestseed(values)
		assert.Error(t, err, "%v", values)
	}
}

func TestTestseedPaddingLen(t *testing.T) {
	seed := DefaultTestseed
	sawShort, sawLong := map[int32]bool{}, map[int32]bool{}
	for i := 0; i < 5000; i++ {
		// a short handshake block is padded to 900..1399 bytes
		n := seed.paddingLen(100, true)
		assert.GreaterOrEqual(t, n, int32(800))
		assert.Less(t, n, int32(1300))
		sawLong[n] = true
		// anything else gets 0..255 bytes, long blocks included
		for _, contentLen := range []int32{100, 899, 900, 1455, 4096} {
			n = seed.paddingLen(contentLen, contentLen >= 900)
			assert.GreaterOrEqual(t, n, int32(0))
			assert.Less(t, n, int32(256))
		}
		sawShort[seed.paddingLen(1455, true)] = true
	}
	assert.Greater(t, len(sawLong), 400)
	assert.Greater(t, len(sawShort), 200)

	// never past Xray-core's buffer
	assert.Equal(t, int32(0), seed.paddingLen(xrayBufSize-PaddingHeaderLen, true))
	for i := 0; i < 1000; i++ {
		assert.LessOrEqual(t, seed.paddingLen(xrayBufSize-PaddingHeaderLen-10, true), int32(10))
	}
	// a seed whose long padding is shorter than the content does not go negative
	odd := Testseed{900, 1, 100, 1}
	assert.Equal(t, int32(0), odd.paddingLen(800, true))
}

func record(payloadLen int) []byte {
	b := make([]byte, 5+payloadLen)
	copy(b, tlsApplicationDataStart)
	binary.BigEndian.PutUint16(b[3:], uint16(payloadLen))
	return b
}

// handshakeRecord is a record that is not application data.
func handshakeRecord(payloadLen int) []byte {
	b := record(payloadLen)
	b[0] = recordTypeHandshake
	return b
}

func TestTLSRecordEnd(t *testing.T) {
	hs, ad := handshakeRecord(100), record(100)
	for _, c := range []struct {
		name           string
		data           []byte
		skip           int
		typ            byte
		end, remaining int
		lastType       byte
	}{
		{"aligned", bytes.Join([][]byte{ad, ad}, nil), 0, 0, 210, 0, 0x17},
		{"cut", bytes.Join([][]byte{ad, ad[:50]}, nil), 0, 0, 105, 55, 0x17},
		{"carried data", bytes.Join([][]byte{ad[60:], ad}, nil), 45, 0x17, 150, 0, 0x17},
		{"carried data, cut", bytes.Join([][]byte{ad[60:], ad[:50]}, nil), 45, 0x17, 45, 55, 0x17},
		{"carried handshake", bytes.Join([][]byte{hs[60:], ad}, nil), 45, 0x16, 0, 0, 0x17},
		{"inside a record", ad[:50], 80, 0x17, 0, 30, 0x17},
		{"handshake", bytes.Join([][]byte{hs, ad}, nil), 0, 0, 0, 0, 0x17},
		{"cut header", bytes.Join([][]byte{ad, ad[:3]}, nil), 0, 0, 105, -1, 0},
		{"not tls", []byte("GET / HTTP/1.1\r\n\r\n"), 0, 0, 0, -1, 0},
		{"empty", nil, 0, 0, 0, 0, 0},
	} {
		end, remaining, lastType := tlsRecordEnd(c.data, c.skip, c.typ)
		assert.Equal(t, c.end, end, c.name)
		assert.Equal(t, c.remaining, remaining, c.name)
		assert.Equal(t, c.lastType, lastType, c.name)
	}
}

type blockWriter struct {
	blocks [][]byte
}

func (w *blockWriter) Write(p []byte) (int, error) {
	w.blocks = append(w.blocks, append([]byte(nil), p...))
	return len(p), nil
}

func (w *blockWriter) WriteBuffer(buffer *buf.Buffer) error {
	_, _ = w.Write(buffer.Bytes())
	buffer.Release()
	return nil
}

// block parses a padded block that does not start with the UUID.
func block(t *testing.T, b []byte) (command byte, content []byte) {
	t.Helper()
	require.GreaterOrEqual(t, len(b), 5)
	contentLen := int(binary.BigEndian.Uint16(b[1:]))
	paddingLen := int(binary.BigEndian.Uint16(b[3:]))
	require.Equal(t, 5+contentLen+paddingLen, len(b))
	return b[0], b[5 : 5+contentLen]
}

// rawConn takes what is written after the switch to direct copy.
type rawConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *rawConn) Write(p []byte) (int, error) { return c.written.Write(p) }

// The padding ends on the last record boundary of a write, wherever the writes
// cut the records, and the rest of that write follows without padding.
func TestWriteBufferWithTestseed(t *testing.T) {
	full := bytes.Repeat(record(16401), 8)
	up := append([]byte{recordTypeChangeCipherSpec, 3, 3, 0, 1, 1}, record(53)...) // ChangeCipherSpec, Finished
	up = append(up, full...)
	down := append(handshakeRecord(1679), full...)
	for i := range up[64:] { // tell the records apart
		if i%16406 >= 5 {
			up[64+i] = byte(i / 16406)
		}
	}
	for _, c := range []struct {
		name    string
		stream  []byte
		batches []int // then 64 KiB each
		want    int   // where the padding ends
	}{
		{"first batch ends on the boundary", up, []int{64}, 64},
		{"8 KiB first batch", up, []int{8192}, 64},
		{"boundary inside a short batch", up, []int{100}, 64},
		{"record cut in two", up, []int{19, 45}, 64},
		{"records cut by every batch", down, []int{1684, 8192, 16384}, 1684 + 16406},
		{"64 KiB batches", down, []int{1684}, 1684 + 3*16406},
	} {
		t.Run(c.name, func(t *testing.T) {
			padded, raw := &blockWriter{}, &rawConn{}
			vc := &Conn{
				ExtendedWriter:             padded,
				netConn:                    raw,
				isTLS:                      true,
				isTLS12orAbove:             true,
				enableXTLS:                 true,
				writeFilterApplicationData: true,
				testseed:                   &DefaultTestseed,
			}
			for i, j := 0, 0; i < len(c.stream); j++ {
				n := 65536
				if j < len(c.batches) {
					n = c.batches[j]
				}
				if n > len(c.stream)-i {
					n = len(c.stream) - i
				}
				buffer := buf.NewSize(PaddingHeaderLen + n + vc.RearHeadroom())
				buffer.Resize(PaddingHeaderLen, 0)
				_, err := buffer.Write(c.stream[i : i+n])
				require.NoError(t, err)
				require.NoError(t, vc.WriteBuffer(buffer))
				i += n
			}
			assert.True(t, vc.writeDirect)
			assert.False(t, vc.writeFilterApplicationData)

			var content []byte
			for i, b := range padded.blocks {
				command, piece := block(t, b)
				if i == len(padded.blocks)-1 {
					assert.Equal(t, commandPaddingDirect, command)
				} else {
					assert.Equal(t, commandPaddingContinue, command)
				}
				content = append(content, piece...)
			}
			assert.Equal(t, c.want, len(content))
			assert.True(t, bytes.Equal(c.stream, append(content, raw.written.Bytes()...)), "the stream must arrive whole")
		})
	}
}

// A buffer longer than a block is cut in pieces; the direct copy command
// belongs to the last one and the padding must be zeroed.
func TestWriteBufferWithTestseedReshape(t *testing.T) {
	padded := &blockWriter{}
	vc := &Conn{
		ExtendedWriter:             padded,
		isTLS:                      true,
		isTLS12orAbove:             true,
		enableXTLS:                 true,
		writeFilterApplicationData: true,
		testseed:                   &Testseed{xrayBufSize, xrayBufSize, xrayBufSize, xrayBufSize},
	}
	data := append(record(16), record(xrayBufSize-PaddingHeaderLen-5)...)
	for i := range data[5:21] {
		data[5+i] = 0xff
	}
	buffer := buf.NewSize(PaddingHeaderLen + len(data) + vc.RearHeadroom())
	buffer.Resize(PaddingHeaderLen, 0)
	for i := range buffer.FreeBytes() {
		buffer.FreeBytes()[i] = 0xee // stale pool data
	}
	_, err := buffer.Write(data)
	require.NoError(t, err)
	require.NoError(t, vc.writeBufferWithTestseed(buffer))

	require.Greater(t, len(padded.blocks), 1)
	var got []byte
	for i, b := range padded.blocks {
		command, content := block(t, b)
		if i == len(padded.blocks)-1 {
			assert.Equal(t, commandPaddingDirect, command)
		} else {
			assert.Equal(t, commandPaddingContinue, command)
		}
		assert.LessOrEqual(t, len(b), xrayBufSize)
		for _, p := range b[5+len(content):] {
			require.Zero(t, p, "padding must be zeroed")
		}
		got = append(got, content...)
	}
	assert.Equal(t, data, got)
	assert.True(t, vc.writeDirect)
}

// The padding without testseed must not carry what the pool left in a buffer.
func TestApplyPaddingZeroed(t *testing.T) {
	buffer := buf.NewSize(PaddingHeaderLen + 1500)
	defer buffer.Release()
	for i := range buffer.FreeBytes() {
		buffer.FreeBytes()[i] = 0xee // stale pool data
	}
	buffer.Resize(PaddingHeaderLen, 0)
	_, err := buffer.Write(record(16))
	require.NoError(t, err)
	ApplyPadding(buffer, commandPaddingContinue, nil, true)
	_, content := block(t, buffer.Bytes())
	require.Equal(t, record(16), content)
	padding := buffer.Bytes()[5+len(content):]
	require.NotEmpty(t, padding)
	for _, p := range padding {
		require.Zero(t, p)
	}
}
