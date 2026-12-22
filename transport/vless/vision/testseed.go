package vision

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/log"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/randv2"
)

// Testseed holds the four padding parameters of Xray-core's "testseed":
// a block shorter than [0] bytes that belongs to a TLS handshake is padded to
// [2]..[2]+[1] bytes, any other block gets 0..[3] bytes of padding.
//
// Setting it makes the writer follow Xray-core v26.12.22 (proxy/proxy.go
// VisionWriter) instead of the built-in behaviour: blocks of [0] bytes and
// more are padded too, and the switch to direct copy happens on a TLS record
// boundary, wherever the writes cut the records.
type Testseed [4]uint32

// DefaultTestseed is what Xray-core uses when "testseed" is not set.
var DefaultTestseed = Testseed{900, 500, 900, 256}

// NewTestseed reads the "testseed" option the way Xray-core does: the first
// four values count, fewer than four mean DefaultTestseed. Values above the
// block size behave like the block size because the padding is capped by it.
func NewTestseed(values []uint32) (*Testseed, error) {
	seed := DefaultTestseed
	if len(values) >= 4 {
		copy(seed[:], values)
	}
	for i, v := range seed {
		if v > xrayBufSize {
			seed[i] = xrayBufSize
		}
	}
	if seed[1] == 0 || seed[3] == 0 { // Xray-core draws random numbers below them
		return nil, errors.New("the second and the fourth testseed values must be positive")
	}
	return &seed, nil
}

// SetTestseed switches the writer to Xray-core's padding and direct copy rules.
func (vc *Conn) SetTestseed(seed *Testseed) {
	vc.testseed = seed
}

// maxPadding is the longest padding the seed can produce.
func (s *Testseed) maxPadding() int {
	longest := s[1] + s[2]
	if s[3] > longest {
		longest = s[3]
	}
	if longest > xrayBufSize-PaddingHeaderLen {
		longest = xrayBufSize - PaddingHeaderLen
	}
	return int(longest)
}

// paddingLen is the padding Xray-core's XtlsPadding adds to a block.
func (s *Testseed) paddingLen(contentLen int32, longPadding bool) int32 {
	var paddingLen int32
	if contentLen < int32(s[0]) && longPadding {
		paddingLen = randv2.Int32N(int32(s[1])) + int32(s[2]) - contentLen
	} else {
		paddingLen = randv2.Int32N(int32(s[3]))
	}
	if limit := xrayBufSize - PaddingHeaderLen - contentLen; paddingLen > limit {
		paddingLen = limit
	}
	if paddingLen < 0 {
		paddingLen = 0
	}
	return paddingLen
}

// applyPadding frames the block like ApplyPadding with the seed's padding length.
func (s *Testseed) applyPadding(buffer *buf.Buffer, command byte, userUUID *[]byte, longPadding bool) {
	contentLen := int32(buffer.Len())
	paddingLen := s.paddingLen(contentLen, longPadding)

	binary.BigEndian.PutUint16(buffer.ExtendHeader(2), uint16(paddingLen))
	binary.BigEndian.PutUint16(buffer.ExtendHeader(2), uint16(contentLen))
	buffer.ExtendHeader(1)[0] = command
	if userUUID != nil && *userUUID != nil {
		copy(buffer.ExtendHeader(uuid.Size), *userUUID)
		*userUUID = nil
	}

	padding := buffer.Extend(int(paddingLen))
	for i := range padding { // the buffer may come from a pool with old data in it
		padding[i] = 0
	}
	log.Debugln("XTLS Vision write padding: command=%d, payloadLen=%d, paddingLen=%d", command, contentLen, paddingLen)
}

// reshape cuts a buffer that does not fit a block of Xray-core's size, like
// ReshapeBuffer, but sizes the pieces itself: a large seed asks for more rear
// headroom than a pooled buffer may have left.
func (vc *Conn) reshape(buffer *buf.Buffer) []*buf.Buffer {
	const bufferLimit = xrayBufSize - PaddingHeaderLen
	if buffer.Len() < bufferLimit {
		return []*buf.Buffer{buffer}
	}
	front, rear := N.CalculateFrontHeadroom(vc), N.CalculateRearHeadroom(vc)
	var buffers []*buf.Buffer
	for buffer.Len() >= bufferLimit {
		cutAt := bytes.LastIndex(buffer.Bytes(), tlsApplicationDataStart)
		if cutAt < PaddingHeaderLen || cutAt > bufferLimit {
			cutAt = xrayBufSize / 2
		}
		piece := buf.NewSize(front + cutAt + rear)
		piece.Resize(front, 0)
		buf.Must(buf.Error(piece.ReadFullFrom(buffer, cutAt)))
		buffers = append(buffers, piece)
	}
	return append(buffers, buffer)
}

const (
	recordTypeChangeCipherSpec = 0x14
	recordTypeHandshake        = 0x16
	recordTypeApplicationData  = 0x17
)

// tlsRecordEnd walks b as TLS records, like the function of that name in
// Xray-core. The first skip bytes finish a record of type typ that an earlier
// write began. It returns the end of the last whole application data record (0
// if there is none, or if b holds a part of a handshake record), how many
// bytes of the last record are still to come (-1 if b is not TLS records or
// ends inside a record header) and the type of that record.
func tlsRecordEnd(b []byte, skip int, typ byte) (end int, remaining int, lastType byte) {
	i := skip
	handshake := skip > 0 && typ == recordTypeHandshake
	if skip > 0 && typ == recordTypeApplicationData && skip <= len(b) {
		end = skip
	}
	for i+5 <= len(b) {
		typ = b[i]
		if typ < recordTypeChangeCipherSpec || typ > recordTypeApplicationData || b[i+1] != 0x03 {
			return 0, -1, 0
		}
		handshake = handshake || typ == recordTypeHandshake
		next := i + 5 + int(binary.BigEndian.Uint16(b[i+3:]))
		if typ == recordTypeApplicationData && next <= len(b) {
			end = next
		}
		i = next
	}
	if handshake {
		end = 0
	}
	if i < len(b) {
		return end, -1, 0
	}
	return end, i - len(b), typ
}

// writeBufferWithTestseed is the padding phase of Xray-core's VisionWriter.
func (vc *Conn) writeBufferWithTestseed(buffer *buf.Buffer) (err error) {
	seed := vc.testseed
	if buffer.IsEmpty() {
		seed.applyPadding(buffer, commandPaddingContinue, &vc.writeOnceUserUUID, true) // we do a long padding to hide vless header
		return vc.ExtendedWriter.WriteBuffer(buffer)
	}

	vc.FilterTLS(buffer.Bytes())
	// Records can span writes: the padding ends on the last record boundary of
	// this write, and what follows it is sent after the switch, unpadded.
	skip := vc.recordRemaining
	if skip < 0 {
		skip = 0
	}
	var end int
	end, vc.recordRemaining, vc.recordType = tlsRecordEnd(buffer.Bytes(), skip, vc.recordType)
	isComplete := vc.isTLS && end > 0
	var rest []byte
	if isComplete && end < buffer.Len() {
		rest = append(rest, buffer.From(end)...)
		buffer.Truncate(end)
	}
	buffers := vc.reshape(buffer)
	longPadding := vc.isTLS
	switchToDirect := false
	for i, buffer := range buffers {
		command := commandPaddingContinue
		last := i == len(buffers)-1
		if isComplete {
			if vc.enableXTLS {
				switchToDirect = true
			}
			if last {
				command = commandPaddingEnd
				if vc.enableXTLS {
					command = commandPaddingDirect
				}
			}
			seed.applyPadding(buffer, command, &vc.writeOnceUserUUID, true)
			vc.writeFilterApplicationData = false // padding going to end
			longPadding = false
			continue
		} else if !vc.isTLS12orAbove && vc.packetsToFilter <= 1 { // for compatibility with earlier vision receiver, we finish padding 1 packet early
			vc.writeFilterApplicationData = false
			seed.applyPadding(buffer, commandPaddingEnd, &vc.writeOnceUserUUID, longPadding)
			break // the blocks after the end of padding are written as is
		}
		if last && !vc.writeFilterApplicationData {
			command = commandPaddingEnd
			if vc.enableXTLS {
				command = commandPaddingDirect
			}
		}
		seed.applyPadding(buffer, command, &vc.writeOnceUserUUID, longPadding)
	}

	for i, buffer := range buffers {
		err = vc.ExtendedWriter.WriteBuffer(buffer)
		if err != nil {
			buf.ReleaseMulti(buffers[i:]) // release unwritten buffers
			return
		}
	}
	if switchToDirect {
		vc.writeDirect = true
		vc.ExtendedWriter = N.NewExtendedWriter(vc.netConn)
		log.Debugln("XTLS Vision direct write start")
	}
	if len(rest) > 0 {
		_, err = vc.ExtendedWriter.Write(rest)
	}
	return err
}
