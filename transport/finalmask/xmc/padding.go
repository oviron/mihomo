package xmc

import (
	"fmt"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask/mask"
)

// After the login both sides send padding shaped like a player joining the
// world: plugin message packets of the padding channel, filled with zeros.
// Everything is encrypted, so the content does not show. The padding is a list
// of turns; each side sends its own by the clock and skips whatever arrives on
// the padding channel, so the two do not have to agree on the list.

const (
	// loginAcknowledged is the size of the packet that was sent ahead of the
	// first turn and counts as its beginning.
	loginAcknowledgedSize = 2
	// paddingChunk is what a configured turn is cut into.
	paddingChunk = 16 * 1024
	// maxPluginMessage is how much a client may put into a plugin message.
	maxPluginMessage = 32767

	// Bounds of a configured list, those of Xray-core. The pauses have to end
	// before the handshake times out.
	maxPaddingTurns  = 256
	maxPaddingLength = 8 * 1024 * 1024
	maxPaddingTotal  = 64 * 1024 * 1024
	maxPaddingPause  = handshakeTimeout - 10*time.Second
)

var zeros [maxPluginMessage]byte

// delayRange is a pause of a random length between min and max.
type delayRange struct {
	min, max time.Duration
}

func milliseconds(lo, hi int) delayRange {
	return delayRange{time.Duration(lo) * time.Millisecond, time.Duration(hi) * time.Millisecond}
}

func (d delayRange) rand() time.Duration {
	return time.Duration(randInclusive(int64(d.min), int64(d.max)))
}

// randInclusive returns a random number from lo to hi, both included.
func randInclusive(lo, hi int64) int64 {
	return mask.RandBetween(lo, hi+1)
}

// turn is one step of the padding.
type turn struct {
	fromClient bool
	// delay is the pause before the turn. The side that does not send the turn
	// pauses for the minimum.
	delay delayRange
	// A turn is sent in the given chunks, or has any length from min to max.
	chunks   []int
	min, max int
}

// The preset is what a Minecraft 26.1.2 client sends until the player is in
// the world. The numbers are Xray-core's. The turns of the server are left
// out: they have no pause the client would take part in.

// loginTurns stand for the configuration state and the start of the play
// state.
var loginTurns = []turn{
	{fromClient: true, chunks: []int{26, 16}},
	{fromClient: true, chunks: []int{25}, delay: milliseconds(2, 22)},
	{fromClient: true, chunks: []int{2}, delay: milliseconds(10, 35)},
}

// joinLengths are the bounds of the turns that stand for joining the world.
var joinLengths = [][2]int{
	{6, 44}, {6, 45}, {2, 50}, {6, 45}, {2, 44}, {2, 19}, {2, 19}, {8, 24}, {2, 19},
	{6, 19}, {6, 19}, {2, 19}, {6, 19}, {8, 43}, {2, 19}, {5, 19}, {6, 19},
}

// joinBursts are the three join turns of which a real client makes exactly one
// long. The client picks which for every connection, by weight.
var joinBursts = []struct {
	join   int // index in joinLengths
	bounds [2]int
	weight int
}{
	{join: 0, bounds: [2]int{877, 883}, weight: 17},
	{join: 1, bounds: [2]int{884, 887}, weight: 2},
	{join: 5, bounds: [2]int{851, 851}, weight: 1},
}

// presetTurns returns the preset for one connection.
func presetTurns() []turn {
	turns := append([]turn(nil), loginTurns...)
	for _, bounds := range joinLengths {
		turns = append(turns, turn{fromClient: true, min: bounds[0], max: bounds[1], delay: milliseconds(1, 30)})
	}
	total := 0
	for _, b := range joinBursts {
		total += b.weight
	}
	n := int(mask.RandBetween(0, int64(total)))
	for _, b := range joinBursts {
		if n < b.weight {
			t := &turns[len(loginTurns)+b.join]
			t.min, t.max = b.bounds[0], b.bounds[1]
			break
		}
		n -= b.weight
	}
	return turns
}

// parsePaddings reads a configured list, which replaces the whole preset.
func parsePaddings(options []PaddingOptions) ([]turn, error) {
	if len(options) > maxPaddingTurns {
		return nil, fmt.Errorf("%d turns, at most %d are allowed", len(options), maxPaddingTurns)
	}
	var turns []turn
	total, pause := 0, 0
	for i, option := range options {
		var t turn
		switch option.Direction {
		case "c2s", "client-to-server":
			t.fromClient = true
		case "s2c", "server-to-client":
		default:
			return nil, fmt.Errorf("[%d]: invalid direction %q, want \"c2s\" or \"s2c\"", i, option.Direction)
		}
		var err error
		if t.min, t.max, err = mask.ParseRange(option.Length); err != nil {
			return nil, fmt.Errorf("[%d]: length: %w", i, err)
		}
		if t.min < 1 || t.max < t.min || t.max > maxPaddingLength {
			return nil, fmt.Errorf("[%d]: invalid length %q, want 1 to %d", i, option.Length, maxPaddingLength)
		}
		lo, hi, err := mask.ParseRange(option.Delay)
		if err != nil {
			return nil, fmt.Errorf("[%d]: delay: %w", i, err)
		}
		limit := int(maxPaddingPause / time.Millisecond)
		if lo < 0 || hi < lo || hi > limit {
			return nil, fmt.Errorf("[%d]: invalid delay %q, want 0 to %d", i, option.Delay, limit)
		}
		t.delay = milliseconds(lo, hi)
		if total += t.max; total > maxPaddingTotal {
			return nil, fmt.Errorf("the turns are longer than %d bytes in total", maxPaddingTotal)
		}
		if pause += hi; pause > limit {
			return nil, fmt.Errorf("the delays are longer than %s in total", maxPaddingPause)
		}
		turns = append(turns, t)
	}
	if len(turns) > 0 && (!turns[0].fromClient || turns[0].min <= loginAcknowledgedSize) {
		return nil, fmt.Errorf("[0]: the first turn is the client's and longer than the %d bytes of its login packet", loginAcknowledgedSize)
	}
	return turns, nil
}

// split returns the sizes of the chunks the turn is sent in. prefix is how
// much of a turn without a template was sent already.
func (t *turn) split(prefix int) []int {
	if len(t.chunks) > 0 {
		return t.chunks
	}
	var chunks []int
	for left := int(randInclusive(int64(t.min), int64(t.max))) - prefix; left > 0; left -= paddingChunk {
		chunks = append(chunks, min(left, paddingChunk))
	}
	return chunks
}

// messageSize is the size of a plugin message packet that carries data bytes
// on a channel whose name has the given length, before compression.
func messageSize(channel, data int) int {
	body := 1 + 1 + channel + data
	return varintSize(int32(body)) + body
}

// messageData is the reverse of messageSize. Some sizes do not exist: the
// length of a packet takes another byte at 128 and at 16384.
func messageData(channel, size int) (int, bool) {
	for header := 1; header <= 3; header++ {
		data := size - header - 1 - 1 - channel
		if data >= 0 && data <= maxPluginMessage && messageSize(channel, data) == size {
			return data, true
		}
	}
	return 0, false
}

// planMessages returns how much data the plugin messages carry that take size
// bytes together. A size no packets add up to is rounded up.
func planMessages(channel, size int) []int {
	smallest, largest := messageSize(channel, 0), messageSize(channel, maxPluginMessage)
	size = max(size, smallest)
	for ; ; size++ {
		var plan []int
		left := size
		for left > 0 {
			found := false
			for n := min(left, largest); n >= smallest; n-- {
				if rest := left - n; rest > 0 && rest < smallest {
					continue
				}
				if data, ok := messageData(channel, n); ok {
					plan = append(plan, data)
					left -= n
					found = true
					break
				}
			}
			if !found {
				break
			}
		}
		if left == 0 {
			return plan
		}
	}
}

// pad sends the client's turns.
func (c *Conn) pad(turns []turn) error {
	prefix := loginAcknowledgedSize
	for i := range turns {
		t := &turns[i]
		delay := t.delay.min
		if t.fromClient {
			delay = t.delay.rand()
		}
		if err := c.sleep(delay); err != nil {
			return err
		}
		if !t.fromClient {
			continue
		}
		for _, chunk := range t.split(prefix) {
			for _, data := range planMessages(len(c.mask.paddingChannel), chunk) {
				if err := c.wire.writePacket(idPayloadFromClient, c.mask.paddingField, zeros[:data]); err != nil {
					return fmt.Errorf("padding turn %d: %w", i, err)
				}
			}
		}
		prefix = 0
	}
	return nil
}
