package icmpchat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync/atomic"
)

// Relay header (big-endian). It fronts every packet between a client and a
// relay and is never sealed, so the relay can route without the key:
//
//	magic[4]="ICHR" ver[1] kind[1] client[8] seq[4] roomLen[1] room
//
// Messages and deliveries carry a chat payload after it; polls and acks end
// there.

// RelayKind says what a relay packet is for.
type RelayKind uint8

const (
	RelayMessage RelayKind = 1 // client -> relay: post to the room; Seq names it in the ack
	RelayPoll    RelayKind = 2 // client -> relay: Seq is the last delivery received
	RelayDeliver RelayKind = 3 // relay -> client: a queued chat payload; Seq is its number
	RelayAck     RelayKind = 4 // relay -> client: the message with this Seq was queued
)

// relayHeaderBase is the length of a relay header without the room name.
const relayHeaderBase = 19

// RelayWindow is how many deliveries a relay sends before the client confirms
// them with a poll.
const RelayWindow = 32

// RelayHeader is the visible part of a relay packet.
type RelayHeader struct {
	Kind   RelayKind
	Client uint64 // the client this packet comes from or goes to
	Seq    uint32
	Room   string // 1 to 255 bytes
}

// RelayHeaderLen returns the on-wire length of a relay header for the room.
func RelayHeaderLen(room string) int {
	return relayHeaderBase + len(room)
}

// Wrap returns the packet made of the header and the chat payload, which is nil
// for polls and acks.
func (h RelayHeader) Wrap(chatPayload []byte) []byte {
	b := make([]byte, 0, RelayHeaderLen(h.Room)+len(chatPayload))
	b = append(b, relayMagicStr...)
	b = append(b, protoVer, byte(h.Kind))
	b = binary.BigEndian.AppendUint64(b, h.Client)
	b = binary.BigEndian.AppendUint32(b, h.Seq)
	b = append(b, uint8(len(h.Room)))
	b = append(b, h.Room...)
	return append(b, chatPayload...)
}

// ParseRelay splits a relay packet into its header and chat payload. ok is false
// for anything that is not a well-formed relay packet.
func ParseRelay(payload []byte) (h RelayHeader, chatPayload []byte, ok bool) {
	if len(payload) < relayHeaderBase || string(payload[0:4]) != relayMagicStr || payload[4] != protoVer {
		return RelayHeader{}, nil, false
	}
	roomLen := int(payload[18])
	if roomLen == 0 || len(payload) < relayHeaderBase+roomLen {
		return RelayHeader{}, nil, false
	}
	h = RelayHeader{
		Kind:   RelayKind(payload[5]),
		Client: binary.BigEndian.Uint64(payload[6:14]),
		Seq:    binary.BigEndian.Uint32(payload[14:18]),
		Room:   string(payload[relayHeaderBase : relayHeaderBase+roomLen]),
	}
	chatPayload = payload[relayHeaderBase+roomLen:]
	switch h.Kind {
	case RelayMessage, RelayDeliver:
		ok = bytes.HasPrefix(chatPayload, magic)
	case RelayPoll, RelayAck:
		ok = len(chatPayload) == 0
	}
	if !ok {
		return RelayHeader{}, nil, false
	}
	return h, chatPayload, true
}

// RelayClient is one client's membership of a relay room. Its Sender and
// Listener share it: the listener tracks which deliveries arrived, and polls
// report that to the relay.
type RelayClient struct {
	ID   uint64
	Room string

	sent     atomic.Uint32 // Seq of the last message sent
	received atomic.Uint32 // Seq of the last delivery received in order
	polled   atomic.Uint32 // received, as of the last poll
	pollNow  chan struct{}
}

// NewRelayClient returns a member of room with a new random ID, which lets a
// relay tell apart clients that share an IP address.
func NewRelayClient(room string) (*RelayClient, error) {
	if len(room) < 1 || len(room) > 255 {
		return nil, errors.New("room must be 1 to 255 bytes long")
	}
	return &RelayClient{ID: RandID(), Room: room, pollNow: make(chan struct{}, 1)}, nil
}

// PollNow receives a value when a full window has arrived, so more may be queued
// and the next poll should not wait.
func (c *RelayClient) PollNow() <-chan struct{} {
	return c.pollNow
}

// accept reports whether h is the next delivery for this client. Anything else
// is dropped: a repeat was already handled, and after a gap the relay resends
// from the first delivery that is missing.
func (c *RelayClient) accept(h RelayHeader) bool {
	if h.Kind != RelayDeliver || h.Client != c.ID || h.Room != c.Room || h.Seq != c.received.Load()+1 {
		return false
	}
	c.received.Store(h.Seq)
	if h.Seq-c.polled.Load() == RelayWindow {
		select {
		case c.pollNow <- struct{}{}:
		default:
		}
	}
	return true
}
