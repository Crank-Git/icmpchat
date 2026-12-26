package icmpchat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Relay header (big-endian). It fronts every packet between a client and a
// relay and is never sealed, so the relay can route without the key:
//
//	magic[4]="ICHR" ver[1] kind[1] client[8] session[8] seq[4] roomLen[1] room
//
// Messages and deliveries carry a chat payload after it; the others end there.

// RelayKind says what a relay packet is for.
type RelayKind uint8

const (
	RelayMessage RelayKind = 1 // client -> relay: post to the room; Seq names it in the ack
	RelayPoll    RelayKind = 2 // client -> relay: Seq is the last delivery received
	RelayDeliver RelayKind = 3 // relay -> client: a queued chat payload; Seq is its number
	RelayAck     RelayKind = 4 // relay -> client: the message with this Seq was queued
	RelayNobody  RelayKind = 5 // relay -> client: it was not, as nobody else is in the room
	RelayHello   RelayKind = 6 // relay -> client: poll again with this Session, from this Seq
)

// relayHeaderBase is the length of a relay header without the room name.
const relayHeaderBase = 27

// RelayWindow is how many deliveries a relay sends before the client confirms
// them with a poll.
const RelayWindow = 32

// helloInterval is how often a hello may trigger a poll. Two relays on one host
// would otherwise keep a client polling as fast as it can, since each rejects the
// session of the other.
const helloInterval = time.Second

// RelayHeader is the visible part of a relay packet.
type RelayHeader struct {
	Kind   RelayKind
	Client uint64 // the client this packet comes from or goes to
	// Session proves that a client receives what is sent to its address. The
	// relay picks it. It is 0 in messages and their answers.
	Session uint64
	Seq     uint32
	Room    string // 1 to 255 bytes
}

// RelayHeaderLen returns the on-wire length of a relay header for the room.
func RelayHeaderLen(room string) int {
	return relayHeaderBase + len(room)
}

// Wrap returns the packet made of the header and the chat payload, which is nil
// except for messages and deliveries.
func (h RelayHeader) Wrap(chatPayload []byte) []byte {
	b := make([]byte, 0, RelayHeaderLen(h.Room)+len(chatPayload))
	b = append(b, relayMagicStr...)
	b = append(b, protoVer, byte(h.Kind))
	b = binary.BigEndian.AppendUint64(b, h.Client)
	b = binary.BigEndian.AppendUint64(b, h.Session)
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
	roomLen := int(payload[relayHeaderBase-1])
	if roomLen == 0 || len(payload) < relayHeaderBase+roomLen {
		return RelayHeader{}, nil, false
	}
	h = RelayHeader{
		Kind:    RelayKind(payload[5]),
		Client:  binary.BigEndian.Uint64(payload[6:14]),
		Session: binary.BigEndian.Uint64(payload[14:22]),
		Seq:     binary.BigEndian.Uint32(payload[22:26]),
		Room:    string(payload[relayHeaderBase : relayHeaderBase+roomLen]),
	}
	chatPayload = payload[relayHeaderBase+roomLen:]
	switch h.Kind {
	case RelayMessage, RelayDeliver:
		ok = bytes.HasPrefix(chatPayload, magic)
	case RelayPoll, RelayAck, RelayNobody, RelayHello:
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

	mu       sync.Mutex
	sent     uint32    // Seq of the last message sent
	session  uint64    // from the relay's last hello
	received uint32    // Seq of the last delivery received in order
	polled   uint32    // received, as of the last poll
	hello    time.Time // when a hello last triggered a poll

	pollNow chan struct{}
}

// NewRelayClient returns a member of room with a new random ID, which lets a
// relay tell apart clients that share an IP address.
func NewRelayClient(room string) (*RelayClient, error) {
	if len(room) < 1 || len(room) > 255 {
		return nil, errors.New("room must be 1 to 255 bytes long")
	}
	return &RelayClient{ID: RandID(), Room: room, pollNow: make(chan struct{}, 1)}, nil
}

// PollNow receives a value when the next poll should not wait: the relay said
// hello, or a full window arrived and more may be queued.
func (c *RelayClient) PollNow() <-chan struct{} {
	return c.pollNow
}

// message returns the header for the next message.
func (c *RelayClient) message() RelayHeader {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent++
	return RelayHeader{Kind: RelayMessage, Client: c.ID, Seq: c.sent, Room: c.Room}
}

// poll returns the header for the next poll.
func (c *RelayClient) poll() RelayHeader {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.polled = c.received
	return RelayHeader{Kind: RelayPoll, Client: c.ID, Session: c.session, Seq: c.received, Room: c.Room}
}

// accept processes a packet from the relay and reports whether it is the next
// delivery. Other deliveries are dropped: a repeat was already handled, and
// after a gap the relay resends from the first one that is missing.
func (c *RelayClient) accept(h RelayHeader) bool {
	if h.Client != c.ID || h.Room != c.Room {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case h.Kind == RelayHello:
		// The relay does not know this client yet, or they disagree on what was
		// delivered. Going back is harmless, since repeated messages are ignored.
		c.session, c.received = h.Session, h.Seq
		if time.Since(c.hello) < helloInterval {
			return false
		}
		c.hello = time.Now()
	case h.Kind == RelayDeliver && h.Session == c.session && h.Seq == c.received+1:
		c.received = h.Seq
		if c.received-c.polled != RelayWindow {
			return true
		}
	default:
		return false
	}
	select {
	case c.pollNow <- struct{}{}:
	default:
	}
	return h.Kind == RelayDeliver
}
