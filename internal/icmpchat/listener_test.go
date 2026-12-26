package icmpchat

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

// echoRequestPacket wraps an ICMP echo request (type 8) carrying data in a
// minimal 20-byte IPv4 header, mimicking what a raw socket delivers.
func echoRequestPacket(data []byte) []byte {
	icmpBody := make([]byte, 8+len(data))
	icmpBody[0] = 8 // echo request
	icmpBody[4] = 0
	icmpBody[5] = 0 // identifier
	icmpBody[6] = 0
	icmpBody[7] = 0 // sequence
	copy(icmpBody[8:], data)
	return buildIPv4Packet(icmpBody, 5)
}

// echoReplyPacket wraps an ICMP echo reply (type 0).
func echoReplyPacket(data []byte) []byte {
	icmpBody := make([]byte, 8+len(data))
	icmpBody[0] = 0 // echo reply
	copy(icmpBody[8:], data)
	return buildIPv4Packet(icmpBody, 5)
}

func newTestListener(key []byte) *Listener {
	return &Listener{peer: "127.0.0.1", key: key, reasm: newReassembler()}
}

func TestHandleEchoRequest(t *testing.T) {
	l := newTestListener(nil)
	msg := &Message{Name: "alice", Text: "ping", MsgID: 11, ChunkIdx: 0, ChunkCnt: 1}
	payload, _ := Encode(msg, "", nil)
	pkt := echoRequestPacket(payload)

	name, text, complete, dropped, err := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
	if err != nil {
		t.Fatalf("handlePacket err: %v", err)
	}
	if dropped {
		t.Fatalf("echo request should not be dropped")
	}
	if !complete || name != "alice" || text != "ping" {
		t.Fatalf("got name=%q text=%q complete=%v, want alice/ping/true", name, text, complete)
	}
}

func TestHandleEchoReplyDropped(t *testing.T) {
	l := newTestListener(nil)
	pkt := echoReplyPacket([]byte("ICHT\x02\x00\x00\x00\x00\x00\x00\x00x"))
	_, _, complete, dropped, err := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if !dropped || complete {
		t.Fatalf("echo reply should be dropped, got complete=%v", complete)
	}
}

func TestHandleWrongSourceDropped(t *testing.T) {
	l := newTestListener(nil)
	msg := &Message{Name: "eve", Text: "spoof", MsgID: 2, ChunkIdx: 0, ChunkCnt: 1}
	payload, _ := Encode(msg, "", nil)
	pkt := echoRequestPacket(payload)
	_, _, complete, dropped, _ := l.handlePacket(net.ParseIP("10.0.0.9"), pkt)
	if !dropped || complete {
		t.Fatalf("off-peer packet should be dropped")
	}
}

func TestHandleBadMagicDropped(t *testing.T) {
	l := newTestListener(nil)
	pkt := echoRequestPacket([]byte("XXXX\x01\x00\x00\x00\x00\x00\x00\x00x"))
	_, _, complete, dropped, _ := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
	if !dropped || complete {
		t.Fatalf("bad-magic packet should be dropped")
	}
}

func TestHandleChunkReassembly(t *testing.T) {
	l := newTestListener(nil)
	name := "bob"
	// ~3000 bytes forces several 1000-byte chunks.
	base := "the quick brown fox jumps over the lazy dog "
	text := ""
	for i := 0; i < 40; i++ {
		text += base
	} // ~1720 bytes -> several chunks

	chunks, cnt, err := ChunkText(name, text, nil, 0)
	if cnt < 2 {
		t.Fatalf("expected multiple chunks, got %d", cnt)
	}
	if err != nil {
		t.Fatalf("chunkText: %v", err)
	}
	msgID := uint64(99)
	var received string
	for i, c := range chunks {
		cm := &Message{Name: name, Text: string(c), MsgID: msgID, ChunkIdx: uint8(i), ChunkCnt: cnt}
		payload, _ := Encode(cm, "", nil)
		pkt := echoRequestPacket(payload)
		gotName, gotText, complete, dropped, err := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
		if err != nil {
			t.Fatalf("handlePacket: %v", err)
		}
		if dropped {
			t.Fatalf("chunk %d dropped", i)
		}
		if complete {
			received = gotName + "\x00" + gotText
		}
	}
	if received != name+"\x00"+text {
		t.Fatalf("reassembled mismatch: got %q", received)
	}
}

func TestHandleEncryptedCorrectKey(t *testing.T) {
	key := NewKey("s3cret")
	l := newTestListener(key)
	msg := &Message{Name: "carol", Text: "secret text", MsgID: 5, Time: time.Now(), ChunkIdx: 0, ChunkCnt: 1}
	payload, _ := Encode(msg, "", key)
	pkt := echoRequestPacket(payload)
	name, text, complete, dropped, err := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if dropped || !complete || name != "carol" || text != "secret text" {
		t.Fatalf("correct-key decrypt failed: name=%q text=%q complete=%v", name, text, complete)
	}
}

func TestHandleEncryptedWrongKeyDropped(t *testing.T) {
	l := newTestListener(NewKey("wrong"))
	msg := &Message{Name: "carol", Text: "secret text", MsgID: 6, ChunkIdx: 0, ChunkCnt: 1}
	payload, _ := Encode(msg, "", NewKey("right"))
	pkt := echoRequestPacket(payload)
	_, _, complete, dropped, _ := l.handlePacket(net.ParseIP("127.0.0.1"), pkt)
	if !dropped || complete {
		t.Fatalf("wrong-key ciphertext should be dropped")
	}
}

// echoRequestRaw builds the ICMP bytes for an echo request (type 8) as the
// kernel delivers them after the IPv4 header is stripped: type, code, checksum,
// identifier, sequence, then data. The checksum is left zero, which ParseMessage
// does not verify.
func echoRequestRaw(data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0] = 8 // echo request
	copy(b[8:], data)
	return b
}

// echoReplyRaw builds the ICMP bytes for an echo reply (type 0).
func echoReplyRaw(data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0] = 0 // echo reply
	copy(b[8:], data)
	return b
}

// TestParseEchoRequestRejectsEchoReplies is the regression test for a relay
// forwarding loop: parseEchoRequest must accept echo requests (type 8) but
// reject echo replies (type 0), which are the kernel's auto-acks of our own
// forwards. Accepting replies let the relay re-forward its own output forever.
func TestParseEchoRequestRejectsEchoReplies(t *testing.T) {
	req := echoRequestRaw([]byte("ICHT\x02\x00\x00\x00\x00\x00\x00\x00hi"))
	e, ok := parseEchoRequest(req)
	if !ok {
		t.Fatalf("echo request rejected")
	}
	if !bytes.HasPrefix(e.Data, []byte("ICHT")) {
		t.Fatalf("payload = %q, want it to start with ICHT magic", e.Data)
	}

	// An echo reply must be rejected (this is what previously looped).
	if _, ok := parseEchoRequest(echoReplyRaw([]byte("ICHT\x02\x00\x00\x00\x00\x00\x00\x00hi"))); ok {
		t.Fatalf("echo reply should be rejected")
	}

	// Garbage / non-ICMP bytes must be rejected too.
	if _, ok := parseEchoRequest([]byte{0xff, 0xff, 0xff}); ok {
		t.Fatalf("garbage should be rejected")
	}
}

const testRelayIP = "192.0.2.1"

func newRelayListener(t *testing.T, key []byte) *Listener {
	t.Helper()
	c, err := NewRelayClient("demo")
	if err != nil {
		t.Fatal(err)
	}
	return &Listener{relay: testRelayIP, room: c, key: key, reasm: newReassembler()}
}

// delivery builds the raw packet for delivery seq to l's client.
func delivery(t *testing.T, l *Listener, seq uint32, m *Message) []byte {
	t.Helper()
	chat, err := Encode(m, l.room.Room, l.key)
	if err != nil {
		t.Fatal(err)
	}
	h := RelayHeader{Kind: RelayDeliver, Client: l.room.ID, Seq: seq, Room: l.room.Room}
	return echoReplyPacket(h.Wrap(chat))
}

// TestHandleRelayDelivery checks which packets from a relay are shown.
func TestHandleRelayDelivery(t *testing.T) {
	msg := &Message{Name: "mac", Text: "hb2", MsgID: 3, ChunkCnt: 1}
	chat, _ := Encode(msg, "demo", nil)
	cases := []struct {
		name string
		src  string
		edit func(h *RelayHeader)
		body []byte
		want bool
	}{
		{"delivery", testRelayIP, func(h *RelayHeader) {}, chat, true},
		{"not from the relay", "10.0.0.9", func(h *RelayHeader) {}, chat, false},
		{"for another client on this address", testRelayIP, func(h *RelayHeader) { h.Client++ }, chat, false},
		{"for another room", testRelayIP, func(h *RelayHeader) { h.Room = "other" }, chat, false},
		{"from another session", testRelayIP, func(h *RelayHeader) { h.Session++ }, chat, false},
		{"after a gap", testRelayIP, func(h *RelayHeader) { h.Seq = 2 }, chat, false},
		{"echo of our own message", testRelayIP, func(h *RelayHeader) { h.Kind = RelayMessage }, chat, false},
		{"ack", testRelayIP, func(h *RelayHeader) { h.Kind = RelayAck }, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newRelayListener(t, nil)
			h := RelayHeader{Kind: RelayDeliver, Client: l.room.ID, Seq: 1, Room: "demo"}
			c.edit(&h)
			name, text, complete, dropped, err := l.handlePacket(net.ParseIP(c.src), echoReplyPacket(h.Wrap(c.body)))
			if err != nil || complete != c.want || dropped == c.want {
				t.Fatalf("complete=%v dropped=%v err=%v, want shown=%v", complete, dropped, err, c.want)
			}
			if c.want && (name != "mac" || text != "hb2") {
				t.Fatalf("got %q from %q", text, name)
			}
		})
	}
}

// TestRelayDeliveryOrder checks that repeats and deliveries after a gap are
// dropped until the missing one arrives, and that a full window asks for a poll.
func TestRelayDeliveryOrder(t *testing.T) {
	l := newRelayListener(t, nil)
	relay := net.ParseIP(testRelayIP)
	send := func(seq uint32) bool {
		m := &Message{Name: "a", Text: "x", MsgID: uint64(seq), ChunkCnt: 1}
		_, _, complete, _, _ := l.handlePacket(relay, delivery(t, l, seq, m))
		return complete
	}
	for i, c := range []struct {
		seq  uint32
		want bool
	}{{1, true}, {1, false}, {3, false}, {2, true}, {3, true}} {
		if got := send(c.seq); got != c.want {
			t.Fatalf("step %d: delivery %d shown = %v, want %v", i, c.seq, got, c.want)
		}
	}
	for seq := uint32(4); seq <= RelayWindow; seq++ {
		select {
		case <-l.room.PollNow():
			t.Fatalf("asked for a poll after %d deliveries, want %d", seq-1, RelayWindow)
		default:
		}
		send(seq)
	}
	select {
	case <-l.room.PollNow():
	default:
		t.Fatal("a full window did not ask for a poll")
	}
}

// TestRelayHello checks that a hello sets what the next poll says and asks for it
// at once, and that deliveries continue from there.
func TestRelayHello(t *testing.T) {
	l := newRelayListener(t, nil)
	c := l.room
	if c.accept(RelayHeader{Kind: RelayHello, Client: c.ID, Session: 99, Seq: 7, Room: c.Room}) {
		t.Fatal("a hello was taken for a delivery")
	}
	select {
	case <-c.PollNow():
	default:
		t.Fatal("a hello did not ask for a poll")
	}
	// Another hello right away, as from a second relay on the same host, counts
	// but waits for the next regular poll.
	c.accept(RelayHeader{Kind: RelayHello, Client: c.ID, Session: 99, Seq: 7, Room: c.Room})
	select {
	case <-c.PollNow():
		t.Fatal("a second hello within the interval asked for a poll")
	default:
	}
	if h := c.poll(); h.Kind != RelayPoll || h.Session != 99 || h.Seq != 7 {
		t.Fatalf("next poll = %+v, want session 99 from 7", h)
	}
	if !c.accept(RelayHeader{Kind: RelayDeliver, Client: c.ID, Session: 99, Seq: 8, Room: c.Room}) {
		t.Fatal("the delivery after the hello was dropped")
	}
	if c.accept(RelayHeader{Kind: RelayHello, Client: c.ID + 1, Session: 5, Room: c.Room}); c.poll().Session != 99 {
		t.Fatal("a hello for another client was accepted")
	}
}

// TestReplayedMessages checks each way a recorded message could be shown again.
func TestReplayedMessages(t *testing.T) {
	key := NewKey("replay")
	relay := net.ParseIP(testRelayIP)
	at := func(age time.Duration, id uint64) *Message {
		return &Message{Name: "alice", Text: "yes, go ahead", MsgID: id, Time: time.Now().Add(-age), ChunkCnt: 1}
	}
	l := newRelayListener(t, key)
	if _, _, shown, _, _ := l.handlePacket(relay, delivery(t, l, 1, at(MaxClockSkew-10*time.Second, 1))); !shown {
		t.Fatal("a message within the clock limit was dropped")
	}
	if _, _, shown, _, _ := l.handlePacket(relay, delivery(t, l, 2, at(0, 1))); shown {
		t.Error("a repeated message was shown twice")
	}
	l.IgnoreMessage(7)
	if _, _, shown, _, _ := l.handlePacket(relay, delivery(t, l, 3, at(0, 7))); shown {
		t.Error("our own message was shown when replayed to us")
	}
	for i, age := range []time.Duration{MaxClockSkew + 10*time.Second, -MaxClockSkew - 10*time.Second, 30 * 24 * time.Hour} {
		_, _, shown, _, err := l.handlePacket(relay, delivery(t, l, uint32(4+i), at(age, uint64(100+i))))
		if shown {
			t.Errorf("a message dated %v ago was shown", age)
		}
		if _, ok := err.(DroppedError); !ok || !strings.Contains(err.Error(), "alice") {
			t.Errorf("a message dated %v ago gave err %v, want a notice naming alice", age, err)
		}
	}

	// Without a key the time could be forged anyway, so it is not checked.
	open := newRelayListener(t, nil)
	if _, _, shown, _, err := open.handlePacket(relay, delivery(t, open, 1, at(time.Hour, 1))); !shown || err != nil {
		t.Errorf("an unencrypted message was dropped for its time: %v", err)
	}
}

// TestOldPeerNotice checks that a version 1 peer is reported in direct mode.
func TestOldPeerNotice(t *testing.T) {
	l := newTestListener(nil)
	_, _, _, _, err := l.handlePacket(net.ParseIP("127.0.0.1"), echoRequestPacket([]byte("ICHT\x01\x00\x00\x00\x00\x01\x00\x01\x01ahi")))
	if _, ok := err.(DroppedError); !ok {
		t.Fatalf("err = %v, want a notice", err)
	}
}
