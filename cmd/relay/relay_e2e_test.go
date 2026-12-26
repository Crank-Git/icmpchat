package main

import (
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"icmpchat/internal/icmpchat"
)

// These tests run the relay and its clients over real ICMP sockets on loopback.
// They need root. Packages that use raw sockets must not run in parallel, since
// every raw socket sees all loopback traffic: pass -p 1 to go test.

// client is the socket side of a chat client: main.go without the terminal.
type client struct {
	t        *testing.T
	member   *icmpchat.RelayClient
	sender   *icmpchat.Sender
	listener *icmpchat.Listener
	key      []byte
}

func newClient(t *testing.T, relayIP, room string, key []byte) *client {
	t.Helper()
	member, err := icmpchat.NewRelayClient(room)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := icmpchat.NewListener("", relayIP, member, key)
	if err != nil {
		t.Skipf("raw ICMP socket unavailable (need root): %v", err)
	}
	t.Cleanup(listener.Close)
	sender, err := icmpchat.NewSender(relayIP)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	t.Cleanup(sender.Close)
	return &client{t, member, sender, listener, key}
}

// encode returns the chat payloads for one message.
func (c *client) encode(name, text string) [][]byte {
	c.t.Helper()
	chunks, cnt, err := icmpchat.ChunkText(name, text, c.key, icmpchat.RelayHeaderLen(c.member.Room))
	if err != nil {
		c.t.Fatalf("ChunkText: %v", err)
	}
	id := icmpchat.RandID()
	var out [][]byte
	for i, chunk := range chunks {
		m := &icmpchat.Message{Name: name, Text: string(chunk), MsgID: id, Time: time.Now(), ChunkIdx: uint8(i), ChunkCnt: cnt}
		payload, err := icmpchat.Encode(m, c.member.Room, c.key)
		if err != nil {
			c.t.Fatalf("Encode: %v", err)
		}
		out = append(out, payload)
	}
	return out
}

// join polls until the relay has said hello, and once more with the session from
// it, which makes the client a member before anything sent after it.
func (c *client) join() {
	c.t.Helper()
	for range 10 {
		c.sender.SendPoll(c.member)
		if _, _, _, err := c.listener.ReadNext(); err != nil {
			c.t.Fatalf("ReadNext: %v", err)
		}
		for range 20 { // skip other traffic on loopback
			select {
			case <-c.member.PollNow():
				c.sender.SendPoll(c.member)
				return
			default:
				c.listener.ReadNext()
			}
		}
	}
	c.t.Fatal("the relay never said hello")
}

func (c *client) send(name, text string) {
	c.t.Helper()
	for _, payload := range c.encode(name, text) {
		if err := c.sender.SendRelay(c.member, payload); err != nil {
			c.t.Fatalf("SendRelay: %v", err)
		}
	}
}

// receive polls and reads until n messages arrived or the timeout passes, and
// returns them as "name: text".
func (c *client) receive(n int, timeout time.Duration) []string {
	c.t.Helper()
	var got []string
	c.sender.SendPoll(c.member)
	lastPoll := time.Now()
	for deadline := time.Now().Add(timeout); len(got) < n && time.Now().Before(deadline); {
		name, text, ok, err := c.listener.ReadNext()
		if err != nil {
			c.t.Fatalf("ReadNext: %v", err)
		}
		if ok {
			got = append(got, name+": "+text)
		}
		select {
		case <-c.member.PollNow():
			lastPoll = time.Time{}
		default:
		}
		if time.Since(lastPoll) > 300*time.Millisecond {
			c.sender.SendPoll(c.member)
			lastPoll = time.Now()
		}
	}
	return got
}

// startRelay runs a relay until the test ends. lose says which replies to drop,
// and may be nil.
func startRelay(t *testing.T, lose func(payload []byte) bool) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("a relay only receives on Linux")
	}
	l, err := icmpchat.NewListener("", "", nil, nil)
	if err != nil {
		t.Skipf("raw ICMP socket unavailable (need root): %v", err)
	}
	r := newRooms(false)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if req, err := l.ReadEchoRequest(); err == nil && req != nil {
				r.handle(lossy{l, lose}, req)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done; l.Close() })
}

// lossy drops the replies that lose picks, as a bad network would.
type lossy struct {
	replier
	lose func(payload []byte) bool
}

func (l lossy) SendReply(req *icmpchat.EchoRequest, payload []byte) bool {
	return l.lose != nil && l.lose(payload) || l.replier.SendReply(req, payload)
}

// TestRelayDeliveryOverSockets confirms the delivery leg: a poll is answered with
// echo replies (type 0), which a client's raw socket receives. This is what makes
// relay chat work on macOS, so it runs there too, with a full window of
// full-size packets that must fit the socket buffer.
//
// Run it with `sudo go test ./cmd/relay -run TestRelayDeliveryOverSockets -v`.
func TestRelayDeliveryOverSockets(t *testing.T) {
	const ip = "127.0.0.1"
	c := newClient(t, ip, "e2e", icmpchat.NewKey("relay-e2e-key"))
	relayL, err := icmpchat.NewListener("", "", nil, nil)
	if err != nil {
		t.Fatalf("relay NewListener: %v", err)
	}
	defer relayL.Close()

	r := newRooms(false)
	// The listener follows the session of the hello, which this first poll gets.
	poll := icmpchat.RelayHeader{Kind: icmpchat.RelayPoll, Client: c.member.ID, Room: "e2e"}
	req := &icmpchat.EchoRequest{Src: net.ParseIP(ip), Dst: net.ParseIP(ip), ID: 0x4242, Seq: 7, Payload: poll.Wrap(nil)}
	r.handle(relayL, req)
	poll.Session = r.session(ip, "e2e", c.member.ID)
	req.Payload = poll.Wrap(nil)
	r.handle(relayL, req)
	text := strings.Repeat("y", 900*icmpchat.RelayWindow)
	payloads := c.encode("alice", text)
	if len(payloads) > icmpchat.RelayWindow {
		t.Fatalf("%d chunks do not fit one window", len(payloads))
	}
	for _, p := range payloads {
		r.post("e2e", c.member.ID+1, p)
	}
	r.handle(relayL, req)

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		name, got, ok, err := c.listener.ReadNext()
		if err != nil {
			t.Fatalf("ReadNext: %v", err)
		}
		if ok {
			if name != "alice" || got != text {
				t.Fatalf("got %d bytes from %q, want %d from alice", len(got), name, len(text))
			}
			return
		}
	}
	t.Fatal("the client never received the message")
}

// TestRelayRoundTrip sends messages between two clients with the same IP
// address, as behind one router, through a relay whose address is not the one
// the kernel would reply from.
func TestRelayRoundTrip(t *testing.T) {
	const relayIP = "127.0.0.2"
	for _, tc := range []struct {
		name, text string
		key        []byte
	}{
		{"cleartext", "hello over the relay", nil},
		{"chunked", strings.Repeat("y", 2500), nil},
		{"encrypted", "a secret carried through the relay", icmpchat.NewKey("relay-e2e-key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startRelay(t, nil)
			a, b := newClient(t, relayIP, "e2e", tc.key), newClient(t, relayIP, "e2e", tc.key)
			if err := a.sender.SendRelay(a.member, a.encode("alice", "too early")[0]); err != icmpchat.ErrNobody {
				t.Errorf("sending to an empty room = %v, want %v", err, icmpchat.ErrNobody)
			}
			a.join()
			b.join()
			a.send("alice", tc.text)
			b.send("bob", "re: "+tc.text)
			if got, want := b.receive(1, 5*time.Second), []string{"alice: " + tc.text}; !slices.Equal(got, want) {
				t.Errorf("bob received %.60q, want %.60q", got, want)
			}
			if got, want := a.receive(1, 5*time.Second), []string{"bob: re: " + tc.text}; !slices.Equal(got, want) {
				t.Errorf("alice received %.60q, want %.60q", got, want)
			}
		})
	}
}

// TestRelaySurvivesLoss drops every seventh reply of the relay and posts every
// second message twice, as a sender does when it misses an ack. Each message must
// still show up once and in order.
func TestRelaySurvivesLoss(t *testing.T) {
	const relayIP, messages = "127.0.0.2", 16
	replies := 0
	startRelay(t, func([]byte) bool { replies++; return replies%7 == 0 })
	a, b := newClient(t, relayIP, "e2e", nil), newClient(t, relayIP, "e2e", nil)
	b.join()
	var want []string
	for i := range messages {
		text := fmt.Sprintf("message %d", i)
		want = append(want, "alice: "+text)
		// SendRelay would wait seconds for each lost ack.
		payload := a.encode("alice", text)[0]
		h := icmpchat.RelayHeader{Kind: icmpchat.RelayMessage, Client: a.member.ID, Seq: uint32(i), Room: "e2e"}
		for range 1 + i%2 {
			a.sender.SendRaw(relayIP, h.Wrap(payload))
		}
	}
	if got := b.receive(messages, 20*time.Second); !slices.Equal(got, want) {
		t.Fatalf("received %d messages %q, want %d in order", len(got), got, messages)
	}
	if extra := b.receive(1, 2*time.Second); len(extra) != 0 {
		t.Fatalf("received %q twice", extra)
	}
}

// TestRelayLongestMessage sends the longest message there is, 255 chunks, faster
// than the receiver polls.
func TestRelayLongestMessage(t *testing.T) {
	const relayIP = "127.0.0.2"
	startRelay(t, nil)
	a, b := newClient(t, relayIP, "e2e", nil), newClient(t, relayIP, "e2e", nil)
	b.join()
	text := strings.Repeat("z", 255*900)
	a.send("alice", text)
	start := time.Now()
	if got := b.receive(1, 10*time.Second); len(got) != 1 || got[0] != "alice: "+text {
		t.Fatalf("received %d messages, want the whole long one", len(got))
	}
	t.Logf("delivered %d bytes in %v", len(text), time.Since(start))
}
