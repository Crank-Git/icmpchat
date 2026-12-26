package main

import (
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"icmpchat/internal/icmpchat"
)

const alice, bob, carol = uint64(1), uint64(2), uint64(3)

const testAddr = "192.0.2.7"

// pollFrom runs one poll and returns the reply with the payloads as strings.
func pollFrom(r *rooms, addr, room string, client, session uint64, received uint32) (icmpchat.RelayHeader, []string) {
	reply, payloads := r.poll(addr, icmpchat.RelayHeader{
		Kind: icmpchat.RelayPoll, Client: client, Session: session, Seq: received, Room: room})
	var out []string
	for _, p := range payloads {
		out = append(out, string(p))
	}
	return reply, out
}

// poll is pollFrom for a client that already got a hello.
func poll(r *rooms, room string, client uint64, received uint32) (uint32, []string) {
	reply, out := pollFrom(r, testAddr, room, client, r.session(testAddr, room, client), received)
	return reply.Seq, out
}

func post(r *rooms, room string, from uint64, n int) {
	for i := range n {
		r.post(room, from, fmt.Appendf(nil, "m%d", i+1))
	}
}

func TestPostReachesOtherMembers(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", alice, 0)
	poll(r, "lobby", bob, 0)
	poll(r, "lobby", carol, 0)
	poll(r, "other", 4, 0)

	if n := r.post("lobby", alice, []byte("hi")); n != 2 {
		t.Fatalf("queued for %d members, want 2", n)
	}
	for _, client := range []uint64{bob, carol} {
		if first, got := poll(r, "lobby", client, 0); first != 1 || !slices.Equal(got, []string{"hi"}) {
			t.Errorf("client %d got %q from %d, want hi as number 1", client, got, first)
		}
	}
	for client, room := range map[uint64]string{alice: "lobby", 4: "other"} {
		if _, got := poll(r, room, client, 0); len(got) != 0 {
			t.Errorf("client %d in %s got %q, want nothing", client, room, got)
		}
	}
}

// TestHelloBeforeDelivery checks that a client gets nothing but a hello until it
// proves that it receives at its address, and that nothing is stored for it.
func TestHelloBeforeDelivery(t *testing.T) {
	r := newRooms(false)
	hello, got := pollFrom(r, testAddr, "lobby", bob, 0, 3)
	if hello.Kind != icmpchat.RelayHello || hello.Session == 0 || hello.Seq != 3 || got != nil {
		t.Fatalf("first poll got %+v with %q, want a hello that keeps number 3", hello, got)
	}
	if len(r.members) != 0 {
		t.Fatal("a client joined before proving its address")
	}
	if reply, _ := pollFrom(r, testAddr, "lobby", bob, hello.Session, 3); reply.Kind != icmpchat.RelayDeliver {
		t.Fatalf("second poll got %+v, want deliveries", reply)
	}
	post(r, "lobby", alice, 5)

	// Someone who knows the session cannot point the deliveries at another
	// address, and a session is only good for its own room and client.
	for _, c := range []struct {
		addr, room string
		client     uint64
	}{{"203.0.113.9", "lobby", bob}, {testAddr, "other", bob}, {testAddr, "lobby", carol}} {
		if reply, got := pollFrom(r, c.addr, c.room, c.client, hello.Session, 3); reply.Kind != icmpchat.RelayHello || got != nil {
			t.Errorf("%+v got %+v with %d payloads, want a hello", c, reply, len(got))
		}
	}

	// A client whose address really changed gets everything after the hello.
	moved, _ := pollFrom(r, "203.0.113.9", "lobby", bob, hello.Session, 3)
	if reply, got := pollFrom(r, "203.0.113.9", "lobby", bob, moved.Session, moved.Seq); reply.Seq != 4 || len(got) != 5 {
		t.Errorf("after moving got %d payloads from %d, want 5 from 4", len(got), reply.Seq)
	}
}

// TestPollRecoversWhenOutOfStep covers a forged or late poll that confirmed
// deliveries the client never got. The client must keep receiving after it.
func TestPollRecoversWhenOutOfStep(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 0)
	post(r, "lobby", alice, 10)
	poll(r, "lobby", bob, 0)
	poll(r, "lobby", bob, 10) // forged: bob has received nothing yet
	r.post("lobby", alice, []byte("after"))

	session := r.session(testAddr, "lobby", bob)
	reply, _ := pollFrom(r, testAddr, "lobby", bob, session, 0)
	if reply.Kind != icmpchat.RelayHello || reply.Seq != 10 {
		t.Fatalf("got %+v, want a hello from 10", reply)
	}
	if first, got := poll(r, "lobby", bob, reply.Seq); first != 11 || !slices.Equal(got, []string{"after"}) {
		t.Fatalf("got %q from %d, want after as number 11", got, first)
	}
}

func TestMembersPerAddress(t *testing.T) {
	r := newRooms(false)
	for i := range uint64(maxPerAddr + 5) {
		poll(r, fmt.Sprintf("room %d", i%3), i, 0)
	}
	if n := r.countAt(testAddr); n != maxPerAddr {
		t.Fatalf("one address has %d members, want at most %d", n, maxPerAddr)
	}
	other := "203.0.113.9"
	pollFrom(r, other, "lobby", 1000, r.session(other, "lobby", 1000), 0)
	if r.countAt(other) != 1 {
		t.Fatal("another address could not join")
	}
	// Moving members to an address must not get around the limit.
	for i := range uint64(maxPerAddr) {
		room := fmt.Sprintf("room %d", i%3)
		pollFrom(r, other, room, i, r.session(other, room, i), 0)
	}
	if n := r.countAt(other); n != maxPerAddr {
		t.Fatalf("after moving, one address has %d members, want at most %d", n, maxPerAddr)
	}
}

// TestPollResendsUntilConfirmed walks through a loss: payloads stay queued until
// a poll confirms them, and a poll that confirms nothing gets only one.
func TestPollResendsUntilConfirmed(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 0)
	post(r, "lobby", alice, 3)

	steps := []struct {
		received, first uint32
		want            []string
	}{
		{0, 1, []string{"m1", "m2", "m3"}},
		{0, 1, []string{"m1"}},       // all lost: probe with one
		{1, 2, []string{"m2", "m3"}}, // it arrived, so send the rest
		{1, 2, []string{"m2"}},
		{0, 1, nil}, // out of step, as an old poll arriving late: a hello
		{9, 1, nil}, // and as one for packets never sent
		{3, 4, nil},
		{3, 4, nil},
	}
	for i, s := range steps {
		if first, got := poll(r, "lobby", bob, s.received); first != s.first || !slices.Equal(got, s.want) {
			t.Fatalf("step %d: got %q from %d, want %q from %d", i, got, first, s.want, s.first)
		}
	}
}

func TestPollSendsOneWindow(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 0)
	post(r, "lobby", alice, icmpchat.RelayWindow+5)
	if _, got := poll(r, "lobby", bob, 0); len(got) != icmpchat.RelayWindow {
		t.Fatalf("first poll got %d payloads, want %d", len(got), icmpchat.RelayWindow)
	}
	if first, got := poll(r, "lobby", bob, icmpchat.RelayWindow); first != icmpchat.RelayWindow+1 || len(got) != 5 {
		t.Fatalf("second poll got %d payloads from %d, want 5 from %d", len(got), first, icmpchat.RelayWindow+1)
	}
}

// TestPollContinuesNumbering covers a relay restart: the client has confirmed
// deliveries the new relay knows nothing about.
func TestPollContinuesNumbering(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 57)
	r.post("lobby", alice, []byte("hi"))
	if first, got := poll(r, "lobby", bob, 57); first != 58 || !slices.Equal(got, []string{"hi"}) {
		t.Fatalf("got %q from %d, want hi as number 58", got, first)
	}
}

// TestFullQueueDropsOldestUnsent checks the cap: payloads already sent keep their
// numbers, the oldest unsent ones go, and the loss is counted for the log.
func TestFullQueueDropsOldestUnsent(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 0)
	post(r, "lobby", alice, 2)
	poll(r, "lobby", bob, 0) // m1 and m2 are sent but not confirmed
	for i := range maxQueue + 8 {
		r.post("lobby", alice, fmt.Appendf(nil, "n%d", i+1))
	}
	if got := len(r.members["lobby"][bob].queue); got != maxQueue {
		t.Fatalf("queue holds %d, want %d", got, maxQueue)
	}
	if got := r.members["lobby"][bob].dropped; got != 10 {
		t.Errorf("counted %d dropped, want 10", got)
	}
	if first, got := poll(r, "lobby", bob, 1); first != 2 || got[0] != "m2" || got[1] != "n11" {
		t.Errorf("got %q, %q from %d, want m2, n11 from 2", got[0], got[1], first)
	}
	if got := r.members["lobby"][bob].dropped; got != 0 {
		t.Errorf("still counts %d dropped after reporting them", got)
	}
}

func TestPrune(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", alice, 0)
	poll(r, "lobby", bob, 0)
	r.members["lobby"][alice].lastSeen = time.Now().Add(-2 * time.Hour)
	r.prune(time.Now().Add(-time.Hour))
	if _, ok := r.members["lobby"][alice]; ok || len(r.members["lobby"]) != 1 {
		t.Fatalf("members after prune = %v, want only bob", r.members["lobby"])
	}
	r.prune(time.Now().Add(time.Hour))
	if len(r.members) != 0 {
		t.Fatal("an empty room should be deleted")
	}
}

// recorder is a replier that keeps what the relay sent.
type recorder struct{ sent [][]byte }

func (rec *recorder) SendReply(_ *icmpchat.EchoRequest, payload []byte) bool {
	rec.sent = append(rec.sent, payload)
	return true
}

// TestHandleSharedAddress is the case of two people behind one router: both
// clients have the same IP address and must still reach each other.
func TestHandleSharedAddress(t *testing.T) {
	r := newRooms(false)
	send := func(h icmpchat.RelayHeader, body []byte) [][]byte {
		rec := &recorder{}
		r.handle(rec, &icmpchat.EchoRequest{Src: net.IPv4(192, 0, 2, 7), Payload: h.Wrap(body)})
		return rec.sent
	}
	chat, err := icmpchat.Encode(&icmpchat.Message{Name: "alice", Text: "hi bob", ChunkCnt: 1}, "lobby", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := icmpchat.RelayHeader{Kind: icmpchat.RelayMessage, Client: alice, Seq: 41, Room: "lobby"}
	want := msg
	want.Kind = icmpchat.RelayNobody
	if got := send(msg, chat); len(got) != 1 || !slices.Equal(got[0], want.Wrap(nil)) {
		t.Fatalf("message to an empty room was answered with %q, want nobody", got)
	}

	// Bob joins: a hello no larger than the poll, then a poll with its session.
	poll := icmpchat.RelayHeader{Kind: icmpchat.RelayPoll, Client: bob, Room: "lobby"}
	got := send(poll, nil)
	if len(got) != 1 || len(got[0]) > len(poll.Wrap(nil)) {
		t.Fatalf("first poll was answered with %q, want one packet of its size", got)
	}
	hello, _, _ := icmpchat.ParseRelay(got[0])
	poll.Session = hello.Session
	if got := send(poll, nil); hello.Kind != icmpchat.RelayHello || len(got) != 0 {
		t.Fatalf("after %+v the second poll was answered with %q, want nothing yet", hello, got)
	}

	want.Kind = icmpchat.RelayAck
	if got := send(msg, chat); len(got) != 1 || !slices.Equal(got[0], want.Wrap(nil)) {
		t.Fatalf("message was answered with %q, want one ack", got)
	}
	want = poll
	want.Kind, want.Seq = icmpchat.RelayDeliver, 1
	if got := send(poll, nil); len(got) != 1 || !slices.Equal(got[0], want.Wrap(chat)) {
		t.Fatalf("poll was answered with %q, want the message", got)
	}
}

// TestHandleIgnores checks packets that must not be answered or join a room. The
// deliver and ack cases keep a relay from acting on its own output.
func TestHandleIgnores(t *testing.T) {
	chat, _ := icmpchat.Encode(&icmpchat.Message{Name: "a", Text: "b", ChunkCnt: 1}, "lobby", nil)
	for name, payload := range map[string][]byte{
		"ping":             []byte("abcdefghijklmnopqrstuvwabcdefghi"),
		"direct message":   chat,
		"version 1 client": []byte("ICHT\x01\x03\x05lobby"),
		"delivery":         icmpchat.RelayHeader{Kind: icmpchat.RelayDeliver, Client: bob, Seq: 1, Room: "lobby"}.Wrap(chat),
		"ack":              icmpchat.RelayHeader{Kind: icmpchat.RelayAck, Client: bob, Seq: 1, Room: "lobby"}.Wrap(nil),
	} {
		r, rec := newRooms(false), &recorder{}
		r.handle(rec, &icmpchat.EchoRequest{Src: net.IPv4(192, 0, 2, 7), Payload: payload})
		if len(rec.sent) != 0 || len(r.members) != 0 {
			t.Errorf("%s: sent %q, members %v; want it ignored", name, rec.sent, r.members)
		}
	}
}

// TestDetectLANIP should find at least one non-loopback address on a connected
// host, but never a loopback address.
func TestDetectLANIP(t *testing.T) {
	ip := detectLANIP()
	if ip == "" {
		t.Skip("no non-loopback IPv4 found (offline host?)")
	}
	if net.ParseIP(ip).IsLoopback() {
		t.Fatalf("detectLANIP returned loopback %q", ip)
	}
}
