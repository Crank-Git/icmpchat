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

// poll runs one poll and returns the payloads as strings.
func poll(r *rooms, room string, client uint64, received uint32) (uint32, []string) {
	first, payloads, _ := r.poll(room, client, received)
	var out []string
	for _, p := range payloads {
		out = append(out, string(p))
	}
	return first, out
}

func post(r *rooms, room string, from uint64, n int) {
	for i := range n {
		r.post(room, from, fmt.Appendf(nil, "m%d", i+1))
	}
}

func TestPostReachesOtherMembers(t *testing.T) {
	r := newRooms(false)
	poll(r, "lobby", bob, 0)
	poll(r, "lobby", carol, 0)
	poll(r, "other", 4, 0)

	if n := r.post("lobby", alice, []byte("hi")); n != 2 {
		t.Fatalf("queued for %d members, want 2", n)
	}
	for client, room := range map[uint64]string{bob: "lobby", carol: "lobby"} {
		if first, got := poll(r, room, client, 0); first != 1 || !slices.Equal(got, []string{"hi"}) {
			t.Errorf("client %d got %q from %d, want hi as number 1", client, got, first)
		}
	}
	for client, room := range map[uint64]string{alice: "lobby", 4: "other"} {
		if _, got := poll(r, room, client, 0); len(got) != 0 {
			t.Errorf("client %d in %s got %q, want nothing", client, room, got)
		}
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
		{0, 2, []string{"m2"}},       // an old poll arriving late confirms nothing
		{9, 2, []string{"m2"}},       // nor does one for packets never sent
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
// deliveries the new relay knows nothing about, and a message may be queued
// before its first poll.
func TestPollContinuesNumbering(t *testing.T) {
	r := newRooms(false)
	r.post("lobby", bob, []byte("from bob"))
	r.post("lobby", alice, []byte("hi"))
	if first, got := poll(r, "lobby", bob, 57); first != 58 || !slices.Equal(got, []string{"hi"}) {
		t.Fatalf("got %q from %d, want hi as number 58", got, first)
	}
}

// TestFullQueueDropsOldestUnsent checks the cap: payloads already sent keep their
// numbers, the oldest unsent ones go, and the loss is reported once.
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
	first, payloads, dropped := r.poll("lobby", bob, 1)
	if dropped != 10 {
		t.Errorf("reported %d dropped, want 10", dropped)
	}
	if first != 2 || string(payloads[0]) != "m2" || string(payloads[1]) != "n11" {
		t.Errorf("got %q, %q from %d, want m2, n11 from 2", payloads[0], payloads[1], first)
	}
	if _, _, dropped = r.poll("lobby", bob, 1); dropped != 0 {
		t.Errorf("reported %d dropped again", dropped)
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
	send(icmpchat.RelayHeader{Kind: icmpchat.RelayPoll, Client: bob, Room: "lobby"}, nil)

	msg := icmpchat.RelayHeader{Kind: icmpchat.RelayMessage, Client: alice, Seq: 41, Room: "lobby"}
	want := msg
	want.Kind = icmpchat.RelayAck
	if got := send(msg, chat); len(got) != 1 || !slices.Equal(got[0], want.Wrap(nil)) {
		t.Fatalf("message was answered with %q, want one ack", got)
	}

	want = icmpchat.RelayHeader{Kind: icmpchat.RelayDeliver, Client: bob, Seq: 1, Room: "lobby"}
	got := send(icmpchat.RelayHeader{Kind: icmpchat.RelayPoll, Client: bob, Room: "lobby"}, nil)
	if len(got) != 1 || !slices.Equal(got[0], want.Wrap(chat)) {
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
