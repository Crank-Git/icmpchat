package icmpchat

import (
	"bytes"
	"strings"
	"testing"
)

func TestRelayHeaderRoundTrip(t *testing.T) {
	chat, err := Encode(&Message{Name: "bob", Text: "relayed", MsgID: 9, ChunkCnt: 1}, "room-42", nil)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	for kind, body := range map[RelayKind][]byte{RelayMessage: chat, RelayPoll: nil, RelayDeliver: chat, RelayAck: nil, RelayNobody: nil, RelayHello: nil} {
		for _, room := range []string{"x", "room-42", strings.Repeat("r", 255)} {
			h := RelayHeader{Kind: kind, Client: 0x1122334455667788, Session: 0x99aabbccddeeff00, Seq: 0xaabbccdd, Room: room}
			wire := h.Wrap(body)
			if len(wire) != RelayHeaderLen(room)+len(body) {
				t.Fatalf("wire length = %d, want %d", len(wire), RelayHeaderLen(room)+len(body))
			}
			got, gotBody, ok := ParseRelay(wire)
			if !ok || got != h || !bytes.Equal(gotBody, body) {
				t.Fatalf("ParseRelay = (%+v, %q, %v), want %+v", got, gotBody, ok, h)
			}
		}
	}
}

func TestParseRelayRejects(t *testing.T) {
	chat, _ := Encode(&Message{Name: "a", Text: "b", ChunkCnt: 1}, "r", nil)
	h := RelayHeader{Kind: RelayMessage, Client: 1, Seq: 1, Room: "r"}
	with := func(i int, b byte) []byte {
		w := h.Wrap(chat)
		w[i] = b
		return w
	}
	poll, empty := h, h
	poll.Kind = RelayPoll
	empty.Room = ""
	for name, wire := range map[string][]byte{
		"empty":                 nil,
		"plain chat message":    chat,
		"header cut short":      h.Wrap(chat)[:relayHeaderBase-1],
		"room cut short":        h.Wrap(chat)[:relayHeaderBase],
		"old version":           with(4, 1),
		"unknown kind":          with(5, 9),
		"empty room":            empty.Wrap(chat),
		"message without chat":  h.Wrap(nil),
		"message, foreign body": h.Wrap([]byte("not a chat payload")),
		"poll with a body":      poll.Wrap(chat),
	} {
		if got, _, ok := ParseRelay(wire); ok {
			t.Errorf("%s parsed as %+v", name, got)
		}
	}
}

func TestNewRelayClient(t *testing.T) {
	for _, room := range []string{"", strings.Repeat("r", 256)} {
		if _, err := NewRelayClient(room); err == nil {
			t.Errorf("a %d-byte room was accepted", len(room))
		}
	}
	a, err := NewRelayClient("r")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewRelayClient("r")
	if a.ID == b.ID {
		t.Error("two clients got the same ID")
	}
}
