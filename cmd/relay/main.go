// Command relay runs an ICMP chat relay: a one-to-many server that forwards
// messages between clients sharing a chat room. Clients that cannot reach each
// other directly (firewalls, NAT, or simply to chat in a group) send to the
// relay with --relay; the relay delivers each message to every other member of
// the room.
//
// The relay must run on Linux: other kernels answer echo requests themselves and
// never pass them to a program. It needs a raw ICMP socket, so run it with sudo:
//
//	sudo relay --addr 192.0.2.1
//
// Clients then run:
//
//	icmpchat --relay 192.0.2.1 --name alice
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"icmpchat/internal/icmpchat"
)

func main() {
	addr := flag.String("addr", "", "relay LAN IP clients should pass to --relay (best-effort detected if empty)")
	ttl := flag.Duration("ttl", 60*time.Second, "drop members inactive for longer than this")
	pruneEvery := flag.Duration("prune-every", 30*time.Second, "how often to drop inactive members")
	verbose := flag.Bool("verbose", false, "log forwarded messages and poll drains to stderr")
	flag.Parse()

	if runtime.GOOS != "linux" {
		fmt.Fprintf(os.Stderr, "relay: must run on Linux; the %s kernel answers clients' packets itself, so the relay would never see them\n", runtime.GOOS)
		os.Exit(1)
	}

	l, err := icmpchat.NewListener("", "", nil, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay needs root: run with sudo (could not open raw ICMP socket: %v)\n", err)
		os.Exit(1)
	}
	defer l.Close()

	myAddr := *addr
	if myAddr == "" {
		myAddr = detectLANIP()
	}
	if myAddr == "" {
		fmt.Fprintln(os.Stderr, "relay: could not detect a LAN IP; pass --addr <your-lan-ip> so clients know where to send")
	} else {
		fmt.Printf("icmpchat relay listening on %s\n", myAddr)
		fmt.Printf("clients: icmpchat --relay %s --name <nick>\n", myAddr)
	}

	r := newRooms(*verbose)
	go r.pruneLoop(*ttl, *pruneEvery)

	for {
		req, err := l.ReadEchoRequest()
		if err != nil || req == nil {
			continue
		}
		r.handle(l, req)
	}
}

// maxQueue caps how many chat payloads are held for a member. It fits the
// longest possible message, which is 255 chunks.
const maxQueue = 256

// member is one client in a room. Its queue holds the payloads it has not
// confirmed yet, oldest first. The first sent of them have been sent before.
type member struct {
	lastSeen time.Time
	queue    [][]byte
	sent     int
	next     uint32 // delivery number of queue[0]
	polled   bool   // next is known, which takes a first poll
	dropped  int    // payloads dropped since the last poll because the queue was full
}

// rooms tracks which clients belong to each chat room and what is queued for
// them. Clients are known by the random ID they send, since several can share an
// IP address.
type rooms struct {
	verbose bool

	mu      sync.Mutex
	members map[string]map[uint64]*member // room -> client ID

	lastOldClient time.Time // when a version 1 client was last logged
}

func newRooms(verbose bool) *rooms {
	return &rooms{verbose: verbose, members: map[string]map[uint64]*member{}}
}

// replier answers an echo request; it is an *icmpchat.Listener outside tests.
type replier interface {
	SendReply(req *icmpchat.EchoRequest, payload []byte) bool
}

// handle processes one echo request. A message is queued for every other member
// and acknowledged. A poll is answered with the next queued messages, which is
// how clients that cannot receive echo requests (such as macOS) get them.
func (r *rooms) handle(l replier, req *icmpchat.EchoRequest) {
	h, chatPayload, ok := icmpchat.ParseRelay(req.Payload)
	if !ok {
		if icmpchat.IsOldVersion(req.Payload) && time.Since(r.lastOldClient) > time.Minute {
			r.lastOldClient = time.Now()
			fmt.Fprintf(os.Stderr, "relay: ignoring %s, which runs an older icmpchat and needs to upgrade\n", req.Src)
		}
		return
	}
	reply := icmpchat.RelayHeader{Client: h.Client, Seq: h.Seq, Room: h.Room}
	switch h.Kind {
	case icmpchat.RelayMessage:
		n := r.post(h.Room, h.Client, chatPayload)
		r.logf("room %q: message from %s queued for %d member(s)", h.Room, req.Src, n)
		reply.Kind = icmpchat.RelayAck
		if !l.SendReply(req, reply.Wrap(nil)) {
			r.logf("room %q: ack to %s failed", h.Room, req.Src)
		}
	case icmpchat.RelayPoll:
		first, payloads, dropped := r.poll(h.Room, h.Client, h.Seq)
		if dropped > 0 {
			fmt.Fprintf(os.Stderr, "relay: room %q: dropped %d packet(s) for %s, whose queue was full\n", h.Room, dropped, req.Src)
		}
		if len(payloads) > 0 {
			r.logf("room %q: sending %d packet(s) to %s", h.Room, len(payloads), req.Src)
		}
		reply.Kind = icmpchat.RelayDeliver
		for i, p := range payloads {
			reply.Seq = first + uint32(i)
			if !l.SendReply(req, reply.Wrap(p)) {
				r.logf("room %q: delivery to %s failed", h.Room, req.Src)
			}
		}
	}
}

func (r *rooms) logf(format string, args ...any) {
	if r.verbose {
		fmt.Fprintf(os.Stderr, "relay: "+format+"\n", args...)
	}
}

// touch returns the member, adding it to the room if needed, and marks it as
// active. The caller holds r.mu.
func (r *rooms) touch(room string, client uint64) *member {
	if r.members[room] == nil {
		r.members[room] = map[uint64]*member{}
	}
	m := r.members[room][client]
	if m == nil {
		m = &member{}
		r.members[room][client] = m
	}
	m.lastSeen = time.Now()
	return m
}

// post queues a chat payload for every member of the room except the client that
// sent it, and returns how many there are. A full queue drops its oldest payload
// that was not sent yet; one that was sent has a number the client waits for.
func (r *rooms) post(room string, from uint64, chatPayload []byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.touch(room, from)
	for id, m := range r.members[room] {
		if id == from {
			continue
		}
		if len(m.queue) >= maxQueue {
			m.queue = slices.Delete(m.queue, m.sent, m.sent+1)
			m.dropped++
		}
		m.queue = append(m.queue, chatPayload)
	}
	return len(r.members[room]) - 1
}

// poll forgets the payloads the client has confirmed, up to number received, and
// returns the next ones to send with the number of the first. It also returns
// how many were dropped since the last poll.
//
// Unconfirmed payloads are sent again. A poll that confirms nothing new gets
// only one, so that forged polls cannot make the relay flood someone else.
func (r *rooms) poll(room string, client uint64, received uint32) (first uint32, payloads [][]byte, dropped int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.touch(room, client)
	if !m.polled {
		// Continue the client's numbering, in case the relay restarted.
		m.polled = true
		m.next = received + 1
	}
	window := icmpchat.RelayWindow
	if confirmed := received + 1 - m.next; confirmed > 0 && confirmed <= uint32(m.sent) {
		m.queue = slices.Delete(m.queue, 0, int(confirmed))
		m.sent -= int(confirmed)
		m.next = received + 1
	} else if m.sent > 0 {
		window = 1
	}
	n := min(window, len(m.queue))
	m.sent = max(m.sent, n)
	dropped, m.dropped = m.dropped, 0
	return m.next, slices.Clone(m.queue[:n]), dropped
}

// prune drops members that were last active before the deadline, with their
// queues, and rooms left empty.
func (r *rooms) prune(deadline time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for room, members := range r.members {
		for id, m := range members {
			if m.lastSeen.Before(deadline) {
				delete(members, id)
			}
		}
		if len(members) == 0 {
			delete(r.members, room)
		}
	}
}

func (r *rooms) pruneLoop(ttl, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for range ticker.C {
		r.prune(time.Now().Add(-ttl))
	}
}

// detectLANIP returns the first non-loopback IPv4 address on the host. It is a
// best-effort default; --addr should be set for reliability.
func detectLANIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ""
}
