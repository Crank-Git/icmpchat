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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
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

const (
	// maxQueue caps how many chat payloads are held for a member. It fits the
	// longest possible message, which is 255 chunks.
	maxQueue = 256

	// maxPerAddr caps how many members one IP address can have, so that a single
	// host cannot use up the relay's memory.
	maxPerAddr = 64
)

// member is one client in a room. Its queue holds the payloads it has not
// confirmed yet, oldest first. The first sent of them have been sent before.
type member struct {
	addr     string
	lastSeen time.Time
	queue    [][]byte
	sent     int
	next     uint32 // delivery number of queue[0]
	dropped  int    // payloads dropped since the last poll because the queue was full
}

// rooms tracks which clients belong to each chat room and what is queued for
// them. Clients are known by the random ID they send, since several can share an
// IP address.
type rooms struct {
	verbose bool
	secret  []byte // for session

	mu      sync.Mutex
	members map[string]map[uint64]*member // room -> client ID

	lastWarning time.Time // see warnf
}

func newRooms(verbose bool) *rooms {
	secret := make([]byte, 32)
	rand.Read(secret) // never fails
	return &rooms{verbose: verbose, secret: secret, members: map[string]map[uint64]*member{}}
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
		if icmpchat.IsOldVersion(req.Payload) {
			r.warnf("ignoring %s, which runs an older icmpchat and needs to upgrade", req.Src)
		}
		return
	}
	switch h.Kind {
	case icmpchat.RelayMessage:
		n := r.post(h.Room, h.Client, chatPayload)
		r.logf("room %q: message from %s queued for %d member(s)", h.Room, req.Src, n)
		h.Kind = icmpchat.RelayAck
		if n == 0 {
			h.Kind = icmpchat.RelayNobody
		}
		if !l.SendReply(req, h.Wrap(nil)) {
			r.logf("room %q: answer to %s failed", h.Room, req.Src)
		}
	case icmpchat.RelayPoll:
		reply, payloads := r.poll(req.Src.String(), h)
		if reply.Kind == icmpchat.RelayHello {
			r.logf("room %q: hello to %s", h.Room, req.Src)
			l.SendReply(req, reply.Wrap(nil))
			return
		}
		if len(payloads) > 0 {
			r.logf("room %q: sending %d packet(s) to %s", h.Room, len(payloads), req.Src)
		}
		for _, p := range payloads {
			if !l.SendReply(req, reply.Wrap(p)) {
				r.logf("room %q: delivery to %s failed", h.Room, req.Src)
			}
			reply.Seq++
		}
	}
}

func (r *rooms) logf(format string, args ...any) {
	if r.verbose {
		fmt.Fprintf(os.Stderr, "relay: "+format+"\n", args...)
	}
}

// warnf logs a problem that any packet can cause, at most once a minute. Only
// the receive loop calls it.
func (r *rooms) warnf(format string, args ...any) {
	if time.Since(r.lastWarning) > time.Minute {
		r.lastWarning = time.Now()
		fmt.Fprintf(os.Stderr, "relay: "+format+"\n", args...)
	}
}

// session returns the value a client at addr must send in its polls. The relay
// sends it to addr in a hello, so a client that knows it receives what is sent
// there. Nothing needs to be stored for clients that have not shown that.
func (r *rooms) session(addr, room string, client uint64) uint64 {
	mac := hmac.New(sha256.New, r.secret)
	fmt.Fprintf(mac, "%s %d %s", addr, client, room)
	return binary.BigEndian.Uint64(mac.Sum(nil))
}

// post queues a chat payload for every member of the room except the client that
// sent it, and returns how many there are. A full queue drops its oldest payload
// that was not sent yet; one that was sent has a number the client waits for.
func (r *rooms) post(room string, from uint64, chatPayload []byte) (queued int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, m := range r.members[room] {
		if id == from {
			continue
		}
		if len(m.queue) >= maxQueue {
			m.queue = slices.Delete(m.queue, m.sent, m.sent+1)
			m.dropped++
		}
		m.queue = append(m.queue, chatPayload)
		queued++
	}
	return queued
}

// poll handles a poll from a client at addr. It returns either a hello, or the
// next payloads to deliver with the header for the first of them.
//
// A poll confirms the payloads up to h.Seq, which are forgotten. Unconfirmed ones
// are sent again. If it confirms nothing new, only one is, since the others may
// still be on their way.
func (r *rooms) poll(addr string, h icmpchat.RelayHeader) (reply icmpchat.RelayHeader, payloads [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reply = h
	reply.Kind = icmpchat.RelayHello
	reply.Session = r.session(addr, h.Room, h.Client)
	m := r.members[h.Room][h.Client]
	if h.Session != reply.Session {
		// A new client, one whose address changed, a restarted relay, or a poll
		// with a forged source. The hello is no larger than the poll, so forged
		// polls cannot be used to flood someone.
		if m != nil {
			reply.Seq = m.next - 1
		}
		return reply, nil
	}
	if (m == nil || m.addr != addr) && r.countAt(addr) >= maxPerAddr {
		r.warnf("refusing a client at %s, which already has %d", addr, maxPerAddr)
		reply.Kind = icmpchat.RelayDeliver
		return reply, nil
	}
	if m == nil {
		// Continue the client's numbering, in case it was here before.
		m = &member{next: h.Seq + 1}
		if r.members[h.Room] == nil {
			r.members[h.Room] = map[uint64]*member{}
		}
		r.members[h.Room][h.Client] = m
	}
	m.addr, m.lastSeen = addr, time.Now()

	confirmed := h.Seq + 1 - m.next
	if confirmed > uint32(m.sent) {
		// Out of step: an old poll that arrived late, or a forged one before it.
		reply.Seq = m.next - 1
		return reply, nil
	}
	window := icmpchat.RelayWindow
	if confirmed == 0 && m.sent > 0 {
		window = 1
	}
	m.queue = slices.Delete(m.queue, 0, int(confirmed))
	m.sent -= int(confirmed)
	m.next += confirmed
	m.logDropped(h.Room)
	n := min(window, len(m.queue))
	m.sent = max(m.sent, n)
	reply.Kind, reply.Seq = icmpchat.RelayDeliver, m.next
	return reply, slices.Clone(m.queue[:n])
}

// logDropped reports the payloads dropped since the last call, if any.
func (m *member) logDropped(room string) {
	if m.dropped > 0 {
		fmt.Fprintf(os.Stderr, "relay: room %q: dropped %d packet(s) for %s, whose queue was full\n", room, m.dropped, m.addr)
		m.dropped = 0
	}
}

// countAt returns how many members addr has. The caller holds r.mu.
func (r *rooms) countAt(addr string) (n int) {
	for _, members := range r.members {
		for _, m := range members {
			if m.addr == addr {
				n++
			}
		}
	}
	return n
}

// prune drops members that were last active before the deadline, with their
// queues, and rooms left empty.
func (r *rooms) prune(deadline time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for room, members := range r.members {
		for id, m := range members {
			if m.lastSeen.Before(deadline) {
				m.logDropped(room)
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
