package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"icmpchat/internal/icmpchat"
)

func main() {
	peer := flag.String("peer", "", "peer IP address (required for direct mode)")
	name := flag.String("name", "anon", "your display name")
	keyPass := flag.String("key", "", "passphrase for payload encryption; other local users can see it, so prefer --key-file")
	keyFile := flag.String("key-file", "", "file holding the passphrase for payload encryption")
	relay := flag.String("relay", "", "relay server IP; when set, messages are routed through it for one-to-many chat")
	room := flag.String("room", "lobby", "chat room to join when relaying")
	verbose := flag.Bool("verbose", false, "log poll keepalive activity to stderr (relay mode)")
	flag.Parse()

	if *peer == "" && *relay == "" {
		fmt.Fprintln(os.Stderr, "usage: icmpchat [--peer <ip> | --relay <ip>] [--name <nick>] [--room <name>] [--key-file <path> | --key <passphrase>]")
		os.Exit(2)
	}
	if *peer != "" && *relay != "" {
		fmt.Fprintln(os.Stderr, "icmpchat: --peer and --relay are mutually exclusive; pass only one")
		os.Exit(2)
	}

	// client is this client's membership of a relay room; nil in direct mode.
	var client *icmpchat.RelayClient
	if *relay != "" {
		var err error
		if client, err = icmpchat.NewRelayClient(*room); err != nil {
			fmt.Fprintf(os.Stderr, "icmpchat: --room: %v\n", err)
			os.Exit(2)
		}
	}

	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	passphrase, err := loadPassphrase(given["key"], given["key-file"], *keyPass, *keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "icmpchat: %v\n", err)
		os.Exit(2)
	}
	if given["key"] {
		fmt.Fprintln(os.Stderr, "warning: other users on this machine can see --key in the process list; use --key-file instead")
	}
	var key []byte
	if passphrase != "" {
		key = icmpchat.NewKey(passphrase)
	}

	sender, err := icmpchat.NewSender(sendTarget(*peer, *relay))
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot open sender socket: %v\n", err)
		os.Exit(1)
	}
	defer sender.Close()

	var listener *icmpchat.Listener
	if l, err := icmpchat.NewListener(*peer, *relay, client, key); err != nil {
		fmt.Fprintf(os.Stderr, "receiving needs root: run with sudo (could not open raw ICMP socket: %v)\n", err)
		fmt.Fprintln(os.Stderr, "running in send-only mode; enable receiving with sudo.")
	} else {
		listener = l
		defer listener.Close()
	}

	lines := make(chan string)
	go inputLoop(lines)

	// In relay mode, poll the relay every second. A poll is a keepalive that
	// joins the room and asks the relay for queued messages, which come back as
	// echo replies. This is how clients that cannot receive echo requests (such as
	// macOS) learn of queued messages. Without a listener nothing could receive
	// them, so a send-only client does not poll.
	if client != nil && listener != nil {
		go pollLoop(sender, client, *verbose)
	}
	if client != nil {
		fmt.Printf("icmpchat: chatting as %q via relay %s, room %q\n", *name, *relay, *room)
	} else {
		fmt.Printf("icmpchat: chatting as %q, peer %s\n", *name, *peer)
	}
	if key != nil {
		fmt.Println("payload encryption: on")
	} else {
		fmt.Println("payload encryption: off")
	}

	fmt.Print("> ")
	// The listener prints what it receives itself. Handing it to this goroutine
	// would stop it from reading during a long send.
	if listener != nil {
		go listenLoop(listener)
	}
	// Our own messages only come back to us when someone replays them, unless we
	// are chatting with this machine.
	ignoreOwn := listener != nil && (client != nil || !isLocalAddress(*peer))
	for line := range lines {
		msgID := icmpchat.RandID()
		if ignoreOwn {
			listener.IgnoreMessage(msgID)
		}
		sendLine(line, *name, msgID, key, sender, client)
	}
	fmt.Println()
}

// isLocalAddress reports whether ip is an address of this machine.
func isLocalAddress(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed.IsLoopback() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(parsed) {
			return true
		}
	}
	return false
}

// pollInterval is how often a relay client polls the relay. Each poll is a
// keepalive that joins the room and drains queued messages.
const pollInterval = time.Second

// pollLoop polls the relay every pollInterval, and at once when a full window
// arrived. It drives pull-based delivery: the relay queues messages for a member
// and hands them out as echo replies on the member's next poll, which is how
// clients that cannot receive echo requests (such as macOS) get their messages.
func pollLoop(sender *icmpchat.Sender, client *icmpchat.RelayClient, verbose bool) {
	// Poll immediately so the room joins without waiting for the first tick, then
	// keep polling to stay registered and drain queued messages. Poll health is
	// logged only under --verbose, matching the relay; a quiet default run does
	// not scroll the chat with a line every second.
	if !sender.SendPoll(client) {
		fmt.Fprintf(os.Stderr, "icmpchat: initial poll failed\n")
	} else if verbose {
		fmt.Fprintf(os.Stderr, "icmpchat: initial poll sent\n")
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	count := 0
	for {
		select {
		case <-ticker.C:
		case <-client.PollNow():
		}
		count++
		if !sender.SendPoll(client) {
			if verbose {
				fmt.Fprintf(os.Stderr, "icmpchat: poll #%d failed\n", count)
			}
		} else if verbose {
			fmt.Fprintf(os.Stderr, "icmpchat: poll #%d sent\n", count)
		}
	}
}

func inputLoop(lines chan<- string) {
	scanner := bufio.NewReader(os.Stdin)
	for {
		line, err := scanner.ReadString('\n')
		cleaned := trimLineEndings(line)
		if cleaned != "" {
			lines <- cleaned
		}
		if err != nil {
			close(lines)
			return
		}
	}
}

// listenLoop prints every message that arrives.
func listenLoop(l *icmpchat.Listener) {
	var lastNotice time.Time
	for {
		msgName, text, ok, err := l.ReadNext()
		if err != nil {
			var dropped icmpchat.DroppedError
			if errors.As(err, &dropped) && time.Since(lastNotice) > noticeInterval {
				lastNotice = time.Now()
				fmt.Printf("\n! %s\n> ", printable(dropped.Error()))
			}
			continue
		}
		if ok {
			printIncoming(msgName, text)
		}
	}
}

// noticeInterval is how often to mention dropped messages. A peer with a wrong
// clock would otherwise cause a notice for every message.
const noticeInterval = time.Minute

// printIncoming renders a received message on its own line above the prompt.
func printIncoming(name, text string) {
	ts := time.Now().Format("15:04:05")
	fmt.Printf("\n%s %s: %s\n> ", ts, printable(name), printable(text))
}

// printable escapes the characters in received text that could control the
// terminal or fake another line of chat: control characters (such as newline and
// ESC), and invisible ones such as text-direction overrides. Tabs stay, as do
// the joiners that emoji and some scripts need.
func printable(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if unicode.IsGraphic(r) || r == '\t' || r == '\u200c' || r == '\u200d' {
			sb.WriteRune(r)
			continue
		}
		q := strconv.QuoteRuneToASCII(r)
		sb.WriteString(q[1 : len(q)-1]) // without the quotes
	}
	return sb.String()
}

// loadPassphrase returns the passphrase from --key or --key-file, or "" when
// neither was given. A flag that was given but yields no passphrase is an error,
// so an unset shell variable cannot silently turn encryption off.
func loadPassphrase(keyGiven, fileGiven bool, key, keyFile string) (string, error) {
	switch {
	case keyGiven && fileGiven:
		return "", errors.New("--key and --key-file are mutually exclusive; pass only one")
	case keyGiven:
		if key == "" {
			return "", errors.New("--key must not be empty")
		}
		return key, nil
	case fileGiven:
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("cannot read --key-file: %w", err)
		}
		pass := trimLineEndings(string(b))
		if pass == "" {
			return "", fmt.Errorf("--key-file %q is empty", keyFile)
		}
		return pass, nil
	}
	return "", nil
}

// sendLine encodes and transmits one chat message, chunking long text, and
// reports for each chunk whether it was acknowledged: by the peer's kernel in
// direct mode, or by the relay when client is set.
func sendLine(line, name string, msgID uint64, key []byte, sender *icmpchat.Sender, client *icmpchat.RelayClient) {
	room, overhead := "", 0
	send := func(payload []byte) error {
		if !sender.Send(payload) {
			return errors.New("no reply")
		}
		return nil
	}
	if client != nil {
		send = func(payload []byte) error { return sender.SendRelay(client, payload) }
		room = client.Room
		overhead = icmpchat.RelayHeaderLen(room) // keeps each packet within the size limit
	}
	chunks, cnt, err := icmpchat.ChunkText(name, line, key, overhead)
	if err != nil {
		fmt.Println("✗ (message too long)")
		return
	}
	now := time.Now()
	for i, c := range chunks {
		m := &icmpchat.Message{
			Name:     name,
			Text:     string(c),
			MsgID:    msgID,
			Time:     now,
			ChunkIdx: uint8(i),
			ChunkCnt: cnt,
		}
		payload, err := icmpchat.Encode(m, room, key)
		if err != nil {
			fmt.Println("✗ (encode error)")
			return
		}
		if err := send(payload); err == nil {
			fmt.Println("✓")
		} else {
			// i chunks (0..i-1) were acknowledged before this one failed. For a
			// multi-chunk message that means the peer is left holding an
			// incomplete message, so say so rather than a bare "no reply".
			if notice := partialSendNotice(i, int(cnt)); notice != "" {
				fmt.Println(notice)
			} else {
				fmt.Printf("✗ (%v)\n", err)
			}
			return
		}
	}
}

// partialSendNotice returns the message shown when a multi-chunk send aborts
// after some chunks were already delivered. delivered is the number of chunks
// acknowledged before the failure; total is the message's chunk count. It
// returns "" for a single-chunk message or when nothing was delivered, so the
// caller falls back to the plain "no reply".
func partialSendNotice(delivered, total int) string {
	if total <= 1 || delivered <= 0 || delivered >= total {
		return ""
	}
	return fmt.Sprintf("✗ (partial send: %d of %d chunks delivered; peer may see an incomplete message)", delivered, total)
}

// sendTarget returns the destination IP for outgoing packets: the relay when
// relaying, otherwise the direct peer.
func sendTarget(peer, relay string) string {
	if relay != "" {
		return relay
	}
	return peer
}

func trimLineEndings(line string) string {
	for len(line) > 0 {
		last := line[len(line)-1]
		if last == '\n' || last == '\r' {
			line = line[:len(line)-1]
			continue
		}
		break
	}
	return line
}
