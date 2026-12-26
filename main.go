package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"icmpchat/internal/icmpchat"
)

// incomingMsg is a fully reassembled chat message from the listener goroutine.
type incomingMsg struct {
	Name string
	Text string
}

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

	if *relay != "" && *room == "" {
		fmt.Fprintln(os.Stderr, "icmpchat: --room must not be empty")
		os.Exit(2)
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

	// overhead is the relay routing header added in front of each chunk when
	// relaying, so chunking keeps the total ICMP payload within the limit.
	overhead := 0
	relayRoom := *room
	if *relay != "" {
		overhead = icmpchat.RelayHeaderLen(relayRoom)
	}

	sender, err := icmpchat.NewSender(sendTarget(*peer, *relay))
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot open sender socket: %v\n", err)
		os.Exit(1)
	}
	defer sender.Close()

	var listener *icmpchat.Listener
	if l, err := icmpchat.NewListener(*peer, *relay, key); err != nil {
		fmt.Fprintf(os.Stderr, "receiving needs root: run with sudo (could not open raw ICMP socket: %v)\n", err)
		fmt.Fprintln(os.Stderr, "running in send-only mode; enable receiving with sudo.")
	} else {
		listener = l
		defer listener.Close()
	}

	incoming := make(chan incomingMsg)
	lines := make(chan string)

	if listener != nil {
		go listenLoop(listener, incoming)
	}
	go inputLoop(lines)

	// In relay mode, poll the relay every second. A poll is a keepalive that
	// joins the room and asks the relay to drain any messages queued since the
	// last poll as an echo reply. This is how clients that cannot receive echo
	// requests (such as macOS) learn of queued messages.
	if *relay != "" {
		pollPayload, err := icmpchat.BuildPollHeader(relayRoom)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot build poll header: %v\n", err)
			os.Exit(1)
		}
		go pollLoop(sender, pollPayload, *verbose)
	}
	if *relay != "" {
		fmt.Printf("icmpchat: chatting as %q via relay %s, room %q\n", *name, *relay, relayRoom)
	} else {
		fmt.Printf("icmpchat: chatting as %q, peer %s\n", *name, *peer)
	}
	if key != nil {
		fmt.Println("payload encryption: on")
	} else {
		fmt.Println("payload encryption: off")
	}

	fmt.Print("> ")
	for {
		select {
		case msg, ok := <-incoming:
			if !ok {
				continue
			}
			printIncoming(msg)
		case line, ok := <-lines:
			if !ok {
				fmt.Println()
				return
			}
			if line == "" {
				fmt.Print("> ")
				continue
			}
			sendLine(line, *name, key, sender, *relay, relayRoom, overhead)
		}
	}
}

// pollInterval is how often a relay client polls the relay. Each poll is a
// keepalive that joins the room and drains queued messages.
const pollInterval = time.Second

// pollLoop sends a keepalive poll to the relay every pollInterval. It drives
// pull-based delivery: the relay queues messages for a member and hands them
// out as echo replies on the member's next poll, which is how clients that
// cannot receive echo requests (such as macOS) get their messages.
func pollLoop(sender *icmpchat.Sender, pollPayload []byte, verbose bool) {
	// Poll immediately so the room joins without waiting for the first tick, then
	// keep polling to stay registered and drain queued messages. Poll health is
	// logged only under --verbose, matching the relay; a quiet default run does
	// not scroll the chat with a line every second.
	if !sender.SendPoll(pollPayload) {
		fmt.Fprintf(os.Stderr, "icmpchat: initial poll failed\n")
	} else if verbose {
		fmt.Fprintf(os.Stderr, "icmpchat: initial poll sent\n")
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	count := 0
	for range ticker.C {
		count++
		if !sender.SendPoll(pollPayload) {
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

func listenLoop(l *icmpchat.Listener, incoming chan<- incomingMsg) {
	for {
		msgName, text, ok, err := l.ReadNext()
		if err != nil {
			continue
		}
		if ok {
			incoming <- incomingMsg{Name: msgName, Text: text}
		}
	}
}

// printIncoming renders a received message on its own line above the prompt.
func printIncoming(msg incomingMsg) {
	ts := time.Now().Format("15:04:05")
	fmt.Printf("\n%s %s: %s\n", ts, printable(msg.Name), printable(msg.Text))
	fmt.Print("> ")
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
// reports delivery per transmitted chunk. When relay is set, each chunk is
// wrapped in a visible relay routing header for the given room.
func sendLine(line, name string, key []byte, sender *icmpchat.Sender, relay, room string, overhead int) {
	chunks, cnt, err := icmpchat.ChunkText(name, line, key, overhead)
	if err != nil {
		fmt.Println("✗ (message too long)")
		return
	}
	msgID := icmpchat.RandMsgID()
	for i, c := range chunks {
		m := &icmpchat.Message{
			Name:     name,
			Text:     string(c),
			MsgID:    msgID,
			ChunkIdx: uint8(i),
			ChunkCnt: cnt,
		}
		chatPayload, err := icmpchat.Encode(m, key)
		if err != nil {
			fmt.Println("✗ (encode error)")
			return
		}
		var payload []byte
		if relay != "" {
			header, err := icmpchat.BuildRelayHeader(room)
			if err != nil {
				fmt.Printf("✗ (relay header: %v)\n", err)
				return
			}
			payload = make([]byte, 0, len(header)+len(chatPayload))
			payload = append(payload, header...)
			payload = append(payload, chatPayload...)
		} else {
			payload = chatPayload
		}
		if sender.Send(payload) {
			fmt.Println("✓")
		} else {
			// i chunks (0..i-1) were acknowledged before this one failed. For a
			// multi-chunk message that means the peer is left holding an
			// incomplete message, so say so rather than a bare "no reply".
			if notice := partialSendNotice(i, int(cnt)); notice != "" {
				fmt.Println(notice)
			} else {
				fmt.Println("✗ (no reply)")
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
