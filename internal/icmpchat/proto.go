package icmpchat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Chat payload (ICMP Echo payload, big-endian):
//
//	magic[4]="ICHT" ver[1] flags[1] msgid[8] time[8] chunkIdx[1] chunkCnt[1] nameLen[1] name text
//
// With a key, bytes after the 5-byte header (magic+ver) are AEAD-sealed and a
// 12-byte nonce is prepended; the visible header lets the listener filter
// without a key. The seal also covers the header and the room name, so a
// message cannot be moved to another room.

const (
	magicStr      = "ICHT"
	relayMagicStr = "ICHR"
	protoVer      = 2
	maxPayload    = 1000
	nonceLen      = 12
	aeadOverhead  = 16 // GCM authentication tag
	headerLen     = 5  // magic(4) + ver(1)
	fullHeaderLen = 25 // magic+ver+flags+msgid+time+chunkIdx+chunkCnt+nameLen

	// MaxClockSkew is how far the time sealed into a message may be from the
	// receiver's clock. It bounds how long a recorded message can be replayed.
	MaxClockSkew = 5 * time.Minute

	// seenTTL is how long a completed message is remembered. A message may be
	// dated up to MaxClockSkew ahead and stays acceptable for MaxClockSkew after
	// that date.
	seenTTL = 2 * MaxClockSkew

	// keyIterations is the PBKDF2 work factor. The salt is fixed because the two
	// sides have no way to agree on one, so it only separates icmpchat from other
	// programs; the iterations are what slow down guessing.
	keyIterations = 600_000
	keySalt       = "icmpchat protocol v2 passphrase"
)

var (
	magic          = []byte(magicStr)
	errBadMagic    = errors.New("icmpchat: bad magic")
	errBadVer      = errors.New("icmpchat: unsupported protocol version")
	errShort       = errors.New("icmpchat: packet too short")
	errNameTooLong = errors.New("icmpchat: name too long (max 255 bytes)")
)

// IsOldVersion reports whether payload was sent by a client that speaks protocol
// version 1, which this version ignores.
func IsOldVersion(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte(magicStr+"\x01"))
}

// Message is one chunk of a chat message.
type Message struct {
	Name     string
	Text     string
	MsgID    uint64
	Time     time.Time // when the message was sent, to the second
	Flags    uint8
	ChunkIdx uint8
	ChunkCnt uint8
}

// RandID returns a random id for a message, shared by all of its chunks, or for
// a relay client.
func RandID() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(b[:])
}

// NewKey derives a 32-byte key from a passphrase with PBKDF2-HMAC-SHA256.
func NewKey(passphrase string) []byte {
	key, err := pbkdf2.Key(sha256.New, passphrase, []byte(keySalt), keyIterations, 32)
	if err != nil {
		panic("icmpchat: deriving key: " + err.Error())
	}
	return key
}

func newAEAD(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("icmpchat: invalid AEAD key length: " + err.Error())
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("icmpchat: failed to create GCM: " + err.Error())
	}
	return aead
}

// sealedContext is the data a seal covers without hiding it. room is empty in
// direct mode, which no relay room can be.
func sealedContext(header []byte, room string) []byte {
	return append(append([]byte{}, header[:headerLen]...), room...)
}

// Encode serializes a message into an on-wire ICMP payload. With a key the
// payload after the 5-byte header is sealed with AES-256-GCM and a random
// nonce is prepended; the visible header stays unencrypted so listeners and
// relays can route without the key. room is the relay room, or "" in direct
// mode.
func Encode(m *Message, room string, key []byte) ([]byte, error) {
	if len(m.Name) > 255 {
		return nil, errNameTooLong
	}
	buf := make([]byte, fullHeaderLen+len(m.Name)+len(m.Text))
	copy(buf[0:4], magic)
	buf[4] = protoVer
	buf[5] = m.Flags
	binary.BigEndian.PutUint64(buf[6:14], m.MsgID)
	binary.BigEndian.PutUint64(buf[14:22], uint64(m.Time.Unix()))
	buf[22] = m.ChunkIdx
	buf[23] = m.ChunkCnt
	buf[24] = uint8(len(m.Name))
	copy(buf[fullHeaderLen:], m.Name)
	copy(buf[fullHeaderLen+len(m.Name):], m.Text)

	if key == nil {
		return buf, nil
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := newAEAD(key).Seal(nil, nonce, buf[headerLen:], sealedContext(buf, room))
	out := make([]byte, 0, nonceLen+len(sealed))
	out = append(out, buf[:headerLen]...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// decode parses an ICMP payload into a Message, dropping packets silently on
// any error (bad magic, truncation, auth failure).
func decode(payload []byte, room string, key []byte) (*Message, error) {
	if len(payload) < headerLen {
		return nil, errShort
	}
	if !bytes.Equal(payload[0:4], magic) {
		return nil, errBadMagic
	}
	if payload[4] != protoVer {
		return nil, errBadVer
	}

	var plaintext []byte
	if key != nil {
		if len(payload) < headerLen+nonceLen+aeadOverhead {
			return nil, errShort
		}
		nonce := payload[headerLen : headerLen+nonceLen]
		ciphertext := payload[headerLen+nonceLen:]
		var err error
		plaintext, err = newAEAD(key).Open(nil, nonce, ciphertext, sealedContext(payload, room))
		if err != nil {
			return nil, err
		}
	} else {
		plaintext = payload[headerLen:]
	}

	const fixedLen = fullHeaderLen - headerLen // flags+msgid+time+chunkIdx+chunkCnt+nameLen
	if len(plaintext) < fixedLen {
		return nil, errShort
	}
	m := &Message{}
	m.Flags = plaintext[0]
	m.MsgID = binary.BigEndian.Uint64(plaintext[1:9])
	m.Time = time.Unix(int64(binary.BigEndian.Uint64(plaintext[9:17])), 0)
	m.ChunkIdx = plaintext[17]
	m.ChunkCnt = plaintext[18]
	nameLen := int(plaintext[19])
	if len(plaintext) < fixedLen+nameLen {
		return nil, errShort
	}
	m.Name = string(plaintext[fixedLen : fixedLen+nameLen])
	m.Text = string(plaintext[fixedLen+nameLen:])
	if m.ChunkIdx >= m.ChunkCnt {
		return nil, errShort
	}
	return m, nil
}

// chunkText splits text into chunks that each fit within maxPayload bytes once
// encoded. The name is carried in every chunk, so it is subtracted from the
// per-chunk budget.
// ChunkText splits text into chunks that each fit within maxPayload bytes once
// encoded, accounting for framing overhead added on top of each chunk (such as
// a relay routing header). The name is carried in every chunk, so it is
// subtracted from the per-chunk budget.
func ChunkText(name, text string, key []byte, overhead int) ([][]byte, uint8, error) {
	extra := 0
	if key != nil {
		extra = nonceLen + aeadOverhead
	}
	// Account for any framing (such as a relay routing header) added on top of
	// each chunk so the total ICMP payload never exceeds maxPayload.
	capacity := maxPayload - fullHeaderLen - len(name) - extra - overhead
	if capacity < 1 {
		capacity = 1
	}
	var chunks [][]byte
	for i := 0; i < len(text); i += capacity {
		end := i + capacity
		if end > len(text) {
			end = len(text)
		}
		chunks = append(chunks, []byte(text[i:end]))
	}
	if len(chunks) == 0 {
		chunks = [][]byte{{}}
	}
	if len(chunks) > 255 {
		return nil, 0, fmt.Errorf("icmpchat: message too large to chunk (%d chunks)", len(chunks))
	}
	return chunks, uint8(len(chunks)), nil
}

// fragmentTTL bounds how long an incomplete message is held. ICMP is lossy, so
// a dropped chunk would otherwise pin a fragment in the map forever; after this
// idle span the partial message is evicted rather than leaked.
const fragmentTTL = 30 * time.Second

// reassembler collects message chunks keyed by MsgID. It remembers completed
// messages for seenTTL and ignores their chunks from then on, so a retransmitted
// or replayed message is shown once.
type reassembler struct {
	mu    sync.Mutex // markSeen is called from the sending goroutine
	frags map[uint64]*fragment
	ttl   time.Duration
	now   func() time.Time // injectable clock; defaults to time.Now

	seen      map[uint64]bool
	seenOrder []seenMessage // oldest first
}

type seenMessage struct {
	id uint64
	at time.Time
}

type fragment struct {
	chunkCnt uint8
	name     string
	chunks   map[uint8]string
	updated  time.Time // last time a chunk for this message arrived
}

func newReassembler() *reassembler {
	return &reassembler{frags: map[uint64]*fragment{}, ttl: fragmentTTL, now: time.Now, seen: map[uint64]bool{}}
}

// markSeen makes the reassembler ignore the message with this id.
func (rs *reassembler) markSeen(id uint64) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.remember(id)
}

// remember records a message and forgets those too old to be replayed. The
// caller holds rs.mu.
func (rs *reassembler) remember(id uint64) {
	now := rs.now()
	for len(rs.seenOrder) > 0 && now.Sub(rs.seenOrder[0].at) > seenTTL {
		delete(rs.seen, rs.seenOrder[0].id)
		rs.seenOrder = rs.seenOrder[1:]
	}
	rs.seen[id] = true
	rs.seenOrder = append(rs.seenOrder, seenMessage{id, now})
}

// evictStale drops incomplete fragments that have not received a chunk within
// the TTL, so a lost chunk cannot pin memory for the life of the process.
func (rs *reassembler) evictStale(now time.Time) {
	for id, f := range rs.frags {
		if now.Sub(f.updated) > rs.ttl {
			delete(rs.frags, id)
		}
	}
}

// Add records one chunk and returns (text, complete); complete is true only
// when the final chunk of a message has arrived.
func (rs *reassembler) Add(m *Message) (string, bool) {
	if m.ChunkCnt == 0 {
		return "", false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	now := rs.now()
	rs.evictStale(now)
	if rs.seen[m.MsgID] {
		return "", false
	}
	f := rs.frags[m.MsgID]
	if f == nil {
		f = &fragment{chunkCnt: m.ChunkCnt, name: m.Name, chunks: map[uint8]string{}}
		rs.frags[m.MsgID] = f
	}
	if f.chunkCnt != m.ChunkCnt {
		// A different stream reused this MsgID; drop the mismatch.
		return "", false
	}
	f.name = m.Name
	f.updated = now
	f.chunks[m.ChunkIdx] = m.Text
	if len(f.chunks) != int(f.chunkCnt) {
		return "", false
	}
	var sb strings.Builder
	for i := 0; i < int(f.chunkCnt); i++ {
		sb.WriteString(f.chunks[uint8(i)])
	}
	delete(rs.frags, m.MsgID)
	rs.remember(m.MsgID)
	return sb.String(), true
}
