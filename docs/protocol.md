# Protocol

How icmpchat moves a message: the sender, the listener, the wire format, encryption, and the relay. This is protocol version 2. It does not work with version 1, which icmpchat v1.0.0 and v1.1.0 speak: upgrade the relay and every client together. The [README](../README.md) covers install and usage.

## Sender (unprivileged)

Sends over a `SOCK_DGRAM` ICMP socket (`"udp4"`). The kernel rewrites the ICMP
identifier, so routing relies on the payload, never on the ID. After sending, the
sender waits up to 2 s for an acknowledgment, retries once, and prints `✓` or `✗`:

- **Direct mode:** the echo reply from the peer's kernel, matched by payload
  bytes, not ID. The auto-reply doubles as a free acknowledgment. It means the
  packet reached the peer's host, not that icmpchat is running there.
- **Relay mode:** the relay's own [ack](#relay). The kernel of the relay's host
  replies too, but the sender ignores that, since it says nothing about the relay.

## Listener (root)

Listens on a raw IPv4 ICMP socket (`"ip4:icmp"`) and filters echo requests
(type 8) whose payload starts with the 4-byte magic `ICHT` and whose source is
the peer. The IP header (delivered first on both macOS and Linux) is stripped
using the IHL field. This works on Linux only: the macOS kernel answers echo
requests itself and never passes them to raw sockets. Echo replies (type 0) and non-peer packets are ignored.

## Wire format (ICMP payload, big-endian)

```
magic[4]="ICHT" ver[1]=2 flags[1] msgid[8] time[8] chunkIdx[1] chunkCnt[1] nameLen[1] name text
```

`flags` is unused and 0. `time` is when the message was sent, in Unix seconds.

With a key, everything after the 5-byte header (`magic` + `ver`) is sealed with
AES-256-GCM and a random 12-byte nonce is prepended; the visible header lets the
listener filter without the key.

Max payload is 1000 bytes, so a message is never sent as a single oversized
packet. Longer text is split into up to 255 chunks sharing a random `msgid` and
reassembled by the receiver in `chunkIdx` order.

A receiver remembers the `msgid` of each completed message for 10 minutes and
ignores repeats, so a retransmitted message is shown once.

## Encryption

The passphrase (`--key-file` or `--key`) becomes a 32-byte key via
PBKDF2-HMAC-SHA256 with 600,000 iterations, which seals the payload with
AES-256-GCM (stdlib `crypto/cipher`). The salt is fixed, because the two sides
have no way to agree on one, so a weak passphrase can still be guessed offline.

The seal also covers the header and the room name, so a recorded message cannot be
moved to another room. Ciphertext that fails authentication (wrong key, wrong room
or tampering) is dropped silently.

A client ignores its own messages when they come back to it, except in direct mode
with an address of the same machine.

To stop replays, a receiver with a key drops messages whose sealed `time` is more
than 5 minutes from its own clock, and prints a notice at most once a minute.
Repeats within those 5 minutes are caught by their `msgid`. That memory is lost on
restart, so a client that just restarted can be shown a recorded message that is
less than 5 minutes old.

## Relay

Every packet between a client and the relay starts with a **visible relay header**.
It stays unencrypted so the relay can route without the key:

```
magic[4]="ICHR" ver[1]=2 kind[1] client[8] session[8] seq[4] roomLen[1] room
```

| `kind`      | Direction      | ICMP         | `seq`                           | Followed by  |
| ----------- | -------------- | ------------ | ------------------------------- | ------------ |
| 1 message   | client → relay | echo request | the client's message counter    | chat payload |
| 2 poll      | client → relay | echo request | last delivery received in order | nothing      |
| 3 delivery  | relay → client | echo reply   | delivery number                 | chat payload |
| 4 ack       | relay → client | echo reply   | copied from the message         | nothing      |
| 5 nobody    | relay → client | echo reply   | copied from the message         | nothing      |
| 6 hello     | relay → client | echo reply   | where to continue from          | nothing      |

`client` is a random ID that each client picks at startup. The relay knows members
by it rather than by IP address, so several clients behind one router, or on one
machine, can share a room. One address can have up to 64 members.

`session` shows that a client receives what is sent to its address. It is a keyed
hash of the address, room and client ID, with a secret the relay picks at startup.
Messages and their answers leave it 0.

How it works:

- The relay queues each message for every *other* member of the room and answers
  with an ack. `✓` therefore means the relay has the message, not that anyone has
  read it. If there is no other member, it answers "nobody" and keeps nothing. A
  member who left still counts until pruned.
- Members **pull** their messages by polling about once a second. A poll confirms
  the deliveries received so far and asks for the next ones. Members that go quiet
  are pruned after a configurable TTL.
- A poll with the wrong `session` gets a hello with the right one, and the
  client polls again at once, but not twice within a second. Only then does it
  join the room. This happens on the first poll, when a client's address
  changes, and after the relay restarts. The hello is no larger than the poll,
  so polls with a forged source address cannot be used to flood someone else,
  and they take up no memory.
- The relay answers a poll with up to 32 deliveries, oldest first. They stay queued
  until a later poll confirms them, so lost ones are sent again. A client that
  received all 32 polls again at once.
- A client only accepts the next delivery in order. After a gap it drops the rest
  and the relay resends from the first missing one. If a poll confirms nothing new,
  the relay resends only one, since the others may still be on their way.
- If a poll confirms something the relay did not expect, the relay sends a hello
  with the `seq` to continue from.
- Replies use the ICMP id and seq of the request, and come from the address it was
  sent to, so a relay host may have several addresses.

Delivery is reliable up to a limit: the relay holds 256 packets per member. When a
queue is full it drops the oldest packet not yet sent and logs that to stderr.
Anything queued is also lost when the relay restarts or the member is pruned.
After a restart the relay learns who is in a room from their next polls, so a
message sent within that second can miss some members.

This pull model is what makes relay mode work on macOS. The kernel answers echo
requests itself and never passes them to raw sockets, so a macOS client cannot
receive relay chat as echo requests, and a Mac cannot run the relay. Echo
**replies** (type 0), however, do reach macOS raw sockets, so the relay delivers
queued messages that way. Direct `--peer` mode keeps the macOS receive limitation.

The kernel of the relay's host also answers every packet. Nothing needs those
replies, so you can turn them off with `sysctl net.ipv4.icmp_echo_ignore_all=1`.
The host then stops answering ordinary pings too.

The client and relay share the wire-format, chunking, crypto, and socket logic
under `internal/icmpchat`; the relay entrypoint is `cmd/relay`.
