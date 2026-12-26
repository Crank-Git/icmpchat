# Testing

```sh
go test ./...
```

Tests come in seven levels:

| Level             | File(s)                                         | What it covers                                              | Needs root? |
| ----------------- | ----------------------------------------------- | ----------------------------------------------------------- | ----------- |
| Unit              | `proto_test.go`                                 | encode/decode, 5000-byte chunking, bad magic, truncation, wrong key or room | no |
| Integration       | `integration_test.go`                           | full wire pipeline: encode → chunk → reassemble → decode, multi-message | no |
| Socket pipeline   | `icmpio_test.go`, `listener_test.go`            | IP-header stripping, source filtering, delivery order, replays | no (synthetic packets) |
| Relay routing     | `cmd/relay/relay_test.go`, `relay_proto_test.go` | relay header, membership, queueing, resending, pruning      | no |
| Relay end-to-end  | `cmd/relay/relay_e2e_test.go`                   | delivery, round trips, packet loss and the longest message over real ICMP sockets | **yes** (all but delivery are Linux only) |
| End-to-end        | `e2e_test.go`                                   | builds the real binary and runs it against 127.0.0.1        | sender only (unprivileged on macOS) |
| Remote two-host   | `scripts/e2e_remote.sh`                         | real chat between two machines over the LAN                 | **yes** (Linux only) |

The unit, integration, and socket-pipeline tests run anywhere. The e2e tests
build and run the actual binary and skip gracefully where an ICMP sender socket
cannot be opened (non-root on Linux). The relay end-to-end tests skip without
root. To run everything, use root on Linux:

```sh
sudo env "PATH=$PATH" go test ./... -p 1 -count=1 -v
```

`-p 1` runs one package at a time. Raw sockets see all loopback traffic, so
packages running in parallel would flood each other.

CI does this in the `e2e-root` job, which also fails if any test skips.

## Remote end-to-end

The full receive path needs a raw socket (root) and Linux on every host. Run the
driver on host A:

```sh
# Single-host self-delivery (validates the receive path on one host):
sudo scripts/e2e_remote.sh <this-host-lan-ip> <name>

# Two-host (run on A; drives B over ssh):
sudo scripts/e2e_remote.sh <host-b-ip> <name-a> <user@host-b>
```

It runs one round in cleartext and one with `--key`. Each round sends a short
message and a long chunked one, in both directions with two hosts, and verifies
each delivery.

Two-host mode needs Go on host B, ssh to it as root without a prompt, and sudo
there without a password.
