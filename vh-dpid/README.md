# vh-dpid

The analyser of the torrent guard. It reads copies of the first packets of each connection and marks the
connections it judges BitTorrent; a rule of `guard.sh` drops what carries the mark. Traffic never waits
for it: if it stops, nothing changes on the network.

It stores no payload and sends none anywhere. What leaves the server is counts and port numbers.

## How it decides

| Tier | What | Action |
|---|---|---|
| Strong | The protocol's own bytes in their place: handshake, DHT, tracker request, UDP tracker, LSD, handshake in uTP | Blocks; the peer is remembered for 30 min, a VPN user (forwarded traffic) for 15, a local UDP client port for 1 after its last strong hit |
| Weak | The library says BitTorrent, nothing confirms it | Blocks only if this peer, or this VPN user, had a strong hit; otherwise only counted. The server's own address never confirms it: every local proxy user shares it, and obfuscated traffic (Telegram, WhatsApp) sometimes looks like BitTorrent to the library |
| Ignored | Guessed from a port or an address | Never blocks |

What is remembered never blocks a connection to a service port (below 1024: DNS, HTTPS and QUIC, NTP). A proxy
sends every user's UDP from the server's own address, and the kernel soon hands a torrent user's local port to
somebody else's socket; so a local UDP port is held only while it keeps making strong hits, a minute after the last.

A connection the far side opened (to the server, or forwarded to a private address behind it) is cut on a strong
hit, but counted apart as `inbound` and remembered nowhere: DHT crawlers, and the old peers of whoever had the
address before, ping port 6881 of every server, and a torrent client here always talks first. `guard.sh` cuts
the same packets in `VH_GUARD_IN`, whose `vhin:` counters are not reported, and names no VPN user for them.

TLS, QUIC and DNS are never judged.

## Scans

The same copies show outbound port scans. A try is a TCP SYN leaving the server, or leaving a private address
behind it (a VPN user, a container); its answer is a SYN-ACK or a reset coming back. A reset, or no answer in
3 seconds, is a failure. A source with failures to 100 different addresses, or 200 different address:port
pairs, within a minute is a scanner for the next 15 minutes, but only if at least half of its tries in that
minute failed. A proxy or a VPN whose users all leave from the server's own address fails a few hundred tries a
minute as well, but among thousands that are answered, so it is not a scanner. Inbound tries, and tries from
public addresses routed through the server, are not ours to judge.

With `--scan <file>` the scanners are written to that file, one per line: `src <address> <until>` for a VPN
user or a container, `port <n> <until>` for a port the server itself scanned (never 53, 80, 123, 443, 853),
`<until>` in Unix seconds. `guard.sh` blocks them only when VibeHost sets the scan mode to `block`. The stats
file carries `scanFailed`, `scanEvents`, `scanActive` and `scanPorts`: counts and port numbers, no address.

## VPN users

With `--flows <file>` it keeps the connections it judged BitTorrent in the last 10 minutes, one per line:
`<tcp|udp> <src> <sport> <dst> <dport> <unix> <reason>`, mode 0600. It reads nothing else. `guard.sh vpn` (root) matches
them to the access log of Xray or sing-box that the proxy holds open, or to the user's address inside a
WireGuard/OpenVPN tunnel, and reports the VPN user's name to VibeHost (never for a connection blocked only for
its local port, nor for a destination two users of the log reached): the server's owner disables that user
instead of losing the server. When the owner asks, the user's addresses are dropped for 24 hours: only the
ones connected to the core itself, never one two users came from (a bridge, HAProxy), nor one the log has
but the core does not (PROXY protocol). The report says which way each user comes and how many addresses
were really dropped.

## Build

```sh
docker buildx build --platform linux/amd64 --target out -o out/amd64 .
docker buildx build --platform linux/arm64 --target out -o out/arm64 .
```

`out/<arch>/vh-dpid.gz` is what servers download; its SHA-256 goes into `guard.sh`. The build runs
`scan_test.c`, the scan watch on made-up traffic, and `engine_test.c`, the decision on made-up packets, and
fails if either does.

## Tests

```sh
# On a real kernel, as root in a privileged container, with iptables, iproute2, python3, conntrack-tools, procps:
sh tests/live-test.sh ./vh-dpid
sh tests/guard-test.sh guard.sh vh-dpid.gz
sh tests/vpn-test.sh ./vh-dpid guard.sh
```

## License

vh-dpid is LGPL-3.0-or-later, see `COPYING`. It links statically against
[nDPI](https://github.com/ntop/nDPI) by ntop.org (LGPLv3), in `NDPI_LICENSE_FOR_PROFIT_LGPL` mode: the
dual-licensed dissectors are not used. To relink against a modified nDPI, change `NDPI_REF` or the source
tree in the `Dockerfile` and build. nDPI is a registered trademark of ntop.org; this project is not
affiliated with or endorsed by ntop.
