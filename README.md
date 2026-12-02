# C++ NAT Checker

> RFC-compliant NAT Type Detection for Linux — implementing RFC 3489, RFC 5389, and RFC 5780.

---

## Overview

A lightweight C++ tool that determines your NAT type by speaking STUN across three RFC generations. It handles classic STUN, modern STUN with Magic Cookie, and full NAT behavior discovery — all from a single binary.

It can also test a **direct connection between two networks**: run
`nat_check peer` on both sides, swap the short codes it prints, and it
hole-punches between them and measures RTT, jitter and loss in each direction.

For up to **eight networks**, `nat_check group` opens a small chat room that
is also a live test of every direct path between the members.

---

## Install

Grab a prebuilt, statically-linked Linux binary from the
[Releases](../../releases) page — it runs on any x86_64 distro with no
dependencies:

```bash
curl -L -o nat_check https://github.com/jayng9663/NAT-Checker/releases/latest/download/nat_check-linux-x86_64
chmod +x nat_check
./nat_check
```

## Build from source

Requires a C++17 compiler and CMake ≥ 3.16.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/nat_check
```

Run the offline unit tests (no network needed):

```bash
ctest --test-dir build --output-on-failure
```

`nat_check --version` reports `git describe` of the checkout (e.g. `1.1.0-3-gabc1234`);
outside a git checkout it falls back to the CMake project version, and release
builds use the tag.

Optionally install system-wide (`/usr/local/bin` by default):

```bash
sudo cmake --install build
```

To reproduce the fully-static release binary, build against musl (for
example in Alpine). A static *glibc* binary still loads the host's NSS
modules for DNS and can crash, so configure warns about it.

```bash
docker run --rm -v "$PWD:/src" -w /src alpine:3.20 sh -c '
  apk add --no-cache build-base cmake make &&
  cmake -S . -B build-static -DCMAKE_BUILD_TYPE=Release -DNATCHECK_STATIC=ON &&
  cmake --build build-static -j'
```

## Usage

```bash
nat_check                          # detect the NAT type (IPv4)
nat_check -v                       # show every STUN request and reply
nat_check -6                       # detect over IPv6
nat_check --server stun.example.com:3478   # try your own server first (repeatable)
nat_check --json | jq -r .natType  # machine-readable result
nat_check peer                     # test a direct path to another network (below)
nat_check group                    # chat room + live test for up to 8 networks (below)
nat_check serve                    # introduction server for groups
nat_check --help                   # all options and the built-in server lists
```

| Option | Meaning |
|--------|---------|
| `-s, --server <host[:port]>` | Extra STUN server, tried first (repeatable; `[v6]:port` works) |
| `-p, --port <port>` | Port for `--server` entries without one (default 3478) |
| `-4` / `-6` | IPv4 (default) or IPv6 |
| `-t, --timeout <ms>` | Per-request timeout (default 2000) |
| `-v, --verbose` | Trace every request / reply |
| `--json` | JSON on stdout; verbose trace and prompts go to stderr |
| `--no-color` | No ANSI colors (also automatic when not a terminal or `NO_COLOR` is set) |
| `--hide-ip` | Mask every IPv4 / IPv6 address in the output (screenshots, demos) |

Exit status: `0` success, `1` error, `2` bad usage, `3` (`peer`, `group`) no two-way path.

---

## Peer-to-peer test (network A ↔ network B)

> The full explanation — NAT and STUN background, every detection step, the
> peer code byte by byte, the wire protocol, how each number is computed, which
> NAT pairs connect, JSON reference and troubleshooting — is in
> **[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md)**.

`nat_check peer` checks whether two machines on **different networks** can
talk directly over UDP, the way games, VoIP and WebRTC do. There is no
server to host and nothing is relayed: public STUN servers only tell each
side its own public address.

1. Run `nat_check peer` on both machines at roughly the same time.
2. Each side prints a code such as `NC1-0420C-QP0VS-1CP03-H0PEB-NG580-4A9SE-G0019-2A`.
3. Send your code to the other person (chat, mail, ...) and paste theirs at the `>` prompt.

```text
A$ nat_check peer                        B$ nat_check peer
  NAT type   : Port Restricted NAT         NAT type   : Full Cone NAT
  Your code  : NC1-0420D-...               Your code  : NC1-04201-...
  > NC1-04201-...  (B's code)              > NC1-0420D-...  (A's code)
```

Then each side prints a report (example values):

```text
  You  → Peer: works
  Peer → You : works
  Path       : 198.51.100.7:51833 (public), connected in 412 ms

  Round trip (your pings)
    Replies  : 20/20 (0% loss)
    RTT      : min 31.2 ms / avg 33.0 ms / max 41.8 ms
    Jitter   : 1.9 ms
  One-way loss
    You → Peer: 0% (20/20 pings arrived)
    Peer → You: 0% (20/20 pings arrived)

  Verdict: Direct P2P works between these two networks.
```

If one side's packets get through first, the other side does not even need to
paste: it learns the peer from the first packet. You can also pass the peer's
code directly with `--code NC1-...`.

What it does:

- **Detects both NAT types** first and predicts the outcome (easy / likely /
  difficult / unlikely / impossible) before trying.
- **Hole-punches** to the peer's public address. It tries the LAN address
  only when both sides share a public IP, so it never sprays someone else's
  LAN. If the peer has a Symmetric NAT, it also tries **predicted ports** (from
  the port step measured between two STUN servers) plus `--spray` neighbours.
- **Keeps the NAT mapping alive** with STUN keepalives while you wait to paste.
- Reports **each direction separately** (you → peer, peer → you), so a one-way
  path is visible.
- Measures **RTT, jitter and one-way loss**: each side sends its own counters
  to the other, so loss is known per direction, not only for the round trip.

| Peer option | Meaning |
|-------------|---------|
| `-c, --code <code>` | The peer's code (skips the prompt) |
| `-l, --local-port <port>` | Bind a fixed local UDP port |
| `--no-detect` | Skip NAT type detection (faster, rougher prediction) |
| `--pings <n>` / `--interval <ms>` | Measurement length (default 20 × 100 ms) |
| `--punch-time <s>` | Give up hole punching after this long (default 60) |
| `--spray <n>` | Ports to try either side of a Symmetric peer's predicted port |
| `--no-lan` | Never use the LAN address, even behind the same NAT |

Notes:

- The code contains your public and LAN address and a random session token.
  Share it only with the person you are testing with. Packets that do not carry
  the session tokens are ignored.
- Testing two machines behind the **same** router only exercises the LAN
  path, unless you pass `--no-lan`. Many home routers don't support "hairpin" NAT, so
  `--no-lan` then reports no path, which says nothing about two
  *different* networks.
- `tests/peer_e2e.sh build/nat_check` runs a two-process peer test on one host.

---

## Group chat (up to 8 networks)

`nat_check group` is a plain-text chat room that tests every pair of members
at once and keeps measuring while you chat. The chat opens as soon as you are
in; anyone can join or leave at any time.

With an **introduction server** (`nat_check serve` on any machine with a
public IP and UDP port 3480 open), the code is a short room code and nobody
pastes anything back:

```bash
server$ nat_check serve
A$      nat_check group -S server.example.com              # Room code : K7Q-4M2
B$      nat_check group -S server.example.com --join K7Q-4M2
```

Without a server, the first member hosts and prints an `NC1-` group code
(`nat_check group`, then `nat_check group --join NC1-…`). If the host's NAT
is strict, it pastes a joiner's code into the chat to let them in.

```text
  ── room K7Q-4M2 · you are home-pc · /help for commands ──
  12:21 → lab-vm joined (Port Restricted NAT) · 2 in the room
  12:21 → cloud-vm joined (Port Restricted NAT) · 3 in the room
  12:21 ✓ direct link to cloud-vm (public)
  12:21 lab-vm: ls
> typing here stays put_
```

- Every member hole-punches to every other as they join and keeps one ping a
  second running on each direct link.
- **`/status`** shows every pair's path, RTT, jitter and one-way loss over the
  last minute, merged from everyone's results. Only you see it.
- `/who` lists members and how you reach them; `/quit` or Ctrl-C leaves.
- Chat goes directly between members. To a member without a direct path it
  is relayed by the member that reaches both with the lowest RTT, or else by
  the server (or host). It is **plain text, not encrypted**.
- The line you type stays at the bottom; arrow keys, history and UTF-8 work.

| Group option | Meaning |
|--------------|---------|
| `-S, --server-addr <host[:port]>` | Introduction server (default port 3480) |
| `-j, --join <code>` | Join with a room code or an NC1- group code |
| `-n, --name <name>` | Name the others see (default: host name) |
| `--duration <s>` | Leave after this long; with `--json`, print the last status (scripts) |

`nat_check serve` takes `-l <port>`. `tests/group_e2e.sh`,
`tests/group_chat_e2e.py` and `tests/group_relay_e2e.py` run group members
against a local server.

---

## Project layout

```
src/
  main.cpp           CLI parsing, `detect` / `peer` / `group` / `serve` dispatch
  nat_detector.*     RFC 3489 / 5780 detection algorithm (3 phases)
  stun_client.*      concurrent STUN transactions (retransmit, txID matching)
  stun.*             STUN message builder / parser (IPv4 + IPv6)
  peer.*             `nat_check peer`: code exchange, hole punching, measurement
  peer_proto.*       peer code + wire format, prediction, punch targets (pure)
  group.*            `nat_check group`: room, links, live measurement, chat, /status
  group_proto.*      group messages, room codes, text cleaning, pair results (pure)
  group_room.*       the coordinator's room logic (server and host)
  serve.*            `nat_check serve`: introduction server
  line_editor.*      chat input line (raw terminal, UTF-8, history)
  bytes.hpp          big-endian read / write helpers
  udp_socket.*       RAII UDP socket (IPv4/IPv6), parallel DNS
  address.*          IP:port type, host:port parsing
  output.*           banner / result / usage rendering, JSON result
  json.*             minimal JSON writer
  term.*             color on/off (strips ANSI codes when disabled), --hide-ip
  crc32.*            IEEE 802.3 CRC32 (RFC 5389 FINGERPRINT)
  colors.hpp         ANSI color macros
tests/               offline unit tests (CTest) + peer / group end-to-end scripts
docs/HOW-IT-WORKS.md full technical explanation
CMakeLists.txt       build configuration
.github/workflows/   CI (build, unit tests, ASan/UBSan, static, live network) and releases
```

## Releasing

Pushing a version tag triggers the [release workflow](.github/workflows/release.yml),
which builds the static binary and publishes a GitHub Release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

---

## Protocol Support

| RFC | Name | Key Features |
|-----|------|--------------|
| [RFC 3489](https://datatracker.ietf.org/doc/html/rfc3489) | Classic STUN | `CHANGE_REQUEST`, `CHANGED_ADDRESS`, `SOURCE_ADDRESS` |
| [RFC 5389](https://datatracker.ietf.org/doc/html/rfc5389) | Modern STUN | Mandatory Magic Cookie, `XOR-MAPPED-ADDRESS` (IPv4 + IPv6), `FINGERPRINT` (CRC32) |
| [RFC 5780](https://datatracker.ietf.org/doc/html/rfc5780) | NAT Behavior Discovery | Built on RFC 5389 — adds `OTHER-ADDRESS`, `RESPONSE-ORIGIN` |

The parser is checked against the [RFC 5769](https://datatracker.ietf.org/doc/html/rfc5769)
test vectors and fuzzed under ASan/UBSan in CI.

---

## Detected NAT Types

| NAT Type | Description |
|----------|-------------|
| **Open Internet** | No NAT and no inbound filtering |
| **Symmetric UDP Firewall** | Public IP, but only replies from the address and port you sent to get in |
| **Full Cone NAT** | All external hosts can reach the mapped port |
| **Restricted NAT** | Only hosts the client has sent to can reply |
| **Port Restricted NAT** | Host *and* port must match a prior outbound packet |
| **Symmetric NAT** | Each destination gets a unique mapped port |
| **UDP Blocked** | UDP traffic is not passing through |

If no STUN server with a *working* second address (`CHANGED-ADDRESS` /
`OTHER-ADDRESS`) is usable, filtering cannot be tested. The result is then
the most cautious one (Port Restricted NAT, or Symmetric UDP Firewall when
there is no NAT) and is marked with a "Filtering was NOT fully tested" note
(`"filteringTested": false` in JSON).

---

## How it works

(See [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) for the complete explanation.)

The detector runs a three-phase STUN probe and narrows the NAT type at each step:

```mermaid
flowchart TD
    A([Start]) --> B[Phase 1 — probe every server<br/>in parallel, one IP each]
    B --> C{Any server<br/>reachable?}
    C -- No --> UDP[UDP Blocked]
    C -- Yes --> D{Mapped IP == local IP?}
    D -- Yes --> T0[Test II — ask for reply<br/>from changed IP + port]
    T0 --> T0R{Reply from a<br/>different IP?}
    T0R -- Yes --> OPEN[Open Internet]
    T0R -- No --> FW[Symmetric UDP Firewall]
    D -- No --> E[Phase 2 — compare mapped<br/>IP:port across servers]
    E --> F{Mapping differs<br/>between servers?}
    F -- Yes --> SYM[Symmetric NAT]
    F -- No --> G[Phase 3 — pick servers whose<br/>second address is untouched]
    G --> H{Usable server<br/>found?}
    H -- No --> PRC["Port Restricted NAT<br/>(not tested)"]
    H -- Yes --> I[Tests II + III together:<br/>change IP+port / change port]
    I --> J{Test II reply from<br/>a different IP?}
    J -- Yes --> FULL[Full Cone NAT]
    J -- No --> L{Test III reply from<br/>a different port?}
    L -- Yes --> RC[Restricted NAT]
    L -- No --> V[Verify: does the changed<br/>address answer at all?]
    V -- Yes --> PRC2[Port Restricted NAT]
    V -- No --> PRC

    classDef good fill:#1f7a1f,stroke:#0d3,color:#fff
    classDef warn fill:#8a6d00,stroke:#fc0,color:#fff
    classDef bad fill:#7a1f1f,stroke:#f33,color:#fff
    class OPEN,FULL good
    class RC,PRC,PRC2,FW warn
    class SYM,UDP bad
```

Details that keep the result honest:

- Each server is resolved once and every request goes to that exact IP, so a
  host with several A records cannot make a reply look like it came from a
  "changed" address. Tests II and III judge the reply by its real UDP source
  address, not just by whether a reply arrived.
- Replies are matched by STUN transaction ID, so a late reply to an earlier
  request or a stray packet never counts as an answer.
- A server is not used for a test if the address its reply would come from was
  already contacted in Phase 1. Our own NAT would then let that reply in and
  fake a Full Cone / Restricted result.
- Tests II and III run at the same time. Neither contacts a new address, so one
  cannot open a pinhole for the other.
- A missing reply only counts as "blocked" when that server's changed address
  is shown to be alive, with a plain request sent *after* all filtering tests.
  Otherwise the result is marked untested.

Behind a Port Restricted NAT a full run takes about 6 seconds.

---

## Attribution

Portions of this codebase were generated with the assistance of [Claude](https://claude.ai) (Anthropic's AI assistant).
