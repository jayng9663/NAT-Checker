# How nat_check works

This document explains, in full detail, what `nat_check` measures, how it
measures it, and how to read the results. It covers:

1. [Background: what a NAT does](#1-background-what-a-nat-does)
2. [Background: STUN](#2-background-stun)
3. [NAT type detection (`nat_check`)](#3-nat-type-detection-nat_check)
4. [The peer-to-peer test (`nat_check peer`)](#4-the-peer-to-peer-test-nat_check-peer)
5. [The peer code, byte by byte](#5-the-peer-code-byte-by-byte)
6. [The peer wire protocol](#6-the-peer-wire-protocol)
7. [Measurements and how they are computed](#7-measurements-and-how-they-are-computed)
8. [Which NAT pairs can connect, and who must paste](#8-which-nat-pairs-can-connect-and-who-must-paste)
9. [JSON output reference](#9-json-output-reference)
10. [Troubleshooting](#10-troubleshooting)
11. [Security and privacy](#11-security-and-privacy)
12. [Limitations](#12-limitations)
13. [Source map](#13-source-map)
14. [Glossary and references](#14-glossary-and-references)

All IP addresses in the examples are from the ranges reserved for
documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`)
or private LAN ranges.

---

## 1. Background: what a NAT does

Most devices do not have a public IP address of their own. A home router, a
mobile carrier or a cloud provider puts many devices behind one public
address using **NAT** (Network Address Translation).

When your PC (`192.168.1.50`) sends a UDP packet from local port `5000` to a
server, the router rewrites the source to its own public address and picks a
public port, then remembers the pair:

```
   your PC                       router (NAT)                      server
192.168.1.50:5000  ───────▶  198.51.100.23:40122  ───────▶  203.0.113.9:3478
                       mapping: 192.168.1.50:5000 ⇄ 198.51.100.23:40122
```

Replies to `198.51.100.23:40122` are translated back to `192.168.1.50:5000`.
That remembered pair is a **mapping**. Two independent behaviours decide how
"friendly" a NAT is for peer-to-peer traffic.

### 1.1 Mapping behaviour — does the public port depend on the destination?

| Behaviour (RFC 4787 name) | What happens | Classic name |
|---|---|---|
| Endpoint-independent mapping | One socket keeps **the same public IP:port for every destination** | any "cone" NAT |
| Address- or port-dependent mapping | Each new destination gets **a different public port** | Symmetric NAT |

If the mapping changes per destination, the public address that a STUN server
sees is *not* the address a peer will see, so you cannot simply tell your peer
"send to the address STUN gave me".

### 1.2 Filtering behaviour — which inbound packets are let in?

| Behaviour (RFC 4787 name) | Inbound packet is accepted if… | Classic name |
|---|---|---|
| Endpoint-independent filtering | …anyone sends it, once the mapping exists | Full Cone |
| Address-dependent filtering | …the sender's **IP** has been sent to before | Restricted Cone |
| Address- and port-dependent filtering | …the sender's **IP and port** have been sent to before | Port Restricted Cone |

### 1.3 The classic NAT types (RFC 3489)

`nat_check` reports the classic RFC 3489 names, because they are what games,
consoles and most guides use:

| Type | Mapping | Filtering | Meaning for P2P |
|---|---|---|---|
| **Open Internet** | none (public IP on the machine) | none | Anyone can reach you |
| **Symmetric UDP Firewall** | none (public IP on the machine) | IP + port | Like Port Restricted, but no NAT |
| **Full Cone NAT** | independent | none | Anyone can reach your mapped port |
| **Restricted NAT** | independent | IP | Hosts you have sent to can reach you |
| **Port Restricted NAT** | independent | IP + port | Exactly the IP:port you sent to can reach you |
| **Symmetric NAT** | per destination | (usually IP + port) | Your public port is different for each peer |
| **UDP Blocked** | — | — | No UDP gets out at all |

### 1.4 Hole punching

Two machines behind restricted NATs can still talk directly. If **both** send
a packet to the other's public IP:port at about the same time, each outgoing
packet creates the state in the sender's own NAT that allows the other's packet
in:

```
 A's NAT                                                    B's NAT
 (port restricted)                                          (port restricted)
   A ── probe ──▶ B's public addr  ✗ dropped by B's NAT   (B hasn't sent to A yet)
                                                             ...but A's NAT now
                                                             remembers "A talked to B"
   ✓ A's NAT lets it in  ◀── probe ── B                     (B's NAT now remembers
                                                             "B talked to A")
   A ── probe ──▶ ✓ accepted by B's NAT
```

This is what `nat_check peer` does. It only works when each side knows the
other side's **real** public IP:port, which is why the mapping behaviour matters
so much: with a Symmetric NAT the port a peer sees is not the port STUN reported.

---

## 2. Background: STUN

**STUN** (Session Traversal Utilities for NAT) is a tiny request/response
protocol over UDP. A client sends a *Binding Request*; the server answers with
a *Binding Response* that says "your packet came from IP:port X". That X is the
client's public (mapped) address.

### 2.1 Message format

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0 0|     Message Type (0x0001 req / 0x0101 resp)| Message Length |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Magic Cookie = 0x2112A442                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Transaction ID (96 bits, random)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Attributes: Type (16) | Length (16) | Value (padded to 4 bytes) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.2 Attributes nat_check uses

| Attribute | Code | RFC | Purpose |
|---|---|---|---|
| `MAPPED-ADDRESS` | `0x0001` | 3489 | Your public address, plain |
| `CHANGE-REQUEST` | `0x0003` | 3489 / 5780 | Ask the server to reply **from its other IP and/or port** |
| `SOURCE-ADDRESS` | `0x0004` | 3489 | Address the server replied from |
| `CHANGED-ADDRESS` | `0x0005` | 3489 | The server's **second** IP:port |
| `XOR-MAPPED-ADDRESS` | `0x0020` | 5389 | Your public address, XOR-obfuscated (see below) |
| `SOFTWARE` | `0x8022` | 5389 | Server software name (shown in verbose mode) |
| `FINGERPRINT` | `0x8028` | 5389 | CRC32 of the message XOR `0x5354554E` |
| `RESPONSE-ORIGIN` | `0x802B` | 5780 | Address the server replied from |
| `OTHER-ADDRESS` | `0x802C` | 5780 | The server's **second** IP:port (replaces `CHANGED-ADDRESS`) |

**XOR-MAPPED-ADDRESS** exists because some NATs "helpfully" rewrite any bytes
that look like their own public IP inside packets. The port is XORed with the
top 16 bits of the magic cookie; an IPv4 address with the cookie; an IPv6
address with the cookie followed by the 96-bit transaction ID.

**FINGERPRINT** lets a receiver tell STUN apart from other traffic on the same
port. nat_check adds it to every request and verifies it on responses (shown as
`[FP✓]` in verbose mode).

### 2.3 The three RFC generations

| RFC | Year | What matters here |
|---|---|---|
| [3489](https://datatracker.ietf.org/doc/html/rfc3489) | 2003 | Original STUN, defines the classic NAT types and `CHANGE-REQUEST` |
| [5389](https://datatracker.ietf.org/doc/html/rfc5389) | 2008 | Magic cookie, `XOR-MAPPED-ADDRESS`, `FINGERPRINT`; drops `CHANGE-REQUEST` |
| [5780](https://datatracker.ietf.org/doc/html/rfc5780) | 2010 | Brings back `CHANGE-REQUEST` + `OTHER-ADDRESS` for NAT behaviour discovery |

Large public servers (Google, Cloudflare) only implement RFC 5389: they report
your mapped address but ignore `CHANGE-REQUEST`. Filtering tests therefore need
the smaller set of servers that have **two IP addresses** and advertise the
second one (`CHANGED-ADDRESS` or `OTHER-ADDRESS`).

### 2.4 How nat_check sends STUN requests

All requests go through one engine (`src/stun_client.cpp`):

- Many transactions run **at the same time on one socket**.
- Each has a random 96-bit transaction ID; a reply is matched by ID, so a late
  reply to an earlier request or a stray packet never counts as an answer.
- Retransmissions follow exponential backoff: with the default 2000 ms timeout,
  a request is sent at **0, 250, 750 and 1750 ms** (interval 250 ms, doubling,
  capped at 1 s).
- The **real UDP source address** of each reply is recorded. This matters for
  `CHANGE-REQUEST`: a server that claims to honour it but replies from its
  original address is caught.
- Every server is resolved to an IP **once**; all later requests go to that
  exact IP. (A hostname with several A records could otherwise make an ordinary
  reply look like it came from a "changed" address.)

The parser rejects any message whose length field exceeds the bytes actually
received, and any address attribute shorter than its family needs. It is tested
against the RFC 5769 test vectors and fuzzed under AddressSanitizer.

---

## 3. NAT type detection (`nat_check`)

### 3.1 Overview

```mermaid
flowchart TD
    A([Start]) --> R{Route to the<br/>internet?}
    R -- No --> ERR[Error: no IPv4/IPv6 route]
    R -- Yes --> B[Phase 1 — probe every server<br/>in parallel, one IP each]
    B --> C{Any server<br/>reachable?}
    C -- No --> UDP[UDP Blocked]
    C -- Yes --> D{Mapped IP == local IP?}
    D -- Yes --> T0[Test II]
    T0 --> T0R{Passed?}
    T0R -- Yes --> OPEN[Open Internet]
    T0R -- No/untested --> FW[Symmetric UDP Firewall]
    D -- No --> E[Phase 2 — compare mapped<br/>IP:port across servers]
    E --> F{Any difference?}
    F -- Yes --> SYM[Symmetric NAT]
    F -- No --> G[Phase 3 — Tests II + III together]
    G --> J{Test II passed?}
    J -- Yes --> FULL[Full Cone NAT]
    J -- No --> L{Test III passed?}
    L -- Yes --> RC[Restricted NAT]
    L -- No --> PRC[Port Restricted NAT]
```

### 3.2 Step 0 — route check

Before anything is sent, nat_check asks the kernel which local address it would
use to reach the internet (a UDP `connect()` to `8.8.8.8` or
`2001:4860:4860::8888`, which sends no packet). If there is no route — for
example `-6` on a machine without IPv6 — it stops with an error instead of
wrongly reporting "UDP Blocked". That local address is also the **Local IP**
shown in the result.

### 3.3 Phase 1 — probe every server once, in parallel

1. The candidate list is: servers given with `--server` (first), then the
   built-in mapping pool, then the built-in filtering pool, with duplicates
   removed. `nat_check --help` lists the pools.
2. All hostnames are resolved **in parallel** (one thread per lookup).
3. Servers that resolve to an IP:port already in the list are skipped — probing
   the same destination twice proves nothing.
4. One Binding Request (no flags) is sent to every remaining server at once.
5. Every reply records: the mapped address, the latency, the software name, and
   whether the server advertises a second address (and whether through RFC 3489
   `CHANGED-ADDRESS` or RFC 5780 `OTHER-ADDRESS`).

If **no** server answers, the result is **UDP Blocked**. If DNS fails for every
server, nat_check reports a DNS error instead.

The **Public IP** in the result is the mapped address from the first server
that answered.

### 3.4 No NAT? — the Open Internet / firewall branch

If the mapped IP equals the local IP, there is no NAT. Only Test II is run
(see 3.6):

| Test II | Result |
|---|---|
| passed (a reply from the server's *other* IP got in) | **Open Internet** |
| failed (verified: the other IP is alive, its reply was dropped) | **Symmetric UDP Firewall** |
| untested | **Symmetric UDP Firewall**, marked "filtering not fully tested" |

### 3.5 Phase 2 — is the mapping symmetric?

The mapped address from every reachable server is compared. Because all servers
were probed from **the same socket** and they have **distinct IPs**, an
endpoint-independent NAT reports the same IP:port to all of them. If any two
differ, the NAT is **Symmetric** and detection stops (filtering does not change
that verdict).

If only one server answered, nat_check warns that Symmetric NAT cannot be ruled
out.

### 3.6 Phase 3 — filtering tests (Test II and Test III)

| Test | Request | A reply arriving means… |
|---|---|---|
| **Test II** | `CHANGE-REQUEST` change IP **and** port | Packets from an IP you never contacted get in → **Full Cone** |
| **Test III** | `CHANGE-REQUEST` change port only | Packets from a known IP but a new port get in → **Restricted** (not port restricted) |

How a reply is judged:

- Test II passes only if the reply's **actual source IP** differs from the IP
  the request was sent to.
- Test III passes only if the reply comes from the **same IP but a different
  port**.
- A reply from the original address means the server ignores `CHANGE-REQUEST`;
  that server's answer is discarded.

Three safeguards keep the result honest:

**1. The "already contacted" guard.** Up to 3 servers that advertise a second
address are used. A server is skipped for a test if the address its reply would
come from was **already contacted in Phase 1** — sending there opened a hole in
our own NAT, so the reply would get in no matter how the NAT filters and the
test would pass falsely. Concretely: for Test II a server is skipped if its
alternate IP received *any* packet; for Test III, if its `primary IP : alternate
port` did. (This happens in practice: some operators run several hostnames on
neighbouring IPs.)

**2. Tests II and III run at the same time.** Neither test sends to a new
address — both go to each server's primary address — so neither can open a
hole for the other. Running them together saves a full timeout.

**3. Timeouts are verified.** A missing reply could mean "my NAT dropped it" or
"the server's second address is dead". After **all** filtering tests are done,
nat_check sends a plain request to the address each timed-out reply should have
come from. If that address answers, the test counts as **failed** (the NAT
really blocks it); if not, the test is **untested**. Sending those packets
earlier would have opened holes and spoiled the tests. Example: at the time of
writing, `stun.sipgate.net` advertises an `OTHER-ADDRESS` that never answers —
without this step, a dead server would look like a strict NAT.

### 3.7 Classification

| Test II | Test III | Result | `filteringTested` |
|---|---|---|---|
| passed | (not needed) | **Full Cone NAT** | true |
| failed | passed | **Restricted NAT** | true |
| untested | passed | **Restricted NAT** (could be Full Cone) | false |
| any | failed | **Port Restricted NAT** | true |
| failed/untested | untested | **Port Restricted NAT** (most cautious) | false |

When `filteringTested` is false the report adds a note; you can try your own
server with `--server host[:port]`.

### 3.8 Timing

Each round lasts at most `--timeout` (default 2000 ms), and ends early when
every request has been answered. A typical run behind a Port Restricted NAT is
three rounds — Phase 1, Tests II+III, verification — about **6 seconds**. Dead
servers in Phase 1 are the usual reason a round lasts the full timeout.

### 3.9 Example (verbose, shortened)

```
Phase 1 — probing all STUN servers in parallel
  → stun.l.google.com 192.0.2.10:19302
  → stun.schlund.de 192.0.2.20:3478
  ...
  ✓ stun.l.google.com mapped=198.51.100.23:38988 from=192.0.2.10:19302 10ms
  ✓ stun.schlund.de mapped=198.51.100.23:38988 from=192.0.2.20:3478 other=192.0.2.21:3479 [FP✓] 160ms
  ✗ stun.ekiga.net 192.0.2.30:3478 — no reply

Phase 2 — comparing the mapped address seen by each server
  stun.l.google.com (192.0.2.10) → 198.51.100.23:38988
  stun.schlund.de (192.0.2.20) → 198.51.100.23:38988

Phase 3 — filtering tests via CHANGE-REQUEST (RFC 3489 / RFC 5780)
  Test II servers: stun.schlund.de (RFC 5780) ...
  → Test II stun.schlund.de 192.0.2.20:3478 [change IP+port]
  → Test III stun.schlund.de 192.0.2.20:3478 [change port]
  ✗ Test II stun.schlund.de ... — no reply
  ✗ Test III stun.schlund.de ... — no reply

Verify — check that the changed addresses of timed-out servers are alive
  ✓ verify stun.schlund.de mapped=198.51.100.23:38988 from=192.0.2.21:3479 ...
  ✓ verify stun.schlund.de mapped=198.51.100.23:38988 from=192.0.2.20:3479 ...

  NAT Type   : Port Restricted NAT
  Filtering  : Test II blocked, Test III blocked
```

---

## 4. The peer-to-peer test (`nat_check peer`)

### 4.1 What it answers

"Can a program on network A and a program on network B exchange UDP packets
**directly**, and how good is that path?" It reports each direction separately,
the path that worked, RTT, jitter and one-way packet loss.

Nothing is relayed. Public STUN servers are only used, exactly as a game or
WebRTC call would, to learn each side's own public address. The two people
exchange that information themselves as a short **peer code**.

### 4.2 Timeline

```
  Side A                                                Side B
  ──────                                                ──────
  Step 1  NAT type detection (§3), own socket           Step 1  same
  Step 2  new socket; ask 2 STUN servers                Step 2  same
          → public IP:port (+ port delta)
  print code A ──────── person copies ──────────────▶  paste A (or --code)
  paste B      ◀─────── person copies ──────────────── print code B
  Step 3  hole punching ◀════════ probes ════════▶  Step 3  hole punching
          both directions confirmed
          20 pings ⇄ pongs  (RTT, jitter)
          exchange counters (one-way loss)
  report                                                report
```

The two sides do not need to start at the same second. Each keeps its NAT
mapping alive while waiting, and punches for up to `--punch-time` seconds
(default 60) after it learns the peer's address.

### 4.3 Step 1 — NAT type detection

The full detection from §3 runs on its own socket (skip it with `--no-detect`).
The result goes into the code so the other side can predict the outcome. If UDP
is blocked, the test stops here.

### 4.4 Step 2 — this socket's public address

A **new** socket is opened for the test (`--local-port` picks its port). The
router assigns a public port per socket, so the address in the code must be the
one the test traffic actually uses.

The socket asks STUN servers with **distinct IPs**, **one after the other**, for
its mapped address, until two have answered:

- If both report the same IP:port, the mapping is endpoint-independent; that
  address goes into the code.
- If they differ, the mapping is **symmetric** for this socket. The code then
  also carries the **port delta** (second port minus first). Many symmetric NATs
  hand out ports sequentially, so the port the NAT will pick for the *next*
  destination — the peer — is likely `last port + delta`. The requests are sent
  one after another on purpose: parallel requests would make the delta
  meaningless.

The STUN server that answered last is remembered for keepalives.

### 4.5 Step 3a — exchanging codes

The code is printed (§5 explains its contents). Then nat_check waits for one of
three things:

| Event | What happens |
|---|---|
| You paste the peer's code and press Enter | The code is checked (format, checksum, not your own code) and punching starts. An invalid paste is rejected with a reason and you can paste again. |
| `--code NC1-…` was given | No prompt; punching starts right away. |
| A valid probe from the peer arrives first | The peer's address and session token are learned from that packet; **no paste is needed on this side**. |

While waiting, a STUN Binding Request is sent to the remembered server every
**15 seconds**. Many NATs forget idle UDP mappings after about 30 seconds; the
keepalive keeps your public port (the one in your code) valid. If stdin is not a
terminal and closes, nat_check keeps waiting up to `--punch-time` seconds for
the peer to reach it. Waiting for a paste gives up after about 11 minutes.

### 4.6 Step 3b — choosing where to send

The list of **targets** is built from the peer's code:

| Target | Added when | Why |
|---|---|---|
| Peer's **public** address | always | The normal path through both NATs |
| Peer's **LAN** address | both sides have the **same public IP** and `--no-lan` was not given | Two machines behind the same router can talk locally; many routers cannot "hairpin" traffic through their own public IP. Restricting this to the same public IP means another network's LAN is never probed. |
| **Predicted** ports | the peer's mapping is symmetric | `public port + delta × k` for k = 1, 2, 3, plus `--spray` ports either side of the first prediction (default 16 when needed, else 0). At most 256 targets. |

### 4.7 Step 3c — hole punching

Every **200 ms** a *Probe* is sent to every target. When a valid packet from the
peer arrives:

- **Peer → You works.** The packet's **real source address** becomes the
  peer's address from now on. If it matches a target, the path is named after
  it (`public`, `lan`, `predicted`); if not, it is `peer-reflexive` — the peer's
  NAT used a port nobody predicted, but since its packet got in, replies to
  that exact address will too.
- Probes are now sent only to that learned address, each carrying the
  **heard** flag ("your packets reach me"), and every received probe is
  answered at once.
- **You → Peer works** once the peer confirms it: a probe with the heard flag,
  or any ping/pong/result message (the peer only sends those after hearing us).

The phase ends when both directions work, or after `--punch-time` seconds. Every
5 seconds a "still trying" line is printed. On success, three extra heard-probes
are sent so the peer is sure to learn that its packets arrive too.

**Connected in N ms** is measured from the start of punching to the moment both
directions are confirmed. If the peer's first packet arrived before punching
started (for example while you were still pasting), this can show as 0 ms.

### 4.8 Step 3d — measuring

Once both directions work, each side runs the measurement independently and at
the same time:

1. Sends `--pings` *Ping* messages (default 20), one every `--interval` ms
   (default 100). Each carries a sequence number and the send time.
2. Answers every *Ping* from the peer with a *Pong* that echoes the sequence
   number and time, and counts distinct pings received.
3. After the last ping, waits until all pongs are back or for
   `max(1 s, 3 × highest RTT seen)`.
4. Sends its counters in a *Result* message every 300 ms until the peer's
   *Result* has arrived (the peer may have connected a little later and still
   be pinging; the hard limit is `pings × interval + 15 s`).
5. Stays a little longer (until 1.5 s pass without a packet, at most 5 s),
   still answering, so the peer can finish too.

§7 explains how the numbers are calculated.

### 4.9 The prediction

Before punching, both NAT types are compared:

| | Open / Full Cone | Restricted | Port Restricted / Sym. UDP FW | Symmetric | UDP Blocked |
|---|---|---|---|---|---|
| **Open / Full Cone** | Easy | Easy | Easy | Easy | Impossible |
| **Restricted** | Easy | Likely | Likely | Likely | Impossible |
| **Port Restricted / Sym. UDP FW** | Easy | Likely | Likely | **Difficult** | Impossible |
| **Symmetric** | Easy | Likely | **Difficult** | **Unlikely** | Impossible |
| **UDP Blocked** | Impossible | Impossible | Impossible | Impossible | Impossible |

Why:

- **Easy** — one side accepts packets from anyone, so the other side's first
  packet always gets in, from whatever port.
- **Likely** — both sides keep one public port per socket, so each knows where
  to send; simultaneous sending opens both NATs. Restricted ↔ Symmetric is also
  Likely because a Restricted NAT only checks the IP, so the Symmetric side's
  unpredictable port does not matter.
- **Difficult** — the Port Restricted side only accepts the exact port it sent
  to, and the Symmetric side's port toward it is unknown. Works only if port
  prediction guesses right.
- **Unlikely** — both ports are unknown to the other side. A relay (TURN) is
  usually needed.

If a side skipped detection (`--no-detect`), its type is assumed Symmetric when
its mapping varied in Step 2, otherwise Port Restricted.

The prediction is only a forecast. The lines below it in the report are what
actually happened.

### 4.10 Reading the report

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Peer-to-Peer Result
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  You        : 198.51.100.23:52749  Port Restricted NAT     ← your public address and NAT type
  Peer       : 203.0.113.80:39102  Port Restricted NAT      ← the peer's (from its code)
  Prediction : Likely                                       ← forecast, §4.9

  You  → Peer: works                                        ← the peer confirmed our packets
  Peer → You : works                                        ← we received the peer's packets
  Path       : 203.0.113.80:39102 (public), connected in 61 ms

  Round trip (your pings)
    Replies  : 20/20 (0% loss)                              ← pongs back / pings sent
    RTT      : min 61.7 ms / avg 61.8 ms / max 62.1 ms
    Jitter   : 0.1 ms
  One-way loss
    You → Peer: 0% (20/20 pings arrived)                    ← counted by the peer
    Peer → You: 0% (20/20 pings arrived)                    ← counted by us
  Peer's RTT : avg 61.9 ms, jitter 0.0 ms                   ← the peer's own measurement

  Verdict: Direct P2P works between these two networks.
```

Possible verdicts: two-way works; one-way only (in either direction); no path;
and a special note when both sides share a public IP but the router does not
support hairpin NAT (§10.2).

Exit status: **0** two-way path, **3** no two-way path, **1** error, **2** bad
usage.

---

## 5. The peer code, byte by byte

### 5.1 Example

This code was produced for public address `203.0.113.5:40122`, LAN address
`192.168.1.20:40122`, Port Restricted NAT, session token `0x5EC0DE42`:

```
NC1-0420C-QP0VS-1CP03-H0PEB-NG580-4A9SE-G0019-2A
```

Remove the `NC1-` prefix and the dashes, decode the 37 base32 characters, and
you get these 23 bytes:

```
01 | 04 | 06 | 5e c0 de 42 | cb 00 71 05  9c ba | c0 a8 01 14  9c ba | 00 00 | 52 25
```

| Offset | Bytes | Field | Value |
|---|---|---|---|
| 0 | `01` | Format version | 1 |
| 1 | `04` | Flags | bit 0 = IPv6 (no), bit 1 = symmetric mapping (no), bit 2 = has LAN address (**yes**) |
| 2 | `06` | NAT type | 6 = Port Restricted (0 Unknown, 1 UDP Blocked, 2 Open Internet, 3 Symmetric UDP Firewall, 4 Full Cone, 5 Restricted, 6 Port Restricted, 7 Symmetric) |
| 3–6 | `5e c0 de 42` | Session token | `0x5EC0DE42`, random each run |
| 7–10 | `cb 00 71 05` | Public IP | `203.0.113.5` |
| 11–12 | `9c ba` | Public port | `40122` |
| 13–16 | `c0 a8 01 14` | LAN IP (only if flag bit 2) | `192.168.1.20` |
| 17–18 | `9c ba` | LAN port | `40122` |
| 19–20 | `00 00` | Port delta (signed, 16-bit) | 0 |
| 21–22 | `52 25` | Check | low 16 bits of CRC32 over bytes 0–20 |

All multi-byte numbers are big-endian. With IPv6, each address takes 16 bytes
instead of 4.

### 5.2 Length

| Case | Bytes | Characters after `NC1-` |
|---|---|---|
| IPv4, with LAN address | 23 | 37 |
| IPv4, no LAN address | 17 | 28 |
| IPv6, with LAN address | 47 | 76 |

### 5.3 Why Crockford base32

- Only digits and capital letters, no symbols: survives chat apps, mail and
  being read aloud.
- No `I`, `L`, `O`, `U`: no confusion with `1` and `0`. When decoding, `I` and
  `L` are read as `1` and `O` as `0` anyway.
- Case does not matter.

The characters are grouped in fives with dashes for readability. When decoding,
dashes, spaces, tabs and line breaks are ignored, and the code is found even
inside other text (for example `Your code  : NC1-…` copied whole).

### 5.4 What the decoder rejects

| Problem | Message |
|---|---|
| No `NC1-` found | `no peer code found (it starts with NC1-)` |
| Invalid characters / too short | `peer code is too short or has invalid characters` |
| Wrong version byte | `not a valid peer code — check for typos …` |
| Cut off | `peer code is incomplete — was it cut off when copying?` |
| Checksum mismatch | `peer code checksum mismatch — check for typos` |
| Your own code | `That is your own code — paste the other side's.` |
| Peer uses the other IP version | `the peer is using IPv6 (-6) — both sides must use the same` |

The 16-bit check catches typos reliably. In a test of 229 400 single-character
typos (every substitution in 200 different codes), none decoded to different
data: the only changes accepted flip the unused padding bit of the last
character and decode to the identical code. Random multi-character corruption
gets through about 1 time in 65 536.

### 5.5 Codes are single-use

The session token and the public port belong to **one run**. When a run ends,
its port is closed and its token forgotten. A code from an earlier run points to
nothing — always swap codes from runs that are currently waiting.

---

## 6. The peer wire protocol

Every test packet starts with a 16-byte header:

```
 offset  size  field
   0      4    magic "NCPT"
   4      1    version (1)
   5      1    type: 1 Probe, 2 Ping, 3 Pong, 4 Result
   6      1    flags: bit 0 = "heard" (your packets reach me)
   7      1    reserved (0)
   8      4    from: sender's session token
  12      4    to:   receiver's session token
```

| Type | Body | Total size | Sent when |
|---|---|---|---|
| **Probe** | NAT type (1) + sequence (4) | 21 bytes | every 200 ms while punching; immediately in reply to a probe |
| **Ping** | sequence (4) + send time in µs (8) | 28 bytes | every `--interval` ms during measurement |
| **Pong** | echoed sequence (4) + echoed time (8) | 28 bytes | immediately for each ping |
| **Result** | pings sent, pongs received, pings received, RTT min/avg/max, jitter (7 × 4) | 44 bytes | every 300 ms after measuring, until the peer's Result arrives |

Rules on receipt:

- Anything that is not a valid message (wrong magic, version, type or length)
  is ignored. STUN keepalive replies arriving on the same socket are ignored
  this way.
- The `to` token must be ours. Once the peer is known, the `from` token must be
  the peer's. Packets from other sessions or old runs are therefore ignored.
- Before the peer is known (no code pasted yet), only a Probe addressed to our
  token is accepted; it teaches us the peer's token, address and NAT type.

The ping timestamp is the sender's own monotonic clock, echoed back unchanged,
so the two machines' clocks never need to agree.

---

## 7. Measurements and how they are computed

| Number | Definition |
|---|---|
| **RTT** | `time pong received − time ping sent`, per ping, in microseconds; min / avg / max over all answered pings |
| **Jitter** | mean absolute difference between consecutive RTT samples: `Σ |RTTᵢ − RTTᵢ₋₁| / (n − 1)`. (This is the simple mean, not RFC 3550's smoothed estimator.) |
| **Replies** | pongs received / pings sent. A missing reply means either the ping or the pong was lost. |
| **You → Peer loss** | `1 − (pings the peer received from you) / (pings you sent)`. The peer's count arrives in its Result message. |
| **Peer → You loss** | `1 − (pings you received from the peer) / (pings the peer sent)`. |
| **Connected in** | time from the start of punching until both directions were confirmed (§4.7). |

Round-trip loss alone cannot say *which* direction lost a packet. Because each
side counts the pings it received and tells the other, the report shows true
one-way loss. If the peer's Result never arrives (for example it was stopped),
the report says so and shows only the round-trip numbers.

Duplicated packets are counted once (sequence numbers are tracked), and pongs
with an unknown sequence number are ignored.

---

## 8. Which NAT pairs can connect, and who must paste

A side has to know the other's address to send first, and it has to send first
unless its own NAT accepts packets from anyone. So:

> **A side may skip pasting only if it accepts unsolicited packets**: Open
> Internet or Full Cone. Every other type must paste the peer's code (or get it
> with `--code`).

| You ↓ / Peer → | Open / Full Cone | Restricted / Port Restricted / Sym. UDP FW | Symmetric |
|---|---|---|---|
| **Open / Full Cone** | Either side pastes | **Only the peer** pastes your code | **Only the peer** pastes your code |
| **Restricted / Port Restricted / Sym. UDP FW** | **Only you** paste the peer's code | **Both** paste | **Both** paste; Difficult with Port Restricted |
| **Symmetric** | **Only you** paste | **Both** paste; Difficult with Port Restricted | **Both** paste; Unlikely |

Real example — two Port Restricted sides: side B pasted first and punched for
13 seconds (its probes were dropped by A's router, because A had not sent
anything to B yet). The moment A pasted B's code, A's first probe got through B's
NAT (B had already sent to A) and opened A's NAT for B's probes. A reported
"connected in 61 ms" — one round trip — and B "connected in 13455 ms", counted
from when B started.

---

## 9. JSON output reference

`--json` prints exactly one JSON object on stdout. Human-oriented text (the
peer code, prompts, progress, and the `-v` trace) goes to stderr, so
`nat_check --json | jq …` always receives valid JSON. Errors produce
`{"tool": …, "version": …, "error": "message"}` with exit status 1.

### 9.1 Detection

```json
{
  "tool": "nat_check",
  "version": "1.1.0",
  "ipVersion": 4,
  "natType": "port-restricted",
  "natTypeName": "Port Restricted NAT",
  "filteringTested": true,
  "tests": { "changeIpAndPort": "failed", "changePort": "failed" },
  "publicAddress": { "ip": "198.51.100.23", "port": 47791 },
  "localAddress": { "ip": "192.168.1.50", "port": 47791 },
  "timeMs": 6025,
  "servers": [
    {
      "host": "stun.schlund.de", "port": 3478, "ip": "192.0.2.20",
      "reachable": true,
      "mappedAddress": { "ip": "198.51.100.23", "port": 47791 },
      "latencyMs": 160,
      "alternateAddress": { "ip": "192.0.2.21", "port": 3479 },
      "rfc": 5780
    }
  ]
}
```

| Field | Values |
|---|---|
| `natType` | `unknown`, `udp-blocked`, `open-internet`, `symmetric-udp-firewall`, `full-cone`, `restricted`, `port-restricted`, `symmetric` |
| `tests.*` | `passed`, `failed`, `untested`, `not-run` |
| `publicAddress`, `localAddress`, `mappedAddress`, `alternateAddress` | `{ip, port}` or `null` |
| `rfc` | `3489` or `5780`, present only with an alternate address |
| `software` | present when the server sent `SOFTWARE` |

### 9.2 Peer test

```json
{
  "tool": "nat_check",
  "version": "1.1.0",
  "mode": "peer",
  "ipVersion": 4,
  "detection": { "...": "same fields as 9.1, when detection ran" },
  "me":   { "natType": "port-restricted", "symmetricMapping": false,
            "publicAddress": {"ip": "198.51.100.23", "port": 52749},
            "localAddress":  {"ip": "192.168.1.50",  "port": 52749}, "portDelta": 0 },
  "myCode": "NC1-…",
  "peer": { "...": "same shape as me, or null" },
  "prediction": { "verdict": "likely", "reason": "…" },
  "targets": 1,
  "outbound": true,
  "inbound": true,
  "connected": true,
  "path": "public",
  "peerAddress": { "ip": "203.0.113.80", "port": 39102 },
  "connectMs": 61,
  "mine":   { "pingsSent": 20, "pongsReceived": 20, "pingsReceived": 20,
              "rttMinMs": 61.70, "rttAvgMs": 61.80, "rttMaxMs": 62.10, "jitterMs": 0.10 },
  "theirs": { "...": "the peer's counters, same shape" },
  "lossToPeerPct": 0,
  "lossFromPeerPct": 0
}
```

| Field | Values / meaning |
|---|---|
| `prediction.verdict` | `easy`, `likely`, `difficult`, `unlikely`, `impossible` |
| `path` | `public`, `lan`, `predicted`, `peer-reflexive`, or `""` if no path |
| `outbound` / `inbound` | you → peer / peer → you |
| `mine`, `theirs`, loss fields | present only when `connected`; `theirs` and the loss fields only if the peer's Result arrived |
| `connectMs` | `null` when not connected |

---

## 10. Troubleshooting

### 10.1 "still trying… is the peer running too?"

- **The peer has not pasted yet.** If neither side is Open/Full Cone, both
  must paste (§8). The side that pasted first keeps trying; it connects within
  one round trip of the other side pasting.
- **Stale code.** The code must come from the peer's *current* run (§5.5).
- **The peer's run already ended.** Both must be running at the same time;
  `--punch-time` (default 60 s) limits how long each side tries.

### 10.2 Both machines are behind the same router

Both sides then show the **same public IP**. nat_check uses the LAN address in
that case, and the test shows the LAN path (RTT close to 0) — it says nothing
about NAT traversal. With `--no-lan`, packets have to go out to the router's
public IP and back in ("hairpin" NAT); many home routers do not support that,
and the report then explains that this does not reflect two different networks.
For a real test, put one side on another network (a server, a phone hotspot, a
friend's machine).

### 10.3 Same router, different subnets, VPN links, host firewalls

A machine with several interfaces may reach the peer's LAN through a different
interface (and so a different source address) than the one in its code. Example
found while testing: a PC reaching a VM's subnet over a PPP/VPN link
(`10.20.50.10`) while the VM reached the PC over the normal LAN
(`192.168.1.50`). Each side's stateful firewall (ufw on the VM, iptables on the
PC) then saw the other's packets arrive from an address it never sent to, and
dropped them; a raw UDP test with the *same* address pair in both directions
worked. Today the code carries only the default-route LAN address, so this
setup reports "no path". Work-arounds: test across the internet instead, or
allow the UDP port in the host firewall.

### 10.4 Cloud servers

A cloud VM usually has a private address on its interface and a public address
mapped to it by the provider, so it shows as a NAT (Full Cone if the cloud
firewall / security list allows inbound UDP, otherwise Port Restricted). It is
never "Open Internet" there, even with every port open, because the public IP is
not on the machine. A server whose public IP *is* on its interface and whose
firewall allows UDP shows as Open Internet, and peers can reach it without
pasting anything on the server.

### 10.5 Carrier-grade NAT (CGNAT) and mobile networks

Mobile carriers and some ISPs add another NAT (public IP in `100.64.0.0/10` on
the router, or a shared IP). These are often Symmetric. Expect "Difficult" or
"Unlikely" toward Port Restricted / Symmetric peers; port prediction (`--spray`)
helps only if the carrier allocates ports sequentially.

### 10.6 "Filtering was NOT fully tested"

No server with a working second address was usable (§3.6). The NAT type shown
is the most cautious one consistent with what was measured. Try
`--server <host>[:port]` with an RFC 5780 server, or a larger `--timeout` on a
slow network.

### 10.7 IPv6

`-6` runs everything over IPv6. Without an IPv6 route nat_check stops with an
error. Most IPv6 hosts have no NAT (Open Internet or Symmetric UDP Firewall);
few public servers offer a second IPv6 address, so filtering tests are often
untested. Both sides of a peer test must use the same IP version.

### 10.8 Static builds crash on DNS

A statically linked **glibc** binary still loads the system's NSS plugins for
DNS and can crash; the configure step warns about it. Release binaries are built
with **musl** (Alpine) and are not affected.

### 10.9 Getting a trace

Run with `-v` on both sides. Detection prints every STUN request and reply;
peer mode additionally prints the punch targets, keepalives, the first packet
from the peer and the moment the peer confirms our packets.

---

## 11. Security and privacy

- **What the code reveals**: your public IP and port, your LAN IP and port, and
  your NAT type. Share it only with the person you are testing with.
- **Session tokens**: each run picks a random 32-bit token. Packets whose
  `to`/`from` tokens do not match are ignored, so other traffic, other sessions
  and old runs cannot interfere. The token is not a cryptographic secret: anyone
  who sees your code could send packets to your test socket for the duration of
  the run (they would only affect the measurement).
- **Traffic sent**: a few STUN requests, probes every 200 ms during punching (to
  at most 256 targets when port prediction is active), and the pings. Nothing
  is sent to a LAN address unless both sides share a public IP.
- **Nothing is relayed or logged** by nat_check. The only third parties
  contacted are the public STUN servers (they see your public IP, as any website
  would).
- **Input handling**: the STUN and peer parsers check every length against the
  bytes actually received; both are fuzzed in the unit tests under ASan/UBSan.

---

## 12. Limitations

- **No relay.** If no direct path exists (typically Symmetric ↔ Symmetric),
  nat_check reports it but cannot fall back to relaying through a server.
- **One LAN address per code.** Multi-homed hosts may need a different local
  address (§10.3).
- **No rendezvous server.** Codes are exchanged by hand.
- **Classic types only.** Mapping and filtering are summarised as RFC 3489
  types; separate RFC 4787 mapping behaviours (address-dependent vs
  address-and-port-dependent) are both reported as Symmetric.
- **Port prediction is simple**: a fixed delta and a symmetric spray window. NATs
  with random port allocation defeat it.
- **Public servers change.** The built-in STUN servers are third-party services;
  some disappear or stop answering `CHANGE-REQUEST` over time.

---

## 13. Source map

| File | Role |
|---|---|
| `src/main.cpp` | Command line, `detect` / `peer` dispatch, exit statuses |
| `src/nat_detector.*` | Detection phases, safeguards and classification (§3) |
| `src/stun_client.*` | Concurrent STUN transactions, retransmission, matching (§2.4) |
| `src/stun.*` | STUN message builder and parser |
| `src/peer.*` | Peer test: discovery, code exchange, punching, measuring, report (§4) |
| `src/peer_proto.*` | Peer code, wire messages, statistics, prediction, targets — pure functions (§5–7) |
| `src/udp_socket.*` | UDP socket (IPv4/IPv6), parallel DNS, local address lookup |
| `src/address.*` | IP:port type, `host:port` parsing |
| `src/output.*` | Human-readable result, usage text, detection JSON |
| `src/json.*` | Minimal JSON writer |
| `src/term.*` | Colour handling (strips ANSI codes when disabled) |
| `src/crc32.*` | CRC32 for FINGERPRINT and the code check |
| `tests/*.cpp` | Offline unit tests (`ctest --test-dir build`) |
| `tests/peer_e2e.sh` | Two-process peer test on one host |

---

## 14. Glossary and references

| Term | Meaning |
|---|---|
| **Mapping** | The NAT's record linking an inside IP:port to a public IP:port |
| **Mapped / public address** | The address the outside world sees for your socket |
| **Filtering** | The NAT's rule for which inbound packets are allowed through a mapping |
| **Hole punching** | Both sides sending to each other so each NAT opens for the other |
| **Hairpin NAT** | A router forwarding a packet sent to its own public IP back inside |
| **Peer-reflexive address** | A peer's address learned from the source of its packet, not from its code |
| **Port prediction** | Guessing the next public port a symmetric NAT will assign |
| **RTT** | Round-trip time |
| **Jitter** | Variation in RTT between consecutive packets |
| **TURN** | A relay server used when no direct path exists (RFC 8656) |
| **CGNAT** | Carrier-grade NAT: an extra NAT run by the ISP or mobile carrier |

References:

- [RFC 3489](https://datatracker.ietf.org/doc/html/rfc3489) — STUN (classic), NAT types
- [RFC 4787](https://datatracker.ietf.org/doc/html/rfc4787) — NAT behavioural requirements for UDP (mapping / filtering terms)
- [RFC 5389](https://datatracker.ietf.org/doc/html/rfc5389) — STUN
- [RFC 5769](https://datatracker.ietf.org/doc/html/rfc5769) — STUN test vectors
- [RFC 5780](https://datatracker.ietf.org/doc/html/rfc5780) — NAT behaviour discovery using STUN
- [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445) — ICE (how WebRTC gathers and checks address candidates)
- [RFC 8656](https://datatracker.ietf.org/doc/html/rfc8656) — TURN relays
- [Crockford base32](https://www.crockford.com/base32.html)
