# How nat_check works

A command-line tool for Linux that tells you what kind of NAT sits between your machine and the internet, and whether two machines on different networks can talk to each other directly. For the first part it sends STUN Binding Requests to a pool of public STUN servers, compares the public address each one sees, and asks the servers that support it to answer from a different IP or port to find out what the NAT lets back in. For the second, `nat_check peer` runs on both machines, the two people swap a short code, and the tool hole-punches between them and measures the path. For more than two, `nat_check group` opens a chat room for up to 8 networks that is also a live test of every direct path between them. One static binary, no dependencies, no configuration file, and test traffic is never relayed.

## Example run

A detection with `-v` (the per-phase log is shown under [Reading the verbose log](#reading-the-verbose-log)):

```plain
  ╔═══════════════════════════════════════╗
  ║            NAT Type Checker           ║
  ║   RFC 3489 / RFC 5389 / RFC 5780      ║
  ╚═══════════════════════════════════════╝
  v1.1.0-10-gf00f92d

  STUN servers : 6 for mapping, 6 for filtering tests (see --help)
  IP version   : IPv4
  Timeout      : 2000 ms

  Running detection...
  ...

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Server Probe Summary
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ✓ stun.l.google.com:19302        mapped=203.0.113.45:38988       10ms
  ✓ stun.cloudflare.com:3478       mapped=203.0.113.45:38988        2ms
  ✗ stun.antisip.com:3478          no reply
  ✓ stun.schlund.de:3478           mapped=203.0.113.45:38988      160ms  RFC 5780
  ✓ stun.voipbuster.com:3478       mapped=203.0.113.45:38988      139ms  RFC 3489
  ✗ stun.ekiga.net:3478            no reply
  ✓ stun.sipgate.net:3478          mapped=203.0.113.45:38988      146ms  RFC 5780
  ✓ stun.voip.blackberry.com:3478  mapped=203.0.113.45:38988       45ms

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  NAT Detection Result
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  NAT Type   : Port Restricted NAT
  Description: Like Restricted NAT but also restricts by port.
               P2P possible with hole-punching in most cases.

  Public IP  : 203.0.113.45:38988
  Local IP   : 192.168.1.100:38988
  Filtering  : Test II blocked, Test III blocked
  Time       : 6025 ms

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  P2P / Gaming Compatibility:
  ◑ Moderate — Hole-punching typically works
```

And a peer test between a home PC and a cloud VM (the report from the home side; the full walkthrough is in [The peer-to-peer test](#the-peer-to-peer-test)):

```plain
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Peer-to-Peer Result
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  You        : 203.0.113.45:52749  Port Restricted NAT
  Peer       : 198.51.100.80:39102  Port Restricted NAT
  Prediction : Likely

  You  → Peer: works
  Peer → You : works
  Path       : 198.51.100.80:39102 (public), connected in 61 ms

  Round trip (your pings)
    Replies  : 20/20 (0% loss)
    RTT      : min 61.7 ms / avg 61.8 ms / max 62.1 ms
    Jitter   : 0.1 ms
  One-way loss
    You → Peer: 0% (20/20 pings arrived)
    Peer → You: 0% (20/20 pings arrived)
  Peer's RTT : avg 61.9 ms, jitter 0.0 ms

  Verdict: Direct P2P works between these two networks.
```

> [!NOTE]
> The public, local and peer addresses in this document are placeholders (`203.0.113.0/24` and `198.51.100.0/24` are documentation ranges). The STUN server names and addresses, the timings and the peer measurements are from real runs on 2026-12-02.

---

## Features

- Classifies the connection as **Open Internet**, **Symmetric UDP Firewall**, **Full Cone**, **Restricted**, **Port Restricted**, **Symmetric**, or **UDP Blocked**
- Speaks all three STUN generations from one code path: RFC 3489 `CHANGED-ADDRESS`, RFC 5389 Magic Cookie / `XOR-MAPPED-ADDRESS` / `FINGERPRINT`, and RFC 5780 `OTHER-ADDRESS`
- Probes every server **in parallel** and runs Tests II and III together, so a typical run takes about 6 s instead of 25 s
- Matches replies by **transaction ID**, so a late or stray packet never counts as an answer
- Compares mappings only across servers with **different IP addresses**, since that is what tells a symmetric NAT apart from a cone NAT
- Checks that a `CHANGE-REQUEST` was really honoured by looking at where the reply came from, not just that a reply arrived
- Refuses to use a server whose second address was already contacted (that would fake a Full Cone result), and only counts a timeout as "blocked" when the server's second address is proven alive
- Says so when filtering could not be tested, instead of passing a guess off as a measurement
- **IPv6** (`-6`) and **JSON** output (`--json`) for scripts and monitoring
- **`nat_check peer`**: hole punching between two networks with a copy-paste code, a prediction from both NAT types, a per-direction verdict, RTT, jitter and **one-way** packet loss
- Port prediction for Symmetric peers, STUN keepalives while you wait, and LAN addresses only between machines that share a public IP
- **`nat_check group`**: a plain-text chat room for up to 8 networks that hole-punches every pair and keeps measuring while you chat; `/status` shows the path, RTT, jitter and one-way loss of every pair. Members join and leave at any time, with a short room code through a small introduction server (`nat_check serve`), or with an NC1- group code and no server at all
- `--hide-ip` masks every IPv4 and IPv6 address on screen, for screenshots and demos
- Hand-written STUN encoder/decoder and CRC-32, checked against the RFC 5769 test vectors and fuzzed under AddressSanitizer; only the C++17 standard library and POSIX sockets
- Prebuilt fully static x86_64 binary (musl, built in Alpine) on every tagged release

---

## Background: what "NAT type" means

A NAT that does port translation keeps a table of **mappings**: when a packet leaves from your `192.168.1.100:5000`, the NAT picks a public `IP:port` for it and remembers the pair, so replies can be sent back in. Two separate questions decide how friendly that NAT is to peer-to-peer traffic:

1. **Mapping**: does the NAT reuse the same public port for your socket no matter where you send to, or does each destination get its own?
2. **Filtering**: once a mapping exists, who is allowed to send packets into it?

RFC 3489 named four combinations of these, plus the "symmetric UDP firewall" for a host that has a public IP but filters like a Port Restricted NAT. RFC 4787 later replaced those names with separate mapping and filtering terms, and RFC 5780 describes a test for each, but the old names are still what games, consoles and most tools show. nat_check uses the old names:

| nat_check result | Mapping (RFC 4787 term) | Filtering (RFC 4787 term) | Who can send into the mapping |
|---|---|---|---|
| **Open Internet** | none (public IP, no translation) | none | anyone |
| **Full Cone** | endpoint-independent | endpoint-independent | anyone |
| **Restricted** | endpoint-independent | address-dependent | any port on an IP you have sent to |
| **Port Restricted** | endpoint-independent | address-and-port-dependent | only the exact `IP:port` you have sent to |
| **Symmetric** | address-dependent or address-and-port-dependent | not tested | only the destination, and each destination has its own public port |
| **Symmetric UDP Firewall** | none (public IP, no translation) | address-and-port-dependent | only the exact `IP:port` you have sent to |

The program's own verdict on each type:

| Result | What nat_check prints |
|---|---|
| Open Internet, Full Cone | ● Excellent — Open/Full Cone allows easy P2P |
| Symmetric UDP Firewall, Restricted, Port Restricted | ◑ Moderate — Hole-punching typically works |
| Symmetric | ○ Poor — Symmetric NAT; relay (TURN) often needed |
| UDP Blocked | ✗ None — UDP blocked; no P2P possible |

### Hole punching

Two machines behind restricted NATs can still talk directly. If **both** send to the other's public `IP:port`, each outgoing packet creates the state in the sender's own NAT that lets the other side's packets in:

```mermaid
sequenceDiagram
    participant A as Machine A
    participant NA as A's NAT<br/>(port restricted)
    participant NB as B's NAT<br/>(port restricted)
    participant B as Machine B
    A->>NA: probe to B's public IP:port
    Note over NA: remembers "A talked to B"
    NA->>NB: forwarded
    Note over NB: B never sent to A: dropped
    B->>NB: probe to A's public IP:port
    Note over NB: remembers "B talked to A"
    NB->>NA: forwarded
    Note over NA: A sent to exactly this IP:port: let in
    NA->>A: delivered
    A->>NA: next probe
    NA->>NB: forwarded
    Note over NB: now let in
    NB->>B: delivered
```

That only works when each side knows the **real** public `IP:port` of the other. With a Symmetric NAT the port a STUN server saw is not the port the peer will see, so the guess is wrong; that is why the mapping behaviour matters so much, and why traffic between two Symmetric NATs usually needs a relay.

---

## STUN, the part nat_check uses

### Three RFC generations

| RFC | Status | What nat_check takes from it |
|---|---|---|
| [RFC 3489](https://www.rfc-editor.org/info/rfc3489) (2003) | Obsoleted by RFC 5389 | `CHANGE-REQUEST`, `CHANGED-ADDRESS`, `SOURCE-ADDRESS`, and the classification steps in §10.1 |
| [RFC 5389](https://www.rfc-editor.org/info/rfc5389) (2008) | Obsoleted by RFC 8489; updated by RFC 7350 and RFC 8553 | Magic Cookie, `XOR-MAPPED-ADDRESS` (IPv4 and IPv6), `SOFTWARE`, `FINGERPRINT` |
| [RFC 8489](https://www.rfc-editor.org/info/rfc8489) (2020) | Current STUN standard | The same header, attribute codes and `FINGERPRINT` algorithm as RFC 5389 |
| [RFC 5780](https://www.rfc-editor.org/info/rfc5780) (2010) | Experimental; updated by RFC 8553 | `CHANGE-REQUEST` defined again on top of modern STUN, `OTHER-ADDRESS`, `RESPONSE-ORIGIN` |
| [RFC 5769](https://www.rfc-editor.org/info/rfc5769) (2010) | Informational | Test vectors the parser is checked against |
| [RFC 4787](https://www.rfc-editor.org/info/rfc4787) (2007) | BCP 127; updated by RFC 6888 and RFC 7857 | The mapping and filtering terms in the table above |

What matters in practice is which kind of server answers:

- **RFC 3489 servers** honour `CHANGE-REQUEST` and advertise their second address in `CHANGED-ADDRESS`.
- **RFC 5780 servers** do the same and advertise it in `OTHER-ADDRESS`.
- **Plain RFC 5389 / 8489 servers** only answer "what is my address". They reply from the same address as if `CHANGE-REQUEST` were not there. Google and Cloudflare are of this kind.

Only the first two kinds can tell the cone types apart, which is why nat_check keeps a separate server list for that part.

### Message header

Every STUN message starts with the same 20-byte header (RFC 8489 §5):

```plain
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0 0|     STUN Message Type     |         Message Length        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Magic Cookie (0x2112A442)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                    Transaction ID (96 bits)                   |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

nat_check always writes the Magic Cookie, even to old servers. That works because in RFC 3489 those four bytes were simply the start of a 128-bit transaction ID, which the server copies back unchanged. The other 12 bytes are random, and every response is checked against them.

After the header come the attributes, each a 2-byte type, a 2-byte length and a value padded to a multiple of 4 bytes. The ones nat_check knows:

| Code | Attribute | Defined in | How nat_check uses it |
|---|---|---|---|
| `0x0001` | `MAPPED-ADDRESS` | RFC 3489 | Public address (plain form, from old servers) |
| `0x0003` | `CHANGE-REQUEST` | RFC 3489, RFC 5780 §7.2 | **Sent** in Tests II and III; flag `0x04` = change IP, `0x02` = change port |
| `0x0004` | `SOURCE-ADDRESS` | RFC 3489 | Parsed, not used |
| `0x0005` | `CHANGED-ADDRESS` | RFC 3489 | Marks a server as able to run Tests II and III |
| `0x0020` | `XOR-MAPPED-ADDRESS` | RFC 5389 / 8489 | Public address (XOR-encoded form) |
| `0x8022` | `SOFTWARE` | RFC 5389 / 8489 | Shown in the `-v` log and the JSON output, for example `[Coturn-4.5.2 'dan Eider']` |
| `0x8028` | `FINGERPRINT` | RFC 5389 / 8489 | **Sent** on every request; checked on replies and shown as `[FP✓]` |
| `0x802b` | `RESPONSE-ORIGIN` | RFC 5780 | Parsed, not used |
| `0x802c` | `OTHER-ADDRESS` | RFC 5780 | Same role as `CHANGED-ADDRESS` |

### Building a request

A plain Binding Request is 28 bytes: the header plus `FINGERPRINT`. A Test II or III request is 36 bytes, with an 8-byte `CHANGE-REQUEST` in between. `FINGERPRINT` has to be the last attribute, and its CRC also covers the header, length field included, so the order of the steps matters:

1. Write the header: type `0x0001`, the cookie and the transaction ID.
2. If there is a `CHANGE-REQUEST`, append it and update the message length.
3. For `FINGERPRINT`, first set the length to include the 8 bytes about to be added, then compute the CRC-32 of everything so far, XOR it with `0x5354554e` (ASCII `STUN`), and append it.

The CRC is the common reflected CRC-32 (polynomial `0xEDB88320`, the one zlib and Ethernet use), computed bit by bit in `crc32.cpp` without a lookup table. The messages are only a few dozen bytes long.

### Parsing a response

`parseResponse()` drops anything shorter than 20 bytes, anything that is not a Binding Success Response (`0x0101`), and anything whose transaction ID does not match the request. It then checks the header's length field against the number of bytes that actually arrived: a datagram that claims to be longer than it is gets dropped, so a truncated or hostile packet cannot make the parser read past the receive buffer. (The first version trusted the length field; the fuzz test in the new unit tests found that on its first run.) Then it walks the attributes, stops if one claims to be longer than what is left, and skips the padding after each one.

Addresses come as 1 reserved byte, 1 family byte (`0x01` IPv4, `0x02` IPv6), the port and 4 or 16 address bytes; an attribute shorter than its family needs is ignored. `XOR-MAPPED-ADDRESS` exists because some NATs and middleboxes rewrite anything inside a packet that looks like their own public address. The port is XORed with the top 16 bits of the cookie; an IPv4 address with the cookie, an IPv6 address with the cookie followed by the 12-byte transaction ID. Both sit right after each other in the header (bytes 4 to 19), so the code XORs the address with the header bytes directly:

```cpp
uint16_t port = static_cast<uint16_t>((attr[2] << 8) | attr[3]);
uint8_t  ip[16];
std::memcpy(ip, attr + 4, alen);
if (xorMapped) {
	port ^= static_cast<uint16_t>(STUN_MAGIC_COOKIE >> 16);
	for (size_t i = 0; i < alen; ++i) ip[i] ^= header[4 + i]; // cookie (+ txId)
}
```

Separately from the STUN contents, `recvfrom()` tells nat_check which `IP:port` the reply packet actually came from. That value is what Tests II and III are judged on.

### Many requests at once

All STUN traffic goes through one small engine, `runTransactions()` in `stun_client.cpp`:

- Many requests are in flight **at the same time on one socket**, each with its own random transaction ID.
- A reply is matched to its request by that ID, not by order, so a late reply to an earlier request, or any other stray packet, can never be mistaken for an answer.
- A request is retransmitted with exponential backoff: with the default 2000 ms timeout it is sent at **0, 250, 750 and 1750 ms** (the interval starts at 250 ms, doubles, and is capped at 1 s).
- Waiting uses `poll()` rather than `select()` (which breaks for descriptors above 1023), resumes after signals, and ignores the `ECONNREFUSED` errors that ICMP "port unreachable" messages cause on Linux.
- Hostnames are resolved **once, in parallel** (one thread per lookup), and every request to a server goes to that one address. Several public servers have more than one A record, so looking the name up again for each packet could send a request to one address and compare the reply with another.

---

## How detection works

### Overview

```mermaid
flowchart TD
    A([Start]) --> R{Route to the<br/>internet?}
    R -- no --> ERR[Error: no route]
    R -- yes --> B[Phase 1: probe every<br/>server in parallel]
    B --> C{Any server<br/>replied?}
    C -- no --> UDP[UDP Blocked]
    C -- yes --> D{Public IP ==<br/>local IP?}
    D -- yes --> T[Test II]
    T --> TR{Passed?}
    TR -- yes --> OPEN[Open Internet]
    TR -- "no, or untested" --> FW[Symmetric UDP<br/>Firewall]
    D -- no --> E[Phase 2: compare public<br/>IP:port across servers]
    E --> F{Same on<br/>every server?}
    F -- no --> SYM[Symmetric NAT]
    F -- yes --> G([Phase 3])
    classDef start fill:#34708f,stroke:#7fb6d6,color:#fff
    classDef step fill:#1f8a7c,stroke:#54cdbb,color:#fff
    classDef gate fill:#615873,stroke:#a89bbd,color:#fff
    classDef data fill:#97703f,stroke:#d4ab74,color:#fff
    classDef discord fill:#5865f2,stroke:#a5adff,color:#fff
    classDef idle fill:#4a4a55,stroke:#8a8a99,color:#fff
    classDef fail fill:#d05c40,stroke:#f3937c,color:#fff
    class A,G start
    class B,E,T step
    class R,C,D,F,TR gate
    class OPEN discord
    class FW data
    class SYM,UDP,ERR fail
```

Phase 3 then decides between the cone types:

```mermaid
flowchart TD
    G([Phase 3]) --> P[Pick up to 3 servers whose<br/>second address is untouched]
    P --> H{Any usable<br/>server?}
    H -- no --> PRU[Port Restricted NAT<br/>not tested]
    H -- yes --> I[Tests II and III<br/>at the same time]
    I --> J{Test II reply from<br/>another IP?}
    J -- yes --> FULL[Full Cone NAT]
    J -- no --> L{Test III reply from<br/>another port?}
    L -- yes --> RC[Restricted NAT]
    L -- no --> V[Verify: does the changed<br/>address answer at all?]
    V -- yes --> PRC[Port Restricted NAT]
    V -- no --> PRU
    classDef start fill:#34708f,stroke:#7fb6d6,color:#fff
    classDef step fill:#1f8a7c,stroke:#54cdbb,color:#fff
    classDef gate fill:#615873,stroke:#a89bbd,color:#fff
    classDef data fill:#97703f,stroke:#d4ab74,color:#fff
    classDef discord fill:#5865f2,stroke:#a5adff,color:#fff
    classDef idle fill:#4a4a55,stroke:#8a8a99,color:#fff
    classDef fail fill:#d05c40,stroke:#f3937c,color:#fff
    class G start
    class P,I,V step
    class H,J,L gate
    class FULL discord
    class RC,PRC data
    class PRU idle
```

### One socket for every test

Every detection request goes out through a single UDP socket, bound once to a port the kernel picks. This matters: a NAT keys its mappings on your local `IP:port`, so the comparison in Phase 2 only means something if all requests leave from the same local port. With a new socket per server, each server would see a fresh mapping and every NAT would look symmetric.

### Route check

To find the local address, nat_check opens a second UDP socket and `connect()`s it to `8.8.8.8:53` (or `[2001:4860:4860::8888]:53` with `-6`). On a UDP socket, `connect()` sends nothing; it only makes the kernel pick a route and a source address, which `getsockname()` then reads back. If there is no route at all, for example `-6` on a machine without IPv6, the run stops with an error instead of reporting "UDP Blocked".

### Phase 1: every server, in parallel

The candidate list is your `--server` entries first, then the built-in mapping pool, then the built-in filtering pool, with duplicates removed. All names are resolved in parallel, and a server is skipped when it resolves to an `IP:port` already on the list: two hostnames that point at the same machine always see the same public port, even through a symmetric NAT, because to the NAT they are the same destination.

One plain Binding Request then goes to every remaining server at once. Each reply records the public address, the latency, the `SOFTWARE` name, and whether the server advertises a second address, so there is no separate round to look for test-capable servers. If no server replies at all, the result is **UDP Blocked**; if no name resolves, nat_check reports a DNS error instead.

### Open Internet check

If the local IP equals the public IP from the first server that replied, there is no NAT. Only the IP is compared, not the port, as in RFC 3489 §10.1. No NAT does not mean nothing filters incoming packets, so Test II follows: if a reply from the server's other IP and port gets in, the result is **Open Internet**; otherwise **Symmetric UDP Firewall**, which for peer-to-peer behaves like a Port Restricted NAT without the address translation.

### Phase 2: symmetric or cone

The public `IP:port` from each server that replied is compared with the first one. If the IP **or** the port differs for any of them, the NAT gave different destinations different mappings: **Symmetric NAT**, and Phase 3 is skipped. With only one server reachable there is nothing to compare; `-v` then warns `Only one server answered — Symmetric NAT cannot be ruled out` and the run carries on.

### Phase 3: which cone

The cone types share the same mapping behaviour and differ only in filtering. So the test is to ask a server to reply from somewhere else and see whether that reply gets through.

```mermaid
sequenceDiagram
    participant C as nat_check
    participant N as Your NAT
    participant A as Server<br/>IP 1, port 1
    participant P as Server<br/>IP 1, port 2
    participant B as Server<br/>IP 2, port 2
    C->>N: Phase 1: Binding Request
    N->>A: from public IP:port
    A-->>C: reply with OTHER-ADDRESS = IP 2, port 2
    C->>N: Test II: CHANGE-REQUEST (IP + port)
    C->>N: Test III: CHANGE-REQUEST (port only)
    N->>A: both forwarded
    B-->>N: Test II reply from IP 2, port 2
    Note over N: Full Cone lets it in,<br/>Restricted and Port Restricted drop it
    P-->>N: Test III reply from IP 1, port 2
    Note over N: Restricted lets it in,<br/>Port Restricted drops it
```

- **Test II** asks for a change of IP and port. It passes when the reply's source IP differs from the IP the request was sent to: the NAT let in a packet from an address you never sent to, so **Full Cone**.
- **Test III** asks for a change of port only. It passes when the reply comes from the same IP but a different port: the NAT accepts other ports on an IP you have talked to, so **Restricted**.
- If neither passed, the result is **Port Restricted**.
- A reply from the *original* address means the server ignored the flags; it does not count either way. Checking the reply's source address, not just whether a reply arrived, is the important part: a server that ignores `CHANGE-REQUEST` answers from the address you sent to, which every cone NAT lets in, and a tool that only waited for any reply would report every cone NAT as Full Cone.

Three rules keep the result honest:

**1. Never use a server whose second address was already contacted.** Up to three servers with a second address are used. Phase 1 sent a packet to every server's primary address. If one server's *second* address happens to be another server's primary address (some operators run several hostnames on neighbouring IPs), our own NAT already has a hole open for it, and the reply would get in no matter how the NAT filters. So for Test II a server is skipped if anything was sent to its second IP; for Test III, if anything was sent to its primary IP on its second port.

**2. Tests II and III run at the same time.** Neither sends to a new address; both go to each server's primary address. So neither can open a hole for the other, and running them together saves a whole timeout.

**3. A timeout only counts if the other address is alive.** A missing reply means either "my NAT dropped it" or "the server's second address is dead". After all filtering tests are done, nat_check sends a plain request to the address each missing reply should have come from. If it answers, the NAT really blocked the test reply (**failed**); if not, the test is **untested**. These requests go out last on purpose: sent earlier, they would open the very holes the tests are checking. On 2026-12-02 this caught `stun.sipgate.net`, whose `OTHER-ADDRESS` never answers; without the check it would have looked like a strict NAT.

The outcomes combine like this:

| Test II | Test III | Result | Marked as tested |
|---|---|---|---|
| passed | not needed | **Full Cone NAT** | yes |
| failed | passed | **Restricted NAT** | yes |
| untested | passed | **Restricted NAT** (could also be Full Cone) | no |
| any | failed | **Port Restricted NAT** | yes |
| failed or untested | untested | **Port Restricted NAT**, the most cautious answer | no |

### How long it takes

Each round lasts at most `--timeout` (2000 ms by default) and ends early once every request has an answer. A Port Restricted result, the common one on home connections, takes three rounds: Phase 1 (which usually waits out the timeout because some public servers are down), Tests II and III, and the verification. That is about **6 seconds**; the first version of nat_check took 25 s for the same result, because it tried servers one at a time and waited for each timeout in turn. Full Cone and Symmetric results need fewer rounds.

---

## The peer-to-peer test

`nat_check peer` answers a different question: can a program on network A and a program on network B exchange UDP packets **directly**, and how good is that path? It reports each direction separately, the path that worked, RTT, jitter and one-way packet loss. Nothing is relayed: public STUN servers are only used, exactly as a game or a WebRTC call would use them, to learn each side's own public address. The two people swap that information themselves as a short **peer code**.

### Running it

Run it on both machines at roughly the same time. Each side prints a code; send yours to the other person (chat, mail, anything) and paste theirs at the `>` prompt, or pass it with `--code`:

```plain
  Step 1/3 — detecting this network's NAT type...
  NAT type   : Port Restricted NAT
  Step 2/3 — finding this socket's public address...
  Public     : 198.51.100.80:39102
  Local      : 10.0.0.5:39102

  Your code  : NC1-0420C-QP0VS-1CP03-H0PEB-NG580-4A9SE-G0019-2A
  Send it to the other side and get theirs. Both must run at the same time.

  Step 3/3 — connecting
  Paste the peer's code and press Enter (or wait — if the peer can reach you, no paste is needed)
  > NC1-…the other side's code…

  Peer       : 203.0.113.45:52749  (Port Restricted NAT)
  Prediction : Likely — both sides keep one mapping per socket; simultaneous hole punching should work

  Hole punching (1 target, up to 60 s)...
  ... still trying (54 s left; is the peer running too?)
  ... still trying (49 s left; is the peer running too?)
  Measuring: 20 pings every 100 ms...
```

That is the cloud side of the run at the top of this document. It pasted first and kept punching for about 13 seconds, with every probe dropped by the home router, until the home side pasted the cloud's code. The home side's first probe got through at once, and both sides connected one round trip later.

```mermaid
sequenceDiagram
    participant A as Side A
    participant S as STUN servers
    participant B as Side B
    A->>S: Step 1: NAT type detection
    B->>S: Step 1: NAT type detection
    A->>S: Step 2: what is my public IP:port?
    B->>S: Step 2: what is my public IP:port?
    Note over A,B: Both print a code. The people swap them.
    loop every 200 ms until both directions work
        A->>B: Probe
        B->>A: Probe
    end
    loop 20 times, 100 ms apart
        A->>B: Ping
        B-->>A: Pong
        B->>A: Ping
        A-->>B: Pong
    end
    A->>B: Result (my counters)
    B->>A: Result (my counters)
```

### Step 1: NAT type detection

The full detection above runs on its own socket (skip it with `--no-detect`). The result goes into the code so the other side can predict the outcome, and if UDP is blocked the test stops here.

### Step 2: this socket's public address

A **new** socket is opened for the test (`--local-port` picks its port). The router assigns a public port per socket, so the address in the code has to be the one the test traffic will actually use. The socket asks STUN servers with distinct IPs, **one after the other**, until two have answered:

- If both report the same `IP:port`, the mapping is endpoint-independent, and that address goes into the code.
- If they differ, the mapping is symmetric for this socket. The code then also carries the **port delta**, the second port minus the first. Many symmetric NATs hand out ports in sequence, so the port they will pick for the next destination, the peer, is likely `last port + delta`. The two requests are sent one after the other on purpose; sent together, the delta would mean nothing.

The server that answered last is kept for keepalives.

### Step 3: waiting for the peer

The code is printed, and then nat_check waits for one of three things:

| Event | What happens |
|---|---|
| You paste the peer's code | It is checked (format, checksum, not your own code) and punching starts. A bad paste is rejected with a reason and you can paste again. |
| `--code NC1-…` was given | No prompt; punching starts right away. |
| A valid probe from the peer arrives first | The peer's address, session token and NAT type are learned from that packet; **no paste is needed on this side**. |

While waiting, a STUN Binding Request goes to the kept server every **15 seconds**. Many NATs forget idle UDP mappings after about 30 seconds, and the keepalive keeps your public port, the one in your code, valid.

### Step 4: where to send

| Target | Added when | Why |
|---|---|---|
| The peer's **public** address | always | The normal path through both NATs |
| The peer's **LAN** address | both sides have the **same public IP**, unless `--no-lan` | Two machines behind the same router can talk locally, and many routers cannot loop traffic back through their own public IP. Limiting this to the same public IP means another network's LAN is never probed. |
| **Predicted** ports | the peer's mapping is symmetric | `public port + delta × k` for k = 1, 2, 3, plus `--spray` ports either side of the first guess (16 by default when needed). At most 256 targets. |

### Step 5: hole punching

Every **200 ms** a Probe goes to every target. When the first valid packet from the peer arrives:

- **Peer → You works.** The packet's real source address becomes the peer's address from now on. If it matches a target, the path is named after it (`public`, `lan`, `predicted`); if not, it is **peer-reflexive**: the peer's NAT used a port nobody predicted, but since its packet got in, replies to that exact address will too.
- Probes now go only to that address and carry a **heard** flag ("your packets reach me"), and every probe that arrives is answered at once.
- **You → Peer works** once the peer confirms it, with the heard flag or with any ping, pong or result (the peer only sends those after hearing from us).

Punching stops when both directions work, or after `--punch-time` seconds (60 by default), with a "still trying" line every 5 seconds. "Connected in" is measured from the start of punching; if the peer's first packet arrived before that, while you were still pasting, it can show 0 ms.

### Step 6: measuring

Both sides measure at the same time:

1. Send `--pings` Pings (20 by default), one every `--interval` ms (100 by default). Each carries a sequence number and the send time.
2. Answer every Ping from the peer with a Pong that echoes the number and the time, and count the distinct Pings received.
3. After the last Ping, wait until every Pong is back, or for `max(1 s, 3 × the highest RTT seen)`.
4. Send our counters in a Result every 300 ms until the peer's Result arrives (it may have connected a little later and still be pinging; the hard limit is `pings × interval + 15 s`).
5. Stay a little longer, until 1.5 s pass without a packet (at most 5 s), still answering, so the peer can finish too.

### The prediction

Before punching, both NAT types are compared:

| | Open / Full Cone | Restricted | Port Restricted / Sym. UDP FW | Symmetric | UDP Blocked |
|---|---|---|---|---|---|
| **Open / Full Cone** | Easy | Easy | Easy | Easy | Impossible |
| **Restricted** | Easy | Likely | Likely | Likely | Impossible |
| **Port Restricted / Sym. UDP FW** | Easy | Likely | Likely | Difficult | Impossible |
| **Symmetric** | Easy | Likely | Difficult | Unlikely | Impossible |
| **UDP Blocked** | Impossible | Impossible | Impossible | Impossible | Impossible |

- **Easy**: one side accepts packets from anyone, so the other side's first packet always gets in, from whatever port.
- **Likely**: both sides keep one public port per socket, so each knows where to send. Restricted ↔ Symmetric is also Likely, because a Restricted NAT only checks the IP, so the Symmetric side's unpredictable port does not matter.
- **Difficult**: the Port Restricted side only accepts the exact port it sent to, and the Symmetric side's port toward it is unknown. It works only if port prediction guesses right.
- **Unlikely**: both ports are unknown to the other side; a relay is usually needed.

A side that skipped detection counts as Symmetric if its mapping varied in step 2, and as Port Restricted otherwise. The prediction is only a forecast. The lines under it in the report say what actually happened.

### Reading the report

| Line | Meaning |
|---|---|
| `You` / `Peer` | Public address and NAT type of each side |
| `Prediction` | The forecast above |
| `You → Peer` | `works` once the peer confirmed our packets arrive |
| `Peer → You` | `works` once a packet from the peer arrived |
| `Path` | The peer address in use and how it was found (`public`, `lan`, `predicted`, `peer-reflexive`) |
| `Replies` | Pongs back / Pings sent; a missing one means the Ping **or** the Pong was lost |
| `RTT`, `Jitter` | Over our own Pings ([how they are computed](#measurements)) |
| `One-way loss` | Per direction, from both sides' counters |
| `Peer's RTT` | The peer's own measurement of the same path |
| `Verdict` | Two-way, one-way only (either direction), no path, or the same-router note |

Exit status: **0** when both directions work, **3** when they do not, **1** on an error, **2** on bad usage.

---

## The peer code, byte by byte

The code in the run above, for public address `203.0.113.5:40122`, LAN address `192.168.1.20:40122`, Port Restricted NAT and session token `0x5EC0DE42`:

```plain
NC1-0420C-QP0VS-1CP03-H0PEB-NG580-4A9SE-G0019-2A
```

Without `NC1-` and the dashes, the 37 characters decode to 23 bytes:

```plain
01 | 04 | 06 | 5e c0 de 42 | cb 00 71 05  9c ba | c0 a8 01 14  9c ba | 00 00 | 52 25
```

| Offset | Bytes | Field | Value |
|---|---|---|---|
| 0 | `01` | Format version | 1 |
| 1 | `04` | Flags | bit 0 IPv6 (no), bit 1 symmetric mapping (no), bit 2 has a LAN address (**yes**), bit 3 group host (no; set in the code `nat_check group` prints for a group without a server) |
| 2 | `06` | NAT type | 6 = Port Restricted (0 Unknown, 1 UDP Blocked, 2 Open Internet, 3 Symmetric UDP Firewall, 4 Full Cone, 5 Restricted, 6 Port Restricted, 7 Symmetric) |
| 3–6 | `5e c0 de 42` | Session token | `0x5EC0DE42`, new for every run |
| 7–10 | `cb 00 71 05` | Public IP | `203.0.113.5` |
| 11–12 | `9c ba` | Public port | `40122` |
| 13–16 | `c0 a8 01 14` | LAN IP (only with flag bit 2) | `192.168.1.20` |
| 17–18 | `9c ba` | LAN port | `40122` |
| 19–20 | `00 00` | Port delta (signed) | 0 |
| 21–22 | `52 25` | Check | low 16 bits of the CRC-32 of bytes 0–20 |

All numbers are big-endian, and an IPv6 address takes 16 bytes instead of 4. That makes a code 37 characters after `NC1-` for IPv4 with a LAN address, 28 without one, and 76 for IPv6.

The bytes are written in [Crockford base32](https://www.crockford.com/base32.html), five bits per character:

- Only digits and capital letters, so a code survives chat apps, mail and being read out.
- No `I`, `L`, `O` or `U`, so nothing is confused with `1` or `0`; when reading a code back, `I` and `L` count as `1` and `O` as `0` anyway.
- Case does not matter, and dashes, spaces and line breaks are ignored. The code is even found inside other text, so pasting the whole `Your code  : NC1-…` line works.

The 16-bit check is there for typos. In a test of 229 400 single-character typos (every possible substitution in 200 different codes), none decoded to different data; the only ones accepted change the unused padding bit of the last character and decode to the very same code. A paste that fails gets a reason: no `NC1-` found, invalid characters, cut off, checksum mismatch, your own code, or a peer on the other IP version.

> [!WARNING]
> A code belongs to one run. When that run ends, its port is closed and its token forgotten, so a code from an earlier run points at nothing. Always swap codes from runs that are waiting right now.

---

## The peer wire protocol

Every test packet starts with the same 16-byte header:

```plain
 offset  size  field
   0      4    magic "NCPT"
   4      1    version (1)
   5      1    type: 1 Probe, 2 Ping, 3 Pong, 4 Result
   6      1    flags: bit 0 = "heard" (your packets reach me)
   7      1    reserved (0)
   8      4    from: sender's session token
  12      4    to:   receiver's session token
```

| Type | Body | Size | Sent |
|---|---|---|---|
| **Probe** | NAT type (1) + sequence (4) | 21 bytes | every 200 ms while punching, and at once in reply to a Probe |
| **Ping** | sequence (4) + send time in µs (8) | 28 bytes | every `--interval` ms while measuring |
| **Pong** | the Ping's sequence and time, echoed | 28 bytes | at once for every Ping |
| **Result** | Pings sent, Pongs received, Pings received, RTT min / avg / max, jitter (7 × 4) | 44 bytes | every 300 ms after measuring, until the peer's Result arrives |

On receipt:

- Anything that is not a valid message (wrong magic, version, type or length) is dropped. The replies to the STUN keepalives arrive on the same socket and are dropped this way too.
- The `to` token has to be ours and, once the peer is known, the `from` token the peer's. Other sessions and old runs therefore cannot interfere.
- Before the peer is known, only a Probe addressed to our token is accepted; that is how a side learns the peer without a paste.

The time in a Ping is the sender's own monotonic clock, echoed back unchanged, so the two machines' clocks never have to agree.

---

## Measurements

| Number | How it is computed |
|---|---|
| **RTT** | Pong received minus Ping sent, per Ping; min / avg / max over all answered Pings |
| **Jitter** | Mean absolute difference between consecutive RTTs, `Σ|RTTᵢ − RTTᵢ₋₁| / (n − 1)`. This is the plain mean, not the smoothed estimator from RFC 3550. |
| **Replies** | Pongs received / Pings sent |
| **You → Peer loss** | `1 − (Pings the peer received from you) / (Pings you sent)`, with the peer's count from its Result |
| **Peer → You loss** | `1 − (Pings you received from the peer) / (Pings the peer sent)` |

A plain ping only shows round-trip loss, and cannot tell which direction dropped a packet. Because each side counts the Pings it received and sends that count to the other, the report shows the loss of each direction on its own. Duplicates are counted once, and Pongs with an unknown sequence number are ignored. If the peer's Result never arrives, the report says so and shows only the round-trip numbers.

---

## Who has to paste

A side has to know the other's address to send first, and it has to send first unless its own NAT accepts packets from anyone. So a side can skip pasting only when it is **Open Internet or Full Cone**:

| You ↓ / Peer → | Open / Full Cone | Restricted / Port Restricted / Sym. UDP FW | Symmetric |
|---|---|---|---|
| **Open / Full Cone** | Either side pastes | Only the peer pastes your code | Only the peer pastes your code |
| **Restricted / Port Restricted / Sym. UDP FW** | Only you paste | **Both** paste | **Both** paste; Difficult with Port Restricted |
| **Symmetric** | Only you paste | **Both** paste; Difficult with Port Restricted | **Both** paste; Unlikely |

In a group with an introduction server nobody pastes, because the server tells both sides of every pair about each other at the same moment. Without a server, only a host behind a strict NAT has to paste, once per joiner (see [Group chat](#group-chat)).

## Group chat

`nat_check peer` answers the question for two networks. `nat_check group` answers it for up to eight at once, and wraps it in something people actually leave running: a small chat room. Everyone who joins hole-punches to everyone else, every direct link keeps a light ping going, and `/status` shows the current state of every pair. The chat itself rides on the same links.

Who talks to whom, in a room of three where one pair has no direct path:

```mermaid
flowchart TB
    S[("Server or host<br/>(coordinator)")]
    A["home-pc<br/>A"]
    C["cloud-vm<br/>C"]
    B["lab-vm<br/>B"]
    S -.-|"member list,<br/>results"| A
    S -.- C
    S -.- B
    A <==>|"direct: pings, chat"| C
    C <==>|"direct: pings, chat"| B
    A x--x|"no direct path"| B
    classDef start fill:#34708f,stroke:#7fb6d6,color:#fff
    classDef step fill:#1f8a7c,stroke:#54cdbb,color:#fff
    classDef gate fill:#615873,stroke:#a89bbd,color:#fff
    classDef data fill:#97703f,stroke:#d4ab74,color:#fff
    classDef discord fill:#5865f2,stroke:#a5adff,color:#fff
    classDef idle fill:#4a4a55,stroke:#8a8a99,color:#fff
    classDef fail fill:#d05c40,stroke:#f3937c,color:#fff
    class S gate
    class A,B,C step
    linkStyle 5 stroke:#d05c40,stroke-dasharray:4 4
```

The coordinator only introduces members and shares their results. Chat between A and B, which cannot reach each other, goes through C, which reaches both.

### Running it

The easy way uses an **introduction server**: `nat_check serve` on any machine with a public IP and an open UDP port (a cheap cloud VM is plenty). It only introduces members to each other; it never sees test traffic.

```bash
server$ nat_check serve                         # UDP port 3480 by default
A$      nat_check group -S server.example.com   # opens a room, prints its code
B$      nat_check group -S server.example.com --join K7Q-4M2
C$      nat_check group -S server.example.com --join K7Q-4M2
```

A room code is six characters, so it is easy to read out. Nobody pastes anything back, whatever their NAT type, because every member already talks to the server and the server tells everyone about everyone at the same moment.

Joining, step by step:

```mermaid
sequenceDiagram
    participant A as home-pc
    participant S as Server
    participant B as cloud-vm
    A->>S: Hello (open a room)
    S-->>A: Welcome, room K7Q-4M2
    Note over A: chat opens: waiting for others
    B->>S: Hello (room K7Q-4M2)
    S-->>B: Welcome
    S->>A: Members: home-pc, cloud-vm
    S->>B: Members: home-pc, cloud-vm
    Note over A,B: both start punching at the same moment
    par
        A->>B: Probe every 200 ms
    and
        B->>A: Probe every 200 ms
    end
    Note over A,B: ✓ direct link
    loop every second, on every direct link
        A->>B: Ping
        B-->>A: Pong
        B->>A: Ping
        A-->>B: Pong
    end
    loop every 5 s
        A->>S: Report (my links)
        S->>B: Report (A's links)
        A->>B: Report, directly too
    end
```

Without a server, the first member **hosts**: it prints a long `NC1-` group code and coordinates the room itself.

```bash
A$ nat_check group                    # Group code : NC1-…
B$ nat_check group --join NC1-…
```

That works as long as joiners can reach the host. If the host is behind anything stricter than a Full Cone NAT, its NAT drops a joiner's first packet. The joiner then prints its own code after a few seconds, and the host pastes it into the chat, the same way as in `nat_check peer`, so the host's NAT lets that joiner in.

### What you see

A few lines of setup, then straight into the chat:

```plain
  Group chat — and a live test of every direct path

  NAT type   : Port Restricted NAT
  Opening a room on server.example.com...
  Room code  : K7Q-4M2
  Others join with: nat_check group -S server.example.com --join K7Q-4M2

  ── room K7Q-4M2 · you are home-pc · /help for commands ──
  12:21 … waiting for others to join
  12:21 → lab-vm joined (Port Restricted NAT) · 2 in the room
  12:21 → cloud-vm joined (Port Restricted NAT) · 3 in the room
  12:21 ✓ direct link to cloud-vm (public)
  12:21 lab-vm: ls
  12:22 you: hello both
> _
```

The line you are typing stays at the bottom. Messages and notices print above it, so nothing you type is ever wiped by an incoming line, and everything stays in the terminal's scrollback after you leave. The notices are:

| Notice | Meaning |
|---|---|
| `→ name joined (NAT type) · n in the room` | a new member; punching to it starts now |
| `← name left · n in the room` | it said goodbye, or went quiet for 20 s |
| `✓ direct link to name (path)` | packets go both ways; the path is `public`, `lan`, `predicted` or `peer-reflexive`, as in the peer test |
| `! lost the direct link to name` | nothing from it for 15 s; chat to it is relayed meanwhile |
| `✗ "text" did not reach name` | six tries over about four seconds, no acknowledgement |

A pair that never gets a direct path gets no notice at all: their chat is simply relayed, through another member or the server, and `/who` and `/status` show which.

| Key | Action |
|---|---|
| Enter | send the line to everyone |
| ← → Home End, Ctrl-A / Ctrl-E | move |
| Backspace, Delete | delete a character |
| Ctrl-U / Ctrl-K / Ctrl-W | delete to the start / to the end / the word before the cursor |
| ↑ ↓ | the last 100 lines you sent |
| Ctrl-C, or Ctrl-D on an empty line | leave |

| Command | Shows |
|---|---|
| `/status` | every member and pair: path, RTT, jitter, one-way loss (only on your screen) |
| `/who` | who is here, their NAT type, and how you reach each of them |
| `/help` | the commands |
| `/quit` | leave (also `/q`, `/exit`) |

Wide characters (Chinese, emoji) take two columns and long lines scroll sideways. It is plain ANSI on a terminal in raw mode, with no curses library, so the static binary stays dependency-free. When stdin or the output is not a terminal, the chat reads plain lines from stdin instead, so a script can drive it.

### /status

`/status` merges what every member measured into one picture, and prints it only for whoever typed it:

```plain
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Status
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  A  home-pc          203.0.113.45:45599      Port Restricted NAT  (you)
  B  lab-vm           203.0.113.45:55034      Port Restricted NAT
  C  cloud-vm         198.51.100.80:34563     Port Restricted NAT

  Round trip (row's pings to column, last minute)
              A         B         C
    A         —         ✗   61.8 ms
    B         ✗         —   62.4 ms
    C   61.9 ms   62.3 ms         —

  Pairs
    A ↔ B  no path (predicted Likely); chat via C
    A ↔ C  works   public         RTT 61.8 ms, jitter 0.2 ms, loss A→C 0%  C→A 0%
    B ↔ C  works   public         RTT 62.4 ms, jitter 0.4 ms, loss B→C 0%  C→B 2%

  Direct paths: 2 of 3 pairs
```

- **Members** are lettered in the order they joined; `(you)` marks your own line.
- **Round trip**: each row is that member's pings to the column's member, averaged over the last minute. `1-way` means packets got through in one direction only, `✗` not at all.
- **Pairs**: the path, RTT, jitter, and the loss of **each direction** on its own. A pair whose punch time has not run out yet shows `connecting...` (and `...` in the table) instead of `no path`, and the summary counts them. When a pair has no path, `chat via` says what carries their chat: the member both reach with the lowest total RTT, or the server (or host) when no member reaches both.
- **Footers**: if some member's results have not arrived yet, or are more than 20 s old, a line under the summary says so, since those pairs then show only one side's view.

The A ↔ B pair above is a real case: two machines behind the same home router, which does not hairpin, with different routes to each other's LAN (see [Several interfaces, VPN links, host firewalls](#several-interfaces-vpn-links-host-firewalls)). Their chat still works: cloud-vm reaches both of them, so it carries their lines, and if it left, the server would take over.

### How it works

**Coordination.** Every room has one coordinator: the server, or the host when there is none. Members send it a Hello every 5 s. It answers with a Welcome, keeps the member list, and sends that list to everyone every 3 s and whenever it changes. A member that has been silent for 20 s is dropped. The coordinator also passes each member's results on to the others. It never takes part in the test.

**Punching.** When a member shows up in the list, every member starts probing it at the same moment, using the same targets as the peer test: the public address, the LAN address only when both share a public IP, and predicted ports for a Symmetric NAT. Because both sides of every pair start together, nobody has to paste a code. Probes go out every 200 ms for `--punch-time` (60 s), then every 3 s for as long as both stay in the room, so a path that opens later is still found.

The life of one link, as each member sees it:

```mermaid
flowchart TD
    J(["Member joins"]) --> P["Punching<br/>probe every 200 ms"]
    P -- "packets both ways" --> UP["Direct link<br/>one ping a second"]
    P -- "punch time over (60 s)" --> NP["No direct path<br/>probe every 3 s,<br/>chat relayed"]
    NP -- "packets both ways" --> UP
    UP -- "nothing for 15 s" --> LOST["Link lost<br/>pings go on,<br/>chat relayed"]
    LOST -- "packets again" --> UP
    UP --> L(["Member leaves<br/>Bye, or silent 20 s"])
    classDef start fill:#34708f,stroke:#7fb6d6,color:#fff
    classDef step fill:#1f8a7c,stroke:#54cdbb,color:#fff
    classDef gate fill:#615873,stroke:#a89bbd,color:#fff
    classDef data fill:#97703f,stroke:#d4ab74,color:#fff
    classDef discord fill:#5865f2,stroke:#a5adff,color:#fff
    classDef idle fill:#4a4a55,stroke:#8a8a99,color:#fff
    classDef fail fill:#d05c40,stroke:#f3937c,color:#fff
    class J,L start
    class P step
    class UP discord
    class NP fail
    class LOST data
```

**Live measurement.** Each direct link carries one Ping a second each way, the same 28-byte Ping and Pong as the peer test. Each side keeps the last 60:

| Number | How it is computed |
|---|---|
| **RTT** | mean of the last 60 answered Pings (one per second, so the last minute) |
| **Jitter** | mean absolute difference between consecutive RTTs in that window |
| **Loss, peer → me** | of the peer's last 60 Ping sequence numbers (counted back from the highest one seen), how many never arrived |

Every 5 s each member sends its view of all its links (who it hears, who confirmed hearing it, the path, those numbers) to the coordinator, which forwards it to everyone, and also straight to every member it reaches directly, so the picture stays current even without a coordinator. `/status` combines them: the loss from A to B comes from what B counted, and the loss from B to A from what A counted. So one-way loss works the same way as in the peer test, but over a sliding window instead of a fixed run. For example, if the highest Ping number B has seen from A is 130, B expects numbers 71 to 130. If 59 of those 60 arrived, B reports 59 of 60, and `/status` shows a loss of 2% from A to B. A Ping that is merely late still counts once it arrives, and one that never comes drops out of the window a minute later.

**Chat.** A chat line goes **directly** to each member that has a working direct link. For a member without one, it is wrapped in a Relay message and handed to a relay, in this order:

1. **Another member** that reaches both sides directly. When several do, the one with the lowest total round trip over its two links is picked, from the same shared results `/status` shows, so the choice follows the network as it changes.
2. **The coordinator** (server or host), when no member reaches both, and also from the third resend of a line on, in case the chosen member just went away.

A relay passes on only whole chat messages (a line, its acknowledgement, a goodbye) from the member that sent the Relay, to a member it reaches directly, and never a second time, so a message cannot loop. Only members whose build relays are picked: they set a flag on the results they share, which older builds do not. Each member acknowledges each line by the same hop it arrived through (directly, through the relaying member, or through the coordinator), so an ack never depends on a member the sender did not choose; unacknowledged lines are resent every 600 ms, up to 6 times. Duplicates are shown once. Test traffic is never relayed.

How one chat line finds its way to one member:

```mermaid
flowchart TD
    M(["A chat line for member X"]) --> D{"Direct link<br/>to X working?"}
    D -- yes --> DIR["Send it directly"]
    D -- no --> R{"Third try or later,<br/>and coordinator reachable?"}
    R -- yes --> CO["Relay through the<br/>server or host"]
    R -- no --> V{"A member reaches<br/>both of us directly?"}
    V -- yes --> MEM["Relay through the one<br/>with the lowest total RTT"]
    V -- no --> K{"Coordinator<br/>reachable?"}
    K -- yes --> CO
    K -- no --> W["Nothing to send<br/>through this round"]
    DIR --> ACK{"Acknowledged<br/>by X?"}
    MEM --> ACK
    CO --> ACK
    W --> T6
    ACK -- yes --> DONE(["Delivered"])
    ACK -- "no, after 600 ms" --> T6{"6 tries<br/>done?"}
    T6 -- no --> D
    T6 -- yes --> FAIL["Shows: did not reach X"]
    classDef start fill:#34708f,stroke:#7fb6d6,color:#fff
    classDef step fill:#1f8a7c,stroke:#54cdbb,color:#fff
    classDef gate fill:#615873,stroke:#a89bbd,color:#fff
    classDef data fill:#97703f,stroke:#d4ab74,color:#fff
    classDef discord fill:#5865f2,stroke:#a5adff,color:#fff
    classDef idle fill:#4a4a55,stroke:#8a8a99,color:#fff
    classDef fail fill:#d05c40,stroke:#f3937c,color:#fff
    class M,DONE start
    class DIR,MEM,CO step
    class D,R,V,K,ACK,T6 gate
    class W idle
    class FAIL fail
```

**Leaving.** `/quit` or Ctrl-C sends a Bye directly to every member and to the coordinator (twice, in case one is lost), and everyone sees `← name left` at once. A member whose machine simply disappears is dropped after 20 s. A server closes a room when its last member leaves. If the **host** of a server-less room leaves, the room has no coordinator any more: nobody new can join, but members keep chatting, directly or relayed by another member.

### The introduction server

```plain
  Introduction server for 'nat_check group'
  Listening on UDP port 3480 (IPv4)
  Members join with: nat_check group --server-addr <this host>:3480
  Make sure the firewall lets UDP in on this port. Ctrl-C stops the server.

  room K7Q-4M2 opened by home-pc (203.0.113.45:45599)
  room K7Q-4M2: home-pc (203.0.113.45:45599) joined [1/8]
  room K7Q-4M2: lab-vm (203.0.113.45:55034) joined [2/8]
  room K7Q-4M2: cloud-vm (198.51.100.80:34563) joined [3/8]
  room K7Q-4M2: a member left [2/8]
```

One process serves many rooms (up to 4096) on one UDP port, `-l` to change it from 3480. It keeps everything in memory and writes nothing to disk. A room code is a random 30-bit number written as six Crockford base32 characters, the same alphabet as the peer code, so `k7q4m2` and `K7Q-4M2` are the same room. Run it with `-4` (default) or `-6`; members have to use the same IP version.

### The group wire protocol

Group messages share the peer header (`NCPT`, version 1, type, flags, from token, to token) and add a 4-byte **room id**, then a body. The pair messages (types 1–4) are reused unchanged on every direct link.

| Type | Direction | Body |
|---|---|---|
| 5 **Hello** | member → coordinator, every 5 s | the member's name and the same fields as its peer code; flag `0x02` asks a server for a new room |
| 6 **Welcome** | coordinator → member | none; `from` is the coordinator's token, the room id is the room |
| 7 **Members** | coordinator → all, every 3 s and on any change | every member's name and peer-code fields, at most 8 |
| 8 **Start** | — | not used any more; rooms are always open |
| 9 **Report** | member → coordinator → everyone else, and member → member directly, every 5 s | per link: peer token, heard / confirmed / measured flags, path, connect time, the peer test's 7 counters, and Pings expected; flag `0x04` says the sender relays for others |
| 10 **Reject** | coordinator → member | no such room, room full, other IP version, server busy |
| 11 **Chat** | member → member | message id (4), length (2), UTF-8 text, at most 400 bytes |
| 12 **ChatAck** | member → member | message id |
| 13 **Bye** | member → members and coordinator | none |
| 14 **Relay** | member → relaying member or coordinator → one member | target token (4), length (2), one whole Chat, ChatAck or Bye |

Every member checks that a coordinator message comes from the coordinator's address, token and room, and that chat comes from a current member. A relay (member or coordinator) only passes on a Chat, ChatAck or Bye whose inner sender is the member that sent the Relay, and only to a member it reaches directly. Chat text is cleaned twice, before sending and on arrival: invalid UTF-8, control characters and terminal escape sequences are removed, so nobody can move your cursor or recolour your screen through the chat. Names are cut to 16 printable ASCII characters.

### Scripts and demos

- `--duration <s>` leaves after that many seconds. With `--json` the last status is then printed as one JSON object on stdout (see [JSON output](#json-output)), and the exit status is `0` when every pair had a direct path, `3` when some pair did not.
- `--hide-ip` replaces every digit of every IPv4 and IPv6 address on screen with `*`, keeping its length, for screenshots and live demos. It works in every mode, including the server's log.
- `-n <name>` sets the name the others see; the default is the machine's host name.

---

## JSON output

`--json` prints exactly one JSON object on stdout. Everything meant for a person, the peer code, the prompt, progress and the `-v` log, goes to stderr, so `nat_check --json | jq …` always gets valid JSON. An error becomes `{"tool": …, "version": …, "error": "…"}` with exit status 1.

A detection:

```json
{
  "tool": "nat_check",
  "version": "1.1.0-10-gf00f92d",
  "ipVersion": 4,
  "natType": "port-restricted",
  "natTypeName": "Port Restricted NAT",
  "filteringTested": true,
  "tests": { "changeIpAndPort": "failed", "changePort": "failed" },
  "publicAddress": { "ip": "203.0.113.45", "port": 47791 },
  "localAddress": { "ip": "192.168.1.100", "port": 47791 },
  "timeMs": 6025,
  "servers": [
    {
      "host": "stun.schlund.de", "port": 3478, "ip": "212.227.67.33",
      "reachable": true,
      "mappedAddress": { "ip": "203.0.113.45", "port": 47791 },
      "latencyMs": 160,
      "alternateAddress": { "ip": "212.227.67.34", "port": 3479 },
      "rfc": 5780
    }
  ]
}
```

| Field | Values |
|---|---|
| `natType` | `unknown`, `udp-blocked`, `open-internet`, `symmetric-udp-firewall`, `full-cone`, `restricted`, `port-restricted`, `symmetric` |
| `tests.*` | `passed`, `failed`, `untested`, `not-run` |
| addresses | `{ "ip", "port" }` or `null` |
| `rfc` | `3489` or `5780`, only with an alternate address |

A peer test adds `"mode": "peer"`, the `detection` above, `me` and `peer` (NAT type, symmetric mapping, public and LAN address, port delta), `myCode`, `prediction` (`easy`, `likely`, `difficult`, `unlikely` or `impossible`, with the reason), `outbound`, `inbound`, `connected`, `path`, `peerAddress`, `connectMs`, and when connected `mine`, `theirs` (Pings sent, Pongs received, Pings received, `rttMinMs`, `rttAvgMs`, `rttMaxMs`, `jitterMs`), `lossToPeerPct` and `lossFromPeerPct`.


A group run with `--json` (with `--duration` for a script) prints the status at the moment it left:

```json
{
  "tool": "nat_check",
  "version": "1.1.0-10-gf00f92d",
  "mode": "group",
  "role": "host",
  "coordinator": "server",
  "inviteCode": "K7Q-4M2",
  "members": [
    { "label": "A", "name": "home-pc", "you": true, "natType": "port-restricted",
      "symmetricMapping": false,
      "publicAddress": { "ip": "203.0.113.45", "port": 45599 },
      "localAddress": { "ip": "192.168.1.100", "port": 45599 } },
    { "label": "B", "name": "cloud-vm", "you": false, "natType": "port-restricted",
      "symmetricMapping": false,
      "publicAddress": { "ip": "198.51.100.80", "port": 34563 },
      "localAddress": { "ip": "10.0.0.5", "port": 34563 } }
  ],
  "pairs": [
    { "a": "A", "b": "B", "aToB": true, "bToA": true, "connected": true,
      "path": "public", "prediction": "likely",
      "rttAbMs": 61.82, "rttBaMs": 61.91, "jitterMs": 0.21,
      "lossAbPct": 0, "lossBaPct": 0, "relayVia": null, "missingReport": false }
  ],
  "complete": true,
  "allConnected": true
}
```

`role` is `host` for whoever opened the room and `member` otherwise; `coordinator` is `server` or `host`. With `--no-detect`, `natType` is `unknown`; with it, a `detection` object like the one above is added. In `pairs`, `rttAbMs` is A's pings to B, `lossAbPct` the loss from A to B, and a value that is not known yet is `null`. `relayVia` names the member that carries a pair's chat when they cannot reach each other (`null` when that is the server or host), `missingReport` is true when one side's results never arrived, `connecting` is true while a pair is still within its punch time, `complete` says whether every member's results were in, and `allConnected` whether every pair had a direct path.

---

## Troubleshooting

### "still trying… is the peer running too?"

- **The peer has not pasted yet.** Unless one side is Open Internet or Full Cone, both have to paste. The side that pasted first keeps trying and connects within one round trip of the other side pasting.
- **A stale code.** The code has to come from the peer's current run.
- **The peer's run has ended.** Both have to run at the same time, and each one gives up after `--punch-time` seconds.

### Both machines behind the same router

Both sides then show the **same public IP**, and the test uses the LAN path: an RTT near 0 ms, and nothing learned about NAT traversal. With `--no-lan`, packets have to leave through the router's public IP and come back in ("hairpin" NAT), which many home routers do not support. The report then explains that this says nothing about two different networks. For a real test, put one side somewhere else: a server, a phone hotspot, a friend's machine.

### Several interfaces, VPN links, host firewalls

A machine with several interfaces may reach the peer's LAN through a different interface, and so from a different source address, than the one in its code. While testing, a PC reached a VM's subnet over a PPP link while the VM reached the PC over the normal LAN. The stateful firewalls on both machines (ufw on the VM, iptables on the PC) then saw the other side's packets come from an address they had never sent to, and dropped them. A plain UDP test with the same address pair in both directions worked at once. Today the code carries only the LAN address of the default route, so that setup reports "no path".

### Cloud servers

A cloud VM usually has a private address on its interface and a public address mapped onto it by the provider, so it shows up as a NAT: **Full Cone** if the cloud firewall allows inbound UDP, otherwise **Port Restricted**. It is never "Open Internet" there, even with every port open, because the public IP is not on the machine. A server whose public IP is on its interface and whose firewall lets UDP in shows **Open Internet**, and peers reach it without anyone pasting on the server.

### Carrier-grade NAT and mobile networks

Mobile carriers and some ISPs add a NAT of their own, and those are often Symmetric. Expect "Difficult" or "Unlikely" toward Port Restricted or Symmetric peers; `--spray` only helps when the carrier hands out ports in sequence.

### "Filtering was NOT fully tested"

No server with a working second address was usable. The NAT type shown is the most cautious one that fits what was measured. Try `--server host[:port]` with an RFC 5780 server, or a larger `--timeout` on a slow connection.

### IPv6

`-6` runs everything over IPv6 and stops with an error when there is no IPv6 route. Most IPv6 hosts have no NAT, so they show Open Internet or Symmetric UDP Firewall. Few public servers have a second IPv6 address, so filtering is often untested. Both sides of a peer test have to use the same IP version.

### A group pair shows "no path"

The two members still chat, through another member that reaches both or through the server or host, and the other pairs are unaffected. The usual causes are the ones above: two members behind the **same router** without hairpin support (their LAN path is only tried when they share a public IP, and asymmetric routes or host firewalls can still break it), a carrier-grade NAT, or two Symmetric NATs. `/who` and `/status` show what carries their chat. Probing goes on every 3 s, so a path that opens later, for example after a firewall change, shows up as `✓ direct link to …` without restarting.

### "could not join" or "no answer from the server"

- **No answer from the server**: `nat_check serve` is not running there, or the server's firewall (or the cloud provider's security group) does not let UDP in on its port. The default is 3480.
- **no such room**: a typo in the room code, or the room closed because everyone left. Open a new one.
- **room full**: eight members already.
- **other IP version**: everyone in a room has to use the same `-4` / `-6` as whoever opened it.
- **Without a server, with the host behind a strict NAT**: the host's NAT drops a joiner's first packets. If the joiner is still not in after about 8 seconds, it prints its own code; send that to the host, and once the host pastes it into the chat's input line and presses Enter, the host's NAT lets that joiner in.

---

## Security and privacy

- **The code** contains your public IP and port, your LAN IP and port, and your NAT type. Share it only with the person you are testing with.
- **Session tokens** are random 32-bit numbers, new for every run; packets with the wrong tokens are dropped. A token is not a cryptographic secret: someone who sees your code could send packets to the test socket while it runs, which could only disturb the measurement.
- **Traffic**: a few STUN requests, Probes every 200 ms while punching (to at most 256 addresses with port prediction), and the Pings. Nothing is sent to a LAN address unless both sides share a public IP.
- **Test traffic is never relayed, and nothing is logged.** The only third parties contacted by `nat_check` and `nat_check peer` are the public STUN servers, which see your public IP like any website does.
- **Group chat is plain text, not encrypted.** It goes directly between members where possible. The coordinator (your own `nat_check serve`, or the host) sees every member's name, addresses, NAT type and link results, and the text of any line it relays. A member that relays for two others sees the lines it passes on, too. Anyone who learns the room code can join the room while it is open, and joining shows up for everyone. Treat it as a test tool that can also chat, not a private messenger.
- **Screen safety**: chat text and names from the network are stripped of control characters and escape sequences before they reach your terminal.
- **Input**: the STUN and peer parsers check every length against the bytes that actually arrived, and both are fuzzed under AddressSanitizer and UndefinedBehaviorSanitizer in CI.

---

## Tuning constants

| Constant | Value | Meaning |
|---|---|---|
| `--timeout` | `2000` ms | Longest a STUN round waits |
| Retransmit interval | 250 ms, doubling, max 1 s | Sends at 0, 250, 750, 1750 ms |
| Filtering servers | `3` | Servers used per filtering test |
| Keepalive | 15 s | While waiting for the peer's code |
| Punch round | 200 ms | Probe interval |
| `--punch-time` | 60 s | Give up hole punching after this |
| `--pings` / `--interval` | 20 / 100 ms | Measurement |
| `--spray` | 16 when the peer is Symmetric, else 0 | Ports tried either side of the predicted one |
| Targets | at most 256 | Addresses probed while punching |
| Result resend | 300 ms | Until the peer's Result arrives |
| Group: Hello / Report | 5 s / 5 s | Member → coordinator |
| Group: member list | 3 s | Coordinator → members; a member silent for 20 s is dropped |
| Group: probes after `--punch-time` | 3 s | For as long as both members stay |
| Group: live ping | 1 s, window of 60 | Per direct link and direction |
| Group: link lost | 15 s | No packet from a member |
| Group: chat resend | 600 ms × 6 | Until every member acknowledges |
| Group: size | 8 members, 400-byte lines, 16-character names | |
| Server | port 3480, 4096 rooms | A room closes when empty |

## Server pools

Both lists are printed by `--help`; your `--server` goes in front of them. Phase 1 probes the union of the two. Google and Cloudflare are only in the mapping pool, since they do not honour `CHANGE-REQUEST`. The last column is what each server did on 2026-12-02; public STUN servers come and go, so expect it to change.

| Server | Mapping | Filtering | 2026-12-02 |
|---|:-:|:-:|---|
| `stun.l.google.com:19302` | 1 | | Replied (RFC 5389 only) |
| `stun.cloudflare.com:3478` | 2 | | Replied (RFC 5389 only) |
| `stun.antisip.com:3478` | 3 | 5 | Timed out |
| `stun.schlund.de:3478` | 4 | 1 | Replied; `OTHER-ADDRESS`, alive |
| `stun.voipbuster.com:3478` | 5 | 2 | Replied; `CHANGED-ADDRESS`, alive |
| `stun.ekiga.net:3478` | 6 | 4 | Timed out |
| `stun.sipgate.net:3478` | | 3 | Replied; `OTHER-ADDRESS`, but its second IP never answers |
| `stun.voip.blackberry.com:3478` | | 6 | Replied; coturn, no second address |

The numbers are the order in each list. With `-6` the mapping pool is Google, Cloudflare, `stun.nextcloud.com` and `stun.antisip.com`, and the filtering pool is `stun.antisip.com`.

---

## Limits

- **No relay for tests.** When no direct path exists, typically between two Symmetric NATs, nat_check says so. Only group chat lines are relayed, through another member or the room's coordinator.
- **One LAN address per code.** Machines with several interfaces may need a different local address (see above).
- **Codes by hand for `peer`.** `nat_check peer` has no rendezvous server; `nat_check group` with `nat_check serve` does.
- **One coordinator per room.** If a server-less host leaves, nobody new can join that room.
- **Classic types only.** The two kinds of symmetric mapping in RFC 4787 are both reported as Symmetric.
- **Simple port prediction.** A fixed delta and a spray window; NATs that pick ports at random defeat it.
- **A detection or peer run is one snapshot.** The result describes the NAT's behaviour toward these servers and this peer at that moment. A group keeps measuring, but its numbers still cover only the last minute.

---

## Building

Needs a C++17 compiler and CMake 3.16 or newer, nothing else.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure   # offline unit tests
./build/nat_check
sudo cmake --install build                    # optional, installs to /usr/local/bin
```

The build uses `-Wall -Wextra` and bakes a version string into the binary. In a git checkout, CMake takes it from `git describe --tags --dirty --always` at configure time, so a build a few commits after a tag reports something like `1.1.0-10-gf00f92d`. The value is cached in `CMakeCache.txt`, so an old build directory can keep showing an old version until it is configured again.

For a fully static binary, build against musl, as the release workflow does:

```bash
docker run --rm -v "$PWD:/src" -w /src alpine:3.20 sh -c '
  apk add --no-cache build-base cmake make &&
  cmake -S . -B build-static -DCMAKE_BUILD_TYPE=Release -DNATCHECK_STATIC=ON &&
  cmake --build build-static -j'
```

> [!CAUTION]
> Do not make a static build with glibc. A static glibc binary still loads the system's NSS libraries for DNS lookups, and on some systems (reproduced on Arch with systemd-resolved) it crashes. CMake warns when `NATCHECK_STATIC` is used with glibc. musl has its own resolver and is not affected.

### Tests

`ctest` runs the offline unit tests (no network needed), with a small harness of their own:

- CRC-32 against the standard check value
- the RFC 5769 sample request and IPv4 / IPv6 responses, including `FINGERPRINT`
- truncated and random garbage fed through the STUN parser
- address parsing (`host:port`, `[v6]:port`) and JSON escaping
- the peer code: round trips, every single-character typo, truncation, random input
- peer messages, RTT statistics, the prediction table and target building
- group messages (round trips, truncation, garbage), names and chat text sanitising, room codes, combining reports into pairs, and the room logic: joining, leaving, limits, relaying
- the chat line editor (keys, UTF-8 split across reads, history, sideways scrolling) and the `--hide-ip` filter

`tests/peer_e2e.sh build/nat_check` starts two peer processes on one machine that swap codes through stdin and `--code`, and fails unless both report a two-way path. `tests/group_e2e.sh` runs three group members, with a local `nat_check serve` and without one, and checks that every pair connected and was measured. `tests/group_chat_e2e.py` drives two members on pseudo-terminals: messages both ways, a terminal escape that has to be stripped, `/who`, `/status` (and that it does not show up on the other member), `/quit`, Ctrl-C, and `--hide-ip` leaving no address in the output. `tests/group_relay_e2e.py` breaks one pair of three on purpose (the test-only `NATCHECK_TEST_DROP` variable), stops the server, and checks that the pair still chats both ways through the third member. Given an older build as a second argument, it plays the third member with that build instead, and the pair has to chat through the server, acknowledgements included.

### CI and releases

- `ci.yml`: a normal Ubuntu build with the unit tests and a `--version` / `--help` smoke test; the unit tests again under ASan and UBSan; the Alpine static build, checked with `file` for `statically linked`; and a live job that runs a real detection and the peer and group end-to-end tests. The live job depends on public STUN servers, so it never blocks a merge.
- `release.yml` runs on `v*` tags: it builds the static binary with the version from the tag, strips it, checks that it is static, and publishes it as `nat_check-linux-x86_64` on a GitHub Release.

## Usage

Download the release binary, or use your own build:

```bash
curl -L -o nat_check https://github.com/jayng9663/NAT-Checker/releases/latest/download/nat_check-linux-x86_64
chmod +x nat_check
```

```bash
nat_check                              # detect with the built-in server pools
nat_check -v                           # print every request, reply and decision
nat_check -6                           # detect over IPv6
nat_check -s stun.example.com:3479     # try this server first (repeatable)
nat_check --json | jq -r .natType      # machine-readable result
nat_check peer                         # test a direct path to another network
nat_check peer --code NC1-…            # same, with the peer's code given up front
nat_check serve                        # introduction server for groups (UDP 3480)
nat_check group -S server.example.com  # open a group room on that server
nat_check group -S server.example.com --join K7Q-4M2   # join it
nat_check group                        # host a room yourself, no server
nat_check --help                       # options and both server lists
nat_check peer --help                  # peer options
nat_check group --help                 # group options
```

| Option | Meaning |
|---|---|
| `-s`, `--server <host[:port]>` | Extra STUN server, tried first (repeatable; `[v6]:port` works) |
| `-p`, `--port <port>` | Port for `--server` entries without one (default 3478) |
| `-4` / `-6` | IPv4 (default) or IPv6 |
| `-t`, `--timeout <ms>` | Per-request timeout, 100 to 30000 (default 2000) |
| `-v`, `--verbose` | Log every request and reply |
| `--json` | JSON on stdout; the log and prompts go to stderr |
| `--no-color` | No colours (also off when the output is not a terminal, or `NO_COLOR` is set) |
| `--hide-ip` | Mask every IPv4 / IPv6 address in the output (for demos) |
| `-c`, `--code <code>` | Peer: the other side's code, skips the prompt |
| `-l`, `--local-port <port>` | Peer and group: fixed local UDP port |
| `--no-detect` | Peer and group: skip NAT type detection |
| `--pings <n>`, `--interval <ms>` | Peer: measurement length |
| `--punch-time <s>` | Peer and group: how long to punch fast |
| `--spray <n>` | Peer and group: extra ports around a Symmetric peer's predicted port |
| `--no-lan` | Peer and group: never use the LAN address |
| `-S`, `--server-addr <host[:port]>` | Group: the introduction server (default port 3480) |
| `-j`, `--join <code>` | Group: join with a room code or an NC1- group code |
| `-n`, `--name <name>` | Group: the name others see (default: host name) |
| `--duration <s>` | Group: leave after this long, for scripts |
| `-l <port>` | Serve: the UDP port to listen on (default 3480) |

No root needed: the tool only sends UDP from an unprivileged port.

> [!TIP]
> When filtering could not be measured, the result ends with a note:
>
> ```plain
>   Note: Filtering was NOT fully tested: no STUN server with a working second
>   address (RFC 3489 CHANGED-ADDRESS / RFC 5780 OTHER-ADDRESS) was usable,
>   so this is the most cautious result, not a measured one.
>   Try another server: nat_check --server <host>[:port]
> ```
>
> Without that note, the result was measured. The `Filtering :` line shows what each test did: `passed`, `blocked` (verified) or `untested`.

### Reading the verbose log

Phase 3 and the verification from the example run:

```plain
Phase 3 — filtering tests via CHANGE-REQUEST (RFC 3489 / RFC 5780)
  Test II servers: stun.schlund.de (RFC 5780) stun.voipbuster.com (RFC 3489) stun.sipgate.net (RFC 5780)
  Test III servers: stun.schlund.de (RFC 5780) stun.voipbuster.com (RFC 3489) stun.sipgate.net (RFC 5780)
  → Test II stun.schlund.de 212.227.67.33:3478 [change IP+port]
  → Test III stun.schlund.de 212.227.67.33:3478 [change port]
  ...
  → Test II stun.schlund.de 212.227.67.33:3478 [change IP+port] (retransmit 3)
  ✗ Test II stun.schlund.de 212.227.67.33:3478 [change IP+port] — no reply
  ✗ Test III stun.schlund.de 212.227.67.33:3478 [change port] — no reply

Verify — check that the changed addresses of timed-out servers are alive
  → verify stun.schlund.de 212.227.67.34:3479
  → verify stun.sipgate.net 15.197.250.192:3479
  ✓ verify stun.schlund.de mapped=203.0.113.45:38988 from=212.227.67.34:3479 other=212.227.67.34:3478 [FP✓] 159ms
  ✗ verify stun.sipgate.net 15.197.250.192:3479 — no reply
```

- `→` is a request going out, with the exact address it goes to; `(retransmit n)` is a resend.
- `✓` is a reply. `mapped=` is your public address as that server saw it, `from=` is where the packet really came from, which is what Tests II and III are judged on, and `other=` or `changed=` is the server's second address.
- The bracket after a reply is the server's `SOFTWARE` attribute, and `[FP✓]` means its `FINGERPRINT` checked out. Old RFC 3489 servers send neither.
- `✗ … no reply` in Tests II and III is the normal outcome behind a Port Restricted NAT. `⚠ … replied from its primary address` means a server ignored `CHANGE-REQUEST`. `↷ … already contacted` means a server was left out by the first safety rule.
- In `Verify`, a `✓` turns that server's timeout into a real "blocked"; here `stun.sipgate.net` stayed silent, so its timeouts did not count.

In peer mode `-v` also prints the punch targets, the keepalives, the first packet from the peer and the moment the peer confirms our packets.

## Project layout

```plain
src/
  main.cpp            argument parsing, detect / peer / group / serve
  nat_detector.*      the detection phases, safety rules and server pools
  stun_client.*       many STUN transactions at once on one socket
  stun.*              STUN message builder and parser (IPv4 and IPv6)
  peer.*              peer test: code exchange, punching, measuring, report
  peer_proto.*        peer code, messages, statistics, prediction, targets
  group.*             group chat: room, links, live measurement, chat, /status
  group_proto.*       group messages, room codes, text cleaning, pair results
  group_room.*        the coordinator's room (used by the server and a host)
  serve.*             `nat_check serve`, the introduction server
  line_editor.*       the chat's input line (raw terminal, UTF-8, history)
  bytes.hpp           big-endian readers and writers
  udp_socket.*        RAII UDP socket (IPv4 / IPv6), parallel DNS lookups
  address.*           IP:port type, host:port parsing
  output.*            banner, result and usage text, detection JSON
  json.*              small JSON writer
  term.*              colour on / off, --hide-ip
  crc32.*             CRC-32 for FINGERPRINT and the peer code check
  colors.hpp          ANSI colour macros
tests/                unit tests (CTest), peer and group end-to-end tests
docs/HOW-IT-WORKS.md  this document
CMakeLists.txt
.github/workflows/    ci.yml, release.yml
```
