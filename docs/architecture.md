# Architecture and design decisions

## Data path

```mermaid
flowchart LR
    A[Offline PCAP] --> B[libpcap reader]
    B --> C[Checked Ethernet / IPv4 / TCP / UDP parser]
    C -->|valid packets| D[Hash canonical flow key]
    C -->|invalid or unsupported| S[Summary counters]
    D --> Q[Bounded worker queues]
    Q --> W[Per-worker flow state]
    W --> P[DNS / HTTP / TLS recognition]
    P --> R[Ordered policy rules]
    R --> O[JSON Lines flow results]
    O --> S
```

The reader calls `pcap_open_offline` and repeatedly calls `pcap_next_ex`. Its libpcap handle is owned by a C++ RAII wrapper. libpcap owns each returned byte buffer only until the next read, so the parser copies the transport payload that workers need. The reader accepts Ethernet captures (`DLT_EN10MB`); another capture link type is a clear input error.

The producer parses enough of each packet to derive a canonical flow key and dispatches it to a bounded queue. A worker owns its flow table, updates packet counts and application evidence, then produces a result at end of capture. All packets with the same key reach one worker in capture order. The output order between different workers can vary, but their flow records should be equivalent.

## Header and memory boundaries

`packet.cpp` reads network bytes through checked offsets. It begins after the 14-byte Ethernet header, follows at most two 4-byte VLAN tags, verifies IPv4 version and header length, then uses the IPv4 total length to bound TCP or UDP parsing. A TCP data offset and UDP length must fit inside that IPv4 boundary. The parser uses the **captured** byte count as the outer bound, even if the PCAP record reports a larger original wire length.

Unsupported protocols and IP fragments are counted separately from malformed packets. IP fragment reassembly, IPv4/TCP/UDP checksum validation, and snaplen-shortened packet recovery are outside version one. A packet missing bytes needed by its declared lengths is malformed for this analyzer.

## Flow and application state

A flow key consists of transport protocol plus the two `(IPv4 address, port)` endpoints sorted into a consistent order. Sorting makes both directions of a conversation map to the same worker. The JSON result retains the first observed packet's direction as its displayed source and destination.

- **DNS:** The UDP query header and first question name are checked before using the name. A DNS query's name belongs to that DNS flow only; there is no DNS response cache linking it to later connections.
- **HTTP:** Recognized request methods and a complete cleartext header block supply the `Host` value when present.
- **TLS:** A ClientHello starts inside TLS handshake records. The parser checks each nested length before reading the server-name extension. It can use consecutive TCP payload segments and ignore repeated bytes from retransmissions. The retained prefix is capped, so a very large or incomplete handshake produces no domain.

The application can remain `unknown`, including a capture containing only a TCP SYN. TLS traffic can be labeled `tls` even when the hostname is unavailable. TLS SNI describes a name announced by the client; the engine does not authenticate it, decrypt application data, or infer the site from the destination IP. With [Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html), the visible name may be absent or may represent a public cover name.

## Policy and concurrency

Rules are read before processing the capture. Each flow is evaluated after its available application evidence has been gathered, so a domain rule can use a hostname seen later than the first packet. Rules are checked from top to bottom; the first matching rule decides the verdict. IP CIDRs match either endpoint. A domain rule matches `example.com` and names ending in `.example.com`, avoiding a false match on `notexample.com`. Unmatched flows are allowed.

The queue bound provides backpressure: if workers fall behind, the producer waits instead of accumulating unlimited queued packets. The flow table itself grows with the number of distinct flows in the capture; version one has no flow expiration. That is a deliberate portfolio scope limit and should be considered when choosing benchmark captures. Worker count is configurable, but throughput also depends on capture reading, parsing, workload mix, and the cost of thread coordination; speedup is measured rather than assumed.
