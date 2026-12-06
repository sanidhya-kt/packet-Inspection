# Learn the engine from scratch

Read this guide in order while inspecting the source. Every section gives you a concept, the implementation path, a command or observation, and a small experiment. The project remains runnable after all seven original milestones.

## 1. PCAP and the C++ entry point

**Concept.** A PCAP has a global header describing the capture format and a sequence of timestamped packet records. Each record gives both a captured size (`caplen`) and original wire size (`len`). If a capture was truncated by its snapshot limit, only `caplen` bytes exist in the file.

**Implementation.** `main.cpp` parses command-line options. `pcap_reader.cpp` opens the saved capture with libpcap and invokes a callback for each record. A `std::unique_ptr` with a custom deleter calls `pcap_close` on success or error. The bytes from libpcap are borrowed and must be consumed before the next read.

**Try:** run `make fixture`, then `./build/dpi --pcap build/fixtures/sample.pcap`. Compare packet totals on stderr with the number of flow JSON lines on stdout. Several packets can belong to one flow.

## 2. Ethernet, IPv4, TCP, and UDP

**Concept.** Network headers are nested. An Ethernet header normally occupies 14 bytes; a VLAN tag inserts 4 more bytes. IPv4's IHL field tells us its header length in 4-byte words, and its total length bounds the IP packet. TCP's data-offset field likewise gives its header length. UDP has an explicit datagram length. Multibyte fields on the wire use network byte order (big endian).

**Implementation.** `packet.cpp` checks each length before reading or slicing. It reports malformed, unsupported, and fragmented packets separately. The captured length is the ultimate memory boundary. It extracts endpoints, protocol, TCP sequence number, and payload for supported packets.

**Exercise:** draw the offset of the UDP payload in an Ethernet + IPv4 packet with no options: `14 + 20 + 8 = 42` bytes. Add one VLAN tag and recompute it. Look for the corresponding offset changes in the parser.

## 3. Conversations and application clues

**Concept.** A five-tuple is source IP, source port, destination IP, destination port, and transport protocol. A reply reverses the endpoints but belongs to the same conversation. Layer 4 ports are hints; application bytes provide stronger evidence.

**Implementation.** The flow key sorts the two endpoints so both packet directions share state. DNS parsing reads a query question name from label lengths. HTTP recognition checks a request method and extracts a visible `Host` header. A flow with no recognized application remains `unknown`.

**Exercise:** find the DNS query and TCP SYN in the generated fixture. Explain why only the DNS flow has a domain and why a SYN by itself cannot reveal an application hostname.

## 4. TLS ClientHello and SNI

**Concept.** A TLS handshake record has a 5-byte record header. The ClientHello handshake begins with a type and a 3-byte length. Within it, extension type `0` can carry a `server_name` list. Each nested length must be checked before reading. TCP may split one ClientHello over several packets, so inspecting each packet independently misses some names. See [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) and [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066.html).

**Implementation.** A per-direction TCP prefix uses sequence numbers to append consecutive bytes and skip retransmitted overlaps. The TLS parser collects handshake bytes across complete records and extracts a valid visible hostname. Gaps, incomplete data, malformed lengths, and the prefix cap leave the domain unknown; an identified TLS flow can still be classified as `tls`.

**Exercise:** run the integration fixture containing a split ClientHello and compare its domain result with the test expectation. Then explain why a retransmitted segment should not append duplicate bytes.

## 5. Ordered allow and deny rules

**Concept.** A rule is a predicate plus a verdict. IPv4 CIDR tests an address against a network mask. A domain suffix needs a dot boundary: `sub.example.com` matches `example.com`, while `notexample.com` does not. Rule order resolves conflicts.

**Implementation.** The rule loader validates each line before traffic is analyzed. At flow completion, it checks rules in file order. The first match yields `allow` or `deny` and a matched-rule description; otherwise the verdict is `allow`.

**Try:** copy `docs/example.rules` to a temporary file and add `deny domain example.com` immediately above `allow app dns`. Run the fixture and note the DNS flow's verdict. Swap those two lines and run it again; the first matching rule changes the result.

## 6. The producer–consumer pipeline

**Concept.** A producer reads work, worker threads consume it, and bounded queues limit pending work. A TCP flow needs ordered processing. Hashing its canonical key to one worker provides flow affinity while independent flows can run concurrently.

**Implementation.** The producer reads and parses packets, then submits each supported packet to a worker queue. Workers own separate flow tables, so routine flow updates need no shared map lock. Closing queues signals end of input. Worker results are serialized as JSON Lines. Output line order may differ between thread counts; compare records by flow identity.

**Try:** process the same fixture with `--threads 1` and `--threads 4`; compare parsed JSON objects after sorting by endpoint and transport. Explain why the number of flows stays the same.

## 7. Validation and resume presentation

**Concept.** A networking project needs both positive examples and deliberately broken input. A performance claim needs a measured workload, thread counts, machine details, and repeatable commands.

**Implementation.** `make test` generates deterministic traffic and verifies classification, policies, split TLS, malformed input, and worker equivalence. GitHub Actions runs the suite on Ubuntu with libpcap. [Testing and benchmarking](testing.md) gives the commands and a result template.

**Resume language, once your own Linux CI and benchmark pass:** “Built a C++20 offline DPI engine for Ethernet/IPv4 PCAPs, parsing TCP/UDP, DNS and HTTP metadata, and TLS ClientHello SNI; added ordered IP/domain/application policies and a flow-affine multithreaded pipeline.” Add numerical throughput only after measuring it. The engine reports policy verdicts; it does not block live network traffic.
