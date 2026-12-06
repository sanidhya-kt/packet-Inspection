# Network Deep Packet Inspection Engine

A C++20 portfolio project that analyzes **offline Ethernet/IPv4 PCAP captures** and reports one allow or deny decision per network flow. It combines safe packet parsing, application identification, TLS Server Name Indication (SNI) extraction, ordered policy rules, and a multithreaded producer–consumer pipeline. Python is used only to generate reproducible test captures and run integration checks.

This is an analysis tool: a deny verdict appears in the output; it does not drop live traffic or rewrite the capture.

## Quick start

Requirements: a C++20 compiler, `make`, libpcap development headers and library, and Python 3. Apple Command Line Tools provide libpcap on macOS. On Ubuntu or Debian, install `build-essential libpcap-dev python3`.

```sh
make
make fixture
make test
make sanitize
./build/dpi --pcap build/fixtures/sample.pcap
./build/dpi --pcap build/fixtures/sample.pcap --rules docs/example.rules --threads 4 --output build/results.jsonl
```

Run `./build/dpi --help` for the command-line usage. Without `--output`, JSON Lines are written to stdout. Diagnostics and the capture summary go to stderr. The `--threads` option controls the number of flow-processing workers; `1` provides the serial baseline.

## What it recognizes

| Layer | Supported behavior |
| --- | --- |
| Capture | Offline capture files through libpcap; Ethernet link type |
| Link/network | Ethernet, up to two VLAN tags, IPv4 |
| Transport | TCP and UDP, including ports and TCP sequence numbers |
| Application | DNS query names, HTTP `Host`, TLS ClientHello and visible SNI |
| Policy | Ordered allow/deny rules for IPv4 CIDRs, domain suffixes, and application names |

Each JSON record contains the first observed source and destination endpoints, transport, application, visible domain when found, packet and byte counts, verdict, and matched rule. See [the architecture guide](docs/architecture.md) for the exact data flow and limitations.

## Rules

Write one rule per line: `allow|deny ip|domain|app value`. Blank lines and `#` comments are ignored. The **first matching rule wins**; traffic with no matching rule is allowed. Domain rules match the named domain and its subdomains. For example:

```text
deny ip 203.0.113.0/24
deny domain example.com
allow app dns
```

An IP rule matches either endpoint. A domain rule uses a name visible in a DNS query, HTTP `Host`, or TLS SNI on that flow; a DNS lookup does not automatically label later TCP flows to the resolved address. Application values are `dns`, `http`, `tls`, and `unknown`.

## Learn and verify

- [Step-by-step learning guide](docs/learning-guide.md) explains the implementation from PCAP records to multithreading, with experiments to try.
- [सरल हिंदी गाइड](docs/hindi-guide.md) ZIP से प्रोजेक्ट की तुलना और interview में समझाने का आसान क्रम देती है।
- [Architecture and limits](docs/architecture.md) describes ownership, parsing boundaries, flow affinity, and classification limits.
- [Test and benchmark guide](docs/testing.md) lists fixtures, failure cases, Linux CI, and repeatable measurements.
- [Local benchmark result](docs/local-benchmark.md) records one reproducible synthetic measurement and its limits.
- [Interview and demo guide](docs/interview-guide.md) provides explanations and honest resume bullets.
- [Roadmap](docs/roadmap.md) maps the original seven steps to the finished repository.

For a repeatable synthetic throughput comparison, run `python3 tests/benchmark.py build/dpi --packets 9000 --repeats 3`. See the benchmark guide before using any result on a resume.

The core is intentionally kept at a medium project scope. It does not decrypt TLS, reconstruct IP fragments, capture live interfaces, or inspect IPv6/QUIC. [Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) can conceal the real TLS hostname; a visible outer name is not proof of the destination website.
