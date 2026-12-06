# Interview and demo guide

## A 60-second explanation

“I built an offline network traffic analyzer in C++20. It reads a PCAP with libpcap, safely parses Ethernet, IPv4, TCP, and UDP, groups both packet directions into flows, and identifies DNS queries, HTTP requests, and TLS ClientHello SNI when visible. A rules file gives each completed flow an allow or deny verdict based on IP, domain, or application. Packets are sent to bounded worker queues by flow hash, so TCP data stays ordered within a worker. I tested valid and malformed synthetic captures and compare single-worker with multiworker runs.”

Use the past tense for features you have personally built and verified. Avoid quoting throughput until you have recorded a benchmark on your machine.

## Five-minute demo

```sh
make test
./build/dpi --pcap build/fixtures/sample.pcap --rules docs/example.rules --threads 1
./build/dpi --pcap build/fixtures/sample.pcap --rules docs/example.rules --threads 4
```

Point to one JSON result and explain its endpoint pair, application, domain, verdict, and matched rule. Then point to the stderr summary: `packets` is the number of PCAP records, `parsed` is supported transport packets, and `flows` is the number of conversations. These numbers need not be equal.

## Questions you should be able to answer

**Why use libpcap?** It handles capture-file framing and metadata. The project still performs its own bounded Ethernet, IPv4, TCP, UDP, and application parsing.

**What prevents an out-of-bounds read?** Every header length and nested protocol length is checked against the captured byte span before access. `caplen`, not the original wire length, is the outer limit.

**How are reply packets grouped?** The two `(IP, port)` endpoints are sorted to form a direction-independent key with the transport protocol. The first observed direction is kept for display.

**Why assign an entire flow to one worker?** TLS ClientHello bytes can span TCP packets. A single worker sees packets in capture order and owns the flow's sequence and application state without a shared flow-map lock.

**What does the TCP buffering handle?** It appends consecutive payload bytes and skips retransmitted overlap in a capped prefix. A gap or out-of-order arrival stops reconstruction, so SNI may remain unknown.

**Can it inspect encrypted HTTPS content?** No. It reads the unencrypted ClientHello metadata when available. ECH can conceal the real hostname. A visible SNI is an observed client claim, not proof of what the server ultimately served.

**Does a deny rule block network traffic?** No. It reports a verdict for a flow in an offline capture. It is useful for analysis and policy simulation, but does not act as a firewall.

**Why evaluate policy at flow completion?** Domain evidence can arrive after SYN and after one or more TCP segments. Evaluating at the end lets the rule use the available hostname without retroactive packet decisions.

**Is multithreading always faster?** No. Reading, parsing, scheduling, queue contention, output, and flow mix can dominate. The project measures packets per second for a fixed capture, then compares medians over repeated runs.

**What would you add next?** IPv6 and IP fragment reassembly, bounded flow expiration, stronger out-of-order TCP reassembly, protocol coverage, and more benchmark workloads. Choose one based on the interviewer’s interest; do not present it as implemented.

## Resume bullets

- Built a C++20 offline DPI engine for Ethernet/IPv4 PCAPs, with bounds-checked TCP/UDP parsing and per-flow JSON results.
- Implemented DNS and HTTP metadata extraction plus TLS ClientHello SNI parsing across ordered TCP segments and retransmissions.
- Added ordered IP CIDR, domain, and application policies and a flow-affine multithreaded pipeline with bounded work queues.
- Validated behavior with deterministic synthetic PCAPs and malformed-input tests; measured throughput across worker counts **[insert your measured result only after benchmarking]**.

The bullets can be shortened to fit your resume. Keep the result tied to what `make test`, Linux CI, and your benchmark actually demonstrate.
