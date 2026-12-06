# Implementation roadmap

The engine follows the seven milestones in the original plan. Each milestone now has code, documentation, and a repeatable way to check it.

| Step | Implemented result | How to inspect it |
| --- | --- | --- |
| 1. Foundation | C++20 build, libpcap reader, deterministic PCAP generator | `make fixture` and `make test` |
| 2. Packet parsing | Checked Ethernet/VLAN/IPv4/TCP/UDP parsing; malformed, unsupported, and fragmented counts | `src/packet.cpp`, integration tests |
| 3. Flows and applications | Direction-independent flow keys, DNS question and HTTP Host extraction | `src/flow.cpp`, `src/protocol.cpp` |
| 4. TLS SNI | Checked ClientHello parser and capped ordered TCP prefix with retransmission handling | `src/protocol.cpp`, TLS fixtures |
| 5. Rules | First-match allow/deny decisions for IP CIDR, domain suffix, and application | `src/rules.cpp`, `docs/example.rules` |
| 6. Threads | Bounded queues, flow-affine workers, result writer, configurable worker count | `src/main.cpp`, one/four-worker comparison |
| 7. Portfolio | Linux CI workflow, sanitizer target, benchmark helper, architecture and interview guides | `.github/workflows/ci.yml`, `make sanitize`, `tests/benchmark.py` |

The local test suite can be run now. The Linux workflow is configured and will run after the source is published to a GitHub repository; the workflow file alone does not establish a passing Linux result. Keep throughput numbers off the resume until you run the benchmark on a larger representative capture.

Version one is an **offline flow analyzer**. A `deny` verdict appears in JSON Lines; the tool does not modify PCAP data or enforce a live network policy. Further work could add IPv6, fragment handling, out-of-order TCP buffering, and flow expiration.
