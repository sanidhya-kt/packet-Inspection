# Testing and benchmarking

## Functional checks

```sh
make test
make sanitize
```

The integration suite builds a deterministic PCAP with Python's standard library and invokes the real `dpi` binary. It checks recognizable DNS, HTTP, and TLS traffic, including TLS data split over TCP segments and retransmissions. It also checks malformed or unsupported inputs, rule precedence, errors for missing or invalid files, and equivalent per-flow results with different worker counts. A generated capture is committed to neither source control nor the published results: `make fixture` regenerates it in `build/`.

`make sanitize` builds a separate instrumented binary in `build/sanitize/` and runs the same integration checks with compiler sanitizers. It is especially useful after changing length checks or TCP prefix handling.

The Linux workflow at `.github/workflows/ci.yml` installs `libpcap-dev` and runs `make test` on Ubuntu. Local macOS tests and a successful Linux CI run together support the project's cross-platform claim. A workflow file alone is not evidence that CI has passed.

## Benchmark protocol

Start with the reproducible synthetic benchmark. It runs the same generated capture with one and four workers and prints elapsed time and packets per second without assuming a speedup:

```sh
python3 tests/benchmark.py build/dpi --packets 9000 --repeats 3
```

It accepts up to 90,000 packets. A [local 90,000-packet result](local-benchmark.md) records the measured configuration and its limits.

For a resume number, repeat the comparison with a larger, permission-cleared PCAP containing many independent flows. Record capture size and flow mix, machine CPU, compiler, and run count. Keep the same capture and rules for both runs:

```sh
./build/dpi --pcap large.pcap --threads 1 --output build/one.jsonl
./build/dpi --pcap large.pcap --threads 4 --output build/four.jsonl
```

The stderr summary reports processing time and packets per second. Run each configuration several times, compare medians, and report the measured throughput ratio `four-worker median packets/s / one-worker median packets/s`. For correctness, compare the two JSONL outputs after sorting parsed records by flow identity; concurrent output line order may differ. A small two-packet fixture is for correctness and cannot demonstrate throughput scaling.

More workers can be slower on a small capture or when parsing, queue transfers, and JSONL output dominate. Treat that as a result to explain, not a test failure or a reason to change the numbers reported.

| Measurement | Value to record |
| --- | --- |
| Machine and CPU | Model, core count, RAM |
| Build | Compiler version and optimization flags |
| Capture | File size, packet count, approximate application mix |
| One worker | Median packets/s over repeated runs |
| Four workers | Median packets/s over repeated runs |
| Result | Ratio and whether per-flow JSON records match |

## Limits to mention in an interview

- The analyzer accepts offline Ethernet/IPv4 TCP and UDP captures; it counts or rejects unsupported formats.
- Ordered TCP segments and retransmissions are handled for the initial prefix. A gap or out-of-order data can leave the hostname unknown.
- SNI is visible metadata when present. ECH can hide the actual hostname; TLS payloads are not decrypted.
- Policy decisions are reports on completed flows. They do not rewrite a PCAP or enforce a live firewall rule.
- Worker queues and TLS prefixes are bounded; the flow table can grow with the number of distinct capture flows.
