# Local synthetic benchmark

Measured on 23 November 2026 in the macOS arm64 development environment with Apple clang 21 and the optimized Makefile build. The fixture generator created 90,000 valid packets across 40,000 independent flows. Each setting ran three times; the table shows the median wall-clock time, including PCAP reading and JSONL writing.

| Workers | Median elapsed | Median throughput |
| ---: | ---: | ---: |
| 1 | 0.073 s | 1,240,297 packets/s |
| 4 | 0.128 s | 703,213 packets/s |

Command: `python3 tests/benchmark.py build/dpi --packets 90000 --repeats 3`

This synthetic workload is small and flow-heavy. Four workers were slower here; queueing, scheduling, and output costs are likely contributors, though they were not profiled separately. The result demonstrates a measured processing baseline and a working multithreaded design; it does not establish speedup on other traffic. Run the command on your own machine and a representative capture before using a performance number on your resume.
