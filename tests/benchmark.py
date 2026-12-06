"""Optional, reproducible offline PCAP throughput comparison.

Usage: python3 tests/benchmark.py build/dpi [--packets 9000] [--repeats 3]
The result is a local measurement, not a speedup assertion.
"""

import argparse
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from generate_fixture import sample_packets, write_pcap


def with_client_port(frame: bytes, port: int, *, response: bool = False) -> bytes:
    """Change only the synthetic client's port; checksums are zero in fixtures."""
    data = bytearray(frame)
    vlan_bytes = 4 if data[12:14] == b"\x81\x00" else 0
    transport = 14 + vlan_bytes + 20
    struct.pack_into("!H", data, transport + (2 if response else 0), port)
    return bytes(data)


def benchmark_packets(target: int) -> list[bytes]:
    # The first nine records are four valid flows; remaining fixture records
    # deliberately contain malformed/unsupported traffic and are excluded here.
    base = sample_packets()[:9]
    groups = (target + len(base) - 1) // len(base)
    if groups > 10_000:
        raise ValueError("--packets must be at most 90000 for unique client ports")
    result = []
    for group in range(groups):
        result.extend((
            with_client_port(base[0], 53000 + group),
            with_client_port(base[1], 53000 + group, response=True),
            with_client_port(base[2], 41000 + group),
            with_client_port(base[3], 41000 + group, response=True),
            *(with_client_port(frame, 42000 + group) for frame in base[4:8]),
            with_client_port(base[8], 43000 + group),
        ))
    return result


def measure(binary: Path, capture: Path, output: Path, workers: int, repeats: int) -> list[float]:
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        run = subprocess.run(
            [str(binary), "--pcap", str(capture), "--threads", str(workers),
             "--output", str(output)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            timeout=120,
        )
        elapsed = time.perf_counter() - start
        if run.returncode:
            raise RuntimeError(f"engine failed with {workers} workers: {run.stderr}")
        times.append(elapsed)
    return times


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="compiled DPI executable")
    parser.add_argument("--packets", type=int, default=9000, help="approximate packet count (max 90000)")
    parser.add_argument("--repeats", type=int, default=3, help="runs per worker setting")
    args = parser.parse_args()
    if args.packets < 1 or args.repeats < 1:
        parser.error("--packets and --repeats must be positive")
    if args.packets > 90_000:
        parser.error("--packets must be at most 90000")
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"executable not found: {binary}")

    packets = benchmark_packets(args.packets)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        capture = directory / "benchmark.pcap"
        output = directory / "results.jsonl"
        write_pcap(capture, packets)
        print(f"Capture: {len(packets)} packets, {len(packets) // 9 * 4} independent flows")
        print(f"Runs per setting: {args.repeats}; includes capture reading and JSONL writing")
        for workers in (1, 4):
            times = measure(binary, capture, output, workers, args.repeats)
            median = statistics.median(times)
            print(f"workers={workers}: median={median:.3f} s, "
                  f"throughput={len(packets) / median:,.0f} packets/s")


if __name__ == "__main__":
    main()
