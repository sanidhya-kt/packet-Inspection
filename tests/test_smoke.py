"""End-to-end tests for capture parsing, classification, policy and concurrency."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from generate_fixture import (client_hello, ethernet_frame, ipv4_packet, sample_packets,
                              tcp_packet, write_pcap)


def invoke(binary: Path, *arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(binary), *(str(item) for item in arguments)],
                          capture_output=True, text=True, timeout=20)


def records(result: subprocess.CompletedProcess[str]) -> list[dict]:
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines()]


def index_flows(flows: list[dict]) -> dict[int, dict]:
    assert len(flows) == 4, flows
    by_port = {flow["source_port"]: flow for flow in flows}
    assert set(by_port) == {53000, 41000, 42000, 43000}, by_port
    return by_port


def test_classification(binary: Path, fixture: Path) -> None:
    result = invoke(binary, "--pcap", fixture, "--threads", 1)
    by_port = index_flows(records(result))

    dns = by_port[53000]
    assert dns["transport"] == "udp" and dns["application"] == "dns", dns
    assert dns["domain"] == "example.com" and dns["packet_count"] == 2, dns
    assert dns["source_ip"] == "192.0.2.10" and dns["destination_ip"] == "198.51.100.20", dns

    http = by_port[41000]
    assert http["transport"] == "tcp" and http["application"] == "http", http
    assert http["domain"] == "docs.example.com" and http["packet_count"] == 2, http

    tls = by_port[42000]
    assert tls["transport"] == "tcp" and tls["application"] == "tls", tls
    assert tls["domain"] == "api.example.com" and tls["packet_count"] == 4, tls

    vlan = by_port[43000]
    assert vlan["application"] == "unknown" and vlan["domain"] is None, vlan
    assert vlan["packet_count"] == 1, vlan

    assert all(flow["verdict"] == "allow" and flow["matched_rule"] is None
               for flow in by_port.values()), by_port
    assert all(flow["captured_bytes"] == flow["wire_bytes"] for flow in by_port.values())
    for expected in ("packets=13", "parsed=9", "malformed=2", "unsupported=1",
                     "fragmented=1", "flows=4"):
        assert expected in result.stderr, (expected, result.stderr)
    print("PASS: Ethernet, VLAN, DNS, HTTP, TLS SNI, TCP retransmission, flow grouping")


def test_rules(binary: Path, fixture: Path, directory: Path) -> None:
    rules = directory / "rules.txt"
    rules.write_text("# first-match policy\n"
                     "allow domain api.example.com\n"
                     "deny ip 203.0.113.0/24\n"
                     "deny domain example.com\n"
                     "deny app unknown\n")
    result = invoke(binary, "--pcap", fixture, "--rules", rules)
    by_port = index_flows(records(result))
    assert by_port[42000]["verdict"] == "allow", by_port[42000]
    assert "allow domain api.example.com" in by_port[42000]["matched_rule"]
    assert by_port[53000]["verdict"] == "deny", by_port[53000]
    assert "deny domain example.com" in by_port[53000]["matched_rule"]
    assert by_port[41000]["verdict"] == "deny", by_port[41000]
    assert "deny domain example.com" in by_port[41000]["matched_rule"]
    assert by_port[43000]["verdict"] == "deny", by_port[43000]
    assert "deny app unknown" in by_port[43000]["matched_rule"]

    # Reverse two matching rules: the IP rule must now win for the TLS flow.
    rules.write_text("deny ip 203.0.113.0/24\nallow domain api.example.com\n")
    reversed_rules = index_flows(records(invoke(binary, "--pcap", fixture, "--rules", rules)))
    assert reversed_rules[42000]["verdict"] == "deny", reversed_rules[42000]
    assert "deny ip 203.0.113.0/24" in reversed_rules[42000]["matched_rule"]

    invalid = directory / "invalid-rules.txt"
    invalid.write_text("deny ip not-an-address\n")
    bad = invoke(binary, "--pcap", fixture, "--rules", invalid)
    assert bad.returncode != 0 and "rule" in bad.stderr.lower(), bad
    print("PASS: IP, domain, app policies, precedence, and invalid rules")


def test_threads_and_output(binary: Path, fixture: Path, directory: Path) -> None:
    single = records(invoke(binary, "--pcap", fixture, "--threads", 1))
    parallel = records(invoke(binary, "--pcap", fixture, "--threads", 4))
    canonical = lambda flows: sorted(flows, key=lambda flow: (flow["source_ip"], flow["source_port"]))
    assert canonical(single) == canonical(parallel), (single, parallel)

    output = directory / "results.jsonl"
    to_file = invoke(binary, "--pcap", fixture, "--threads", 2, "--output", output)
    assert to_file.returncode == 0, to_file.stderr
    saved = [json.loads(line) for line in output.read_text().splitlines()]
    assert canonical(saved) == canonical(single), saved

    invalid_threads = invoke(binary, "--pcap", fixture, "--threads", 0)
    assert invalid_threads.returncode != 0, invalid_threads
    print("PASS: worker-count equivalence, JSONL output file, invalid thread count")


def test_failures(binary: Path, fixture: Path, directory: Path) -> None:
    same_path = invoke(binary, "--pcap", fixture, "--output", fixture)
    assert same_path.returncode != 0 and "output path" in same_path.stderr, same_path

    missing = invoke(binary, "--pcap", directory / "missing.pcap")
    assert missing.returncode != 0 and "cannot open capture" in missing.stderr, missing

    broken = directory / "broken.pcap"
    broken.write_bytes(b"not a pcap")
    invalid = invoke(binary, "--pcap", broken)
    assert invalid.returncode != 0 and "cannot open capture" in invalid.stderr, invalid

    wrong_link = directory / "raw-ip.pcap"
    write_pcap(wrong_link, sample_packets()[:1], linktype=101)
    unsupported = invoke(binary, "--pcap", wrong_link)
    assert unsupported.returncode != 0 and "data-link" in unsupported.stderr, unsupported

    first = sample_packets()[0]
    all_prefixes = directory / "all-prefixes.pcap"
    write_pcap(all_prefixes, [first[:length] for length in range(len(first))])
    truncation = invoke(binary, "--pcap", all_prefixes, "--threads", 2)
    assert truncation.returncode == 0, truncation.stderr
    assert records(truncation) == [], truncation.stdout
    assert f"malformed={len(first)}" in truncation.stderr, truncation.stderr
    print("PASS: missing/invalid capture, unsupported link type, every truncated prefix")


def test_partial_retransmission(binary: Path, directory: Path) -> None:
    hello = client_hello("overlap.example.com")
    packets = []
    for sequence, chunk in ((1000, hello[:20]), (1010, hello[10:40]),
                            (1040, hello[40:])):
        packets.append(ethernet_frame(ipv4_packet(
            "192.0.2.10", "203.0.113.10", 6,
            tcp_packet(50000, 443, sequence, chunk))))
    capture = directory / "overlap.pcap"
    write_pcap(capture, packets)
    flows = records(invoke(binary, "--pcap", capture))
    assert len(flows) == 1 and flows[0]["domain"] == "overlap.example.com", flows
    assert flows[0]["packet_count"] == 3, flows
    print("PASS: partial TCP retransmission overlap")


def test_tcp_gap(binary: Path, directory: Path) -> None:
    hello = client_hello("hidden.example.com")
    packets = []
    for sequence, chunk in ((1000, hello[:17]), (1040, hello[40:]),
                            (1017, hello[17:40])):
        packets.append(ethernet_frame(ipv4_packet(
            "192.0.2.10", "203.0.113.11", 6,
            tcp_packet(50001, 443, sequence, chunk))))
    capture = directory / "gap.pcap"
    write_pcap(capture, packets)
    flows = records(invoke(binary, "--pcap", capture))
    assert len(flows) == 1 and flows[0]["application"] == "tls", flows
    assert flows[0]["domain"] is None, flows
    print("PASS: TCP gap leaves TLS domain unknown")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: test_smoke.py <binary> <sample.pcap>")
    binary = Path(sys.argv[1]).resolve()
    fixture = Path(sys.argv[2]).resolve()
    test_classification(binary, fixture)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        test_rules(binary, fixture, directory)
        test_threads_and_output(binary, fixture, directory)
        test_failures(binary, fixture, directory)
        test_partial_retransmission(binary, directory)
        test_tcp_gap(binary, directory)


if __name__ == "__main__":
    main()
