"""Deterministic PCAP fixtures for the DPI integration tests (stdlib only)."""

import ipaddress
import struct
import sys
from pathlib import Path


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_packet(source: str, destination: str, protocol: int, payload: bytes,
                fragment: int = 0) -> bytes:
    source_bytes = ipaddress.IPv4Address(source).packed
    destination_bytes = ipaddress.IPv4Address(destination).packed
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, fragment,
        64, protocol, 0, source_bytes, destination_bytes,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ethernet_frame(payload: bytes, *, vlan: bool = False, ether_type: int = 0x0800) -> bytes:
    macs = bytes.fromhex("020000000002020000000001")
    if vlan:
        return macs + struct.pack("!HHH", 0x8100, 7, ether_type) + payload
    return macs + struct.pack("!H", ether_type) + payload


def udp_packet(source_port: int, destination_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def tcp_packet(source_port: int, destination_port: int, sequence: int,
               payload: bytes = b"", flags: int = 0x18) -> bytes:
    return struct.pack("!HHIIHHHH", source_port, destination_port, sequence, 0,
                       0x5000 | flags, 65535, 0, 0) + payload


def dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question


def client_hello(hostname: str) -> bytes:
    hostname_bytes = hostname.encode("ascii")
    name = b"\x00" + struct.pack("!H", len(hostname_bytes)) + hostname_bytes
    server_name = struct.pack("!H", len(name)) + name
    extension = struct.pack("!HH", 0, len(server_name)) + server_name
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" +
            struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" +
            struct.pack("!H", len(extension)) + extension)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def sample_packets() -> list[bytes]:
    local = "192.0.2.10"

    # Bidirectional DNS flow: query name is visible; response stays in the same flow.
    query = dns_query("example.com")
    dns_request = ethernet_frame(ipv4_packet(
        local, "198.51.100.20", 17, udp_packet(53000, 53, query)))
    response = query[:2] + b"\x81\x80" + query[4:]
    dns_response = ethernet_frame(ipv4_packet(
        "198.51.100.20", local, 17, udp_packet(53, 53000, response)))

    # Cleartext HTTP request and a reverse-direction response.
    request = b"GET /guide HTTP/1.1\r\nHost: Docs.Example.Com\r\nConnection: close\r\n\r\n"
    http_request = ethernet_frame(ipv4_packet(
        local, "198.51.100.30", 6, tcp_packet(41000, 80, 1001, request)))
    http_response = ethernet_frame(ipv4_packet(
        "198.51.100.30", local, 6, tcp_packet(80, 41000, 9000,
                                               b"HTTP/1.1 200 OK\r\n\r\n")))

    # TLS ClientHello spans two ordered TCP packets; first packet is retransmitted.
    hello = client_hello("api.example.com")
    split = 17
    tls_syn = ethernet_frame(ipv4_packet(
        local, "203.0.113.5", 6, tcp_packet(42000, 443, 3000, flags=0x02)))
    tls_first = ethernet_frame(ipv4_packet(
        local, "203.0.113.5", 6, tcp_packet(42000, 443, 3001, hello[:split])))
    tls_second = ethernet_frame(ipv4_packet(
        local, "203.0.113.5", 6, tcp_packet(42000, 443, 3001 + split, hello[split:])))

    # VLAN-tagged ordinary UDP datagram for the unknown-application path.
    vlan_udp = ethernet_frame(ipv4_packet(
        local, "192.0.2.99", 17, udp_packet(43000, 9999, b"opaque")), vlan=True)

    # These have no flow record but must be counted and handled safely.
    truncated_ethernet = b"\x00\x01\x02"
    truncated_ip = ethernet_frame(b"\x45\x00\x00\x28")
    fragmented = ethernet_frame(ipv4_packet(
        local, "192.0.2.77", 17, udp_packet(44000, 9999, b"part"), fragment=0x2000))
    unsupported = ethernet_frame(b"\x60" + bytes(39), ether_type=0x86DD)

    return [dns_request, dns_response, http_request, http_response, tls_syn,
            tls_first, tls_first, tls_second, vlan_udp, truncated_ethernet,
            truncated_ip, fragmented, unsupported]


def write_pcap(path: Path, packets: list[bytes], *, linktype: int = 1) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for seconds, packet in enumerate(packets, start=1):
            output.write(struct.pack("<IIII", seconds, 0, len(packet), len(packet)))
            output.write(packet)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: generate_fixture.py <output.pcap>")
    path = Path(sys.argv[1])
    packets = sample_packets()
    write_pcap(path, packets)
    print(f"Wrote {path} ({len(packets)} packets)")


if __name__ == "__main__":
    main()
