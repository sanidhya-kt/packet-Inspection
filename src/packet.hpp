#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

struct Endpoint {
    std::uint32_t ip = 0; // IPv4 address as a big-endian numeric value
    std::uint16_t port = 0;
    bool operator==(const Endpoint&) const = default;
    bool operator<(const Endpoint& other) const {
        return ip < other.ip || (ip == other.ip && port < other.port);
    }
};

struct FlowKey {
    Endpoint low, high;
    std::uint8_t protocol = 0;
    bool operator==(const FlowKey&) const = default;
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const noexcept;
};

struct Packet {
    Endpoint source, destination;
    std::uint8_t protocol = 0; // 6 TCP, 17 UDP
    std::uint32_t sequence = 0;
    std::uint8_t tcp_flags = 0;
    std::uint32_t captured_bytes = 0;
    std::uint32_t wire_bytes = 0;
    std::vector<std::uint8_t> payload;
    FlowKey key() const;
};

enum class ParseStatus { ok, malformed, unsupported, fragmented };
ParseStatus parse_packet(std::span<const std::uint8_t> bytes, Packet& result);
