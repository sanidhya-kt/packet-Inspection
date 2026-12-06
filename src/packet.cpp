#include "packet.hpp"

#include <cstddef>
#include <initializer_list>

namespace {
bool has(std::span<const std::uint8_t> data, std::size_t offset, std::size_t length) {
    return offset <= data.size() && length <= data.size() - offset;
}
std::uint16_t u16(std::span<const std::uint8_t> data, std::size_t at) {
    return (std::uint16_t(data[at]) << 8) | data[at + 1];
}
std::uint32_t u32(std::span<const std::uint8_t> data, std::size_t at) {
    return (std::uint32_t(u16(data, at)) << 16) | u16(data, at + 2);
}
}

std::size_t FlowKeyHash::operator()(const FlowKey& key) const noexcept {
    std::size_t h = key.protocol;
    for (std::size_t part : {std::size_t(key.low.ip), std::size_t(key.low.port),
                              std::size_t(key.high.ip), std::size_t(key.high.port)})
        h ^= part + 0x9e3779b9 + (h << 6) + (h >> 2);
    return h;
}

FlowKey Packet::key() const {
    return source < destination ? FlowKey{source, destination, protocol}
                                : FlowKey{destination, source, protocol};
}

ParseStatus parse_packet(std::span<const std::uint8_t> b, Packet& out) {
    if (!has(b, 0, 14)) return ParseStatus::malformed;
    std::size_t pos = 14;
    std::uint16_t ether_type = u16(b, 12);
    for (int tags = 0; ether_type == 0x8100 || ether_type == 0x88a8; ++tags) {
        if (tags == 2) return ParseStatus::unsupported;
        if (!has(b, pos, 4)) return ParseStatus::malformed;
        ether_type = u16(b, pos + 2);
        pos += 4;
    }
    if (ether_type != 0x0800) return ParseStatus::unsupported;
    if (!has(b, pos, 20)) return ParseStatus::malformed;
    if ((b[pos] >> 4) != 4) return ParseStatus::malformed;
    std::size_t ip_header = std::size_t(b[pos] & 0x0f) * 4;
    if (ip_header < 20 || !has(b, pos, ip_header)) return ParseStatus::malformed;
    std::size_t ip_length = u16(b, pos + 2);
    if (ip_length < ip_header || !has(b, pos, ip_length)) return ParseStatus::malformed;
    std::uint16_t fragment = u16(b, pos + 6);
    if (fragment & 0x3fff) return ParseStatus::fragmented;
    out.protocol = b[pos + 9];
    if (out.protocol != 6 && out.protocol != 17) return ParseStatus::unsupported;
    out.source.ip = u32(b, pos + 12);
    out.destination.ip = u32(b, pos + 16);
    std::size_t transport = pos + ip_header;
    std::size_t end = pos + ip_length;
    if (out.protocol == 6) {
        if (end - transport < 20) return ParseStatus::malformed;
        std::size_t tcp_header = std::size_t(b[transport + 12] >> 4) * 4;
        if (tcp_header < 20 || tcp_header > end - transport) return ParseStatus::malformed;
        out.source.port = u16(b, transport);
        out.destination.port = u16(b, transport + 2);
        out.sequence = u32(b, transport + 4);
        out.tcp_flags = b[transport + 13];
        transport += tcp_header;
    } else {
        if (end - transport < 8) return ParseStatus::malformed;
        std::size_t udp_length = u16(b, transport + 4);
        if (udp_length < 8 || udp_length > end - transport) return ParseStatus::malformed;
        out.source.port = u16(b, transport);
        out.destination.port = u16(b, transport + 2);
        end = transport + udp_length;
        transport += 8;
    }
    out.payload.assign(b.begin() + transport, b.begin() + end);
    return ParseStatus::ok;
}
