#include "flow.hpp"
#include "protocol.hpp"

#include <algorithm>
#include <cstdint>
#include <span>

namespace {
constexpr std::size_t max_prefix_bytes = 64 * 1024;
}

void StreamPrefix::add(const Packet& packet) {
    if (broken || packet.payload.empty() || bytes.size() >= max_prefix_bytes) {
        return;
    }
    if (!started) {
        started = true;
        next_sequence = packet.sequence;
    }

    const std::int32_t delta = static_cast<std::int32_t>(packet.sequence - next_sequence);
    if (delta > 0) {
        // A gap means we cannot trust the remaining TLS/HTTP prefix.
        broken = true;
        return;
    }

    std::size_t overlap = delta < 0 ? std::size_t(-std::int64_t(delta)) : 0;
    if (overlap >= packet.payload.size()) {
        return; // Already received these bytes.
    }
    std::size_t count = std::min(packet.payload.size() - overlap,
                                 max_prefix_bytes - bytes.size());
    bytes.insert(bytes.end(), packet.payload.begin() + overlap,
                 packet.payload.begin() + overlap + count);
    next_sequence += static_cast<std::uint32_t>(count);
}

Flow::Flow(const Packet& first) : source(first.source), destination(first.destination),
                                  protocol(first.protocol) {}

void Flow::add(const Packet& packet) {
    ++packet_count;
    captured_bytes += packet.captured_bytes;
    wire_bytes += packet.wire_bytes;
    if (protocol == 17) {
        if ((packet.source.port == 53 || packet.destination.port == 53) &&
            application == "unknown") {
            if (auto question = dns_question(packet.payload)) {
                application = "dns";
                domain = *question;
            }
        }
        return;
    }
    StreamPrefix& stream = packet.source == source && packet.destination == destination
                               ? forward : reverse;
    stream.add(packet);
    std::span<const std::uint8_t> prefix(stream.bytes);
    if (application == "unknown") {
        if (looks_like_http(prefix)) {
            application = "http";
        } else if (looks_like_tls(prefix)) {
            application = "tls";
        }
    }
    if (domain.empty() && application == "http") {
        if (auto host = http_host(prefix)) domain = *host;
    } else if (domain.empty() && application == "tls") {
        if (auto name = tls_sni(prefix)) domain = *name;
    }
}

std::string ipv4_text(std::uint32_t address) {
    return std::to_string((address >> 24) & 255) + '.' +
           std::to_string((address >> 16) & 255) + '.' +
           std::to_string((address >> 8) & 255) + '.' +
           std::to_string(address & 255);
}
