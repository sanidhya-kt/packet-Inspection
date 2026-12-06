#pragma once

#include "packet.hpp"

#include <cstdint>
#include <string>
#include <vector>

struct StreamPrefix {
    bool started = false;
    bool broken = false;
    std::uint32_t next_sequence = 0;
    std::vector<std::uint8_t> bytes;
    void add(const Packet& packet);
};

struct Flow {
    Endpoint source, destination; // direction of first observed packet
    std::uint8_t protocol = 0;
    std::string application = "unknown";
    std::string domain;
    std::uint64_t packet_count = 0;
    std::uint64_t captured_bytes = 0;
    std::uint64_t wire_bytes = 0;
    StreamPrefix forward, reverse;

    explicit Flow(const Packet& first);
    void add(const Packet& packet);
};

std::string ipv4_text(std::uint32_t address);
