#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <string>

struct CaptureSummary {
    std::uint64_t packets = 0;
    std::uint64_t captured_bytes = 0;
    std::uint64_t wire_bytes = 0;
};

using PacketCallback = std::function<void(std::span<const std::uint8_t>,
                                          std::uint32_t, std::uint32_t)>;

// Only Ethernet captures are accepted. The byte span is valid during the callback.
CaptureSummary read_capture(const std::string& path, const PacketCallback& callback);
