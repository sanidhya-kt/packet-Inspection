#include "protocol.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>
#include <vector>

namespace {
bool has(std::span<const std::uint8_t> b, std::size_t at, std::size_t n) {
    return at <= b.size() && n <= b.size() - at;
}
std::uint16_t u16(std::span<const std::uint8_t> b, std::size_t at) {
    return (std::uint16_t(b[at]) << 8) | b[at + 1];
}
std::uint32_t u24(std::span<const std::uint8_t> b, std::size_t at) {
    return (std::uint32_t(b[at]) << 16) | (std::uint32_t(b[at + 1]) << 8) | b[at + 2];
}
bool valid_domain(const std::string& s) {
    if (s.empty() || s.size() > 253 || s.front() == '.' || s.back() == '.') return false;
    std::size_t label = 0;
    for (unsigned char c : s) {
        if (c == '.') { if (!label || label > 63) return false; label = 0; }
        else if (std::isalnum(c) || c == '-') ++label;
        else return false;
    }
    return label > 0 && label <= 63;
}
std::optional<std::string> parse_client_hello(std::span<const std::uint8_t> h) {
    // ClientHello starts with a 2-byte version and 32 random bytes.
    if (!has(h, 0, 34)) {
        return std::nullopt;
    }
    std::size_t offset = 34;
    if (!has(h, offset, 1)) {
        return std::nullopt;
    }

    std::size_t session_length = h[offset++];
    if (!has(h, offset, session_length + 2)) {
        return std::nullopt;
    }
    offset += session_length;

    std::size_t cipher_length = u16(h, offset);
    offset += 2;
    if (!has(h, offset, cipher_length + 1)) {
        return std::nullopt;
    }
    offset += cipher_length;

    std::size_t compression_length = h[offset++];
    if (!has(h, offset, compression_length + 2)) {
        return std::nullopt;
    }
    offset += compression_length;

    std::size_t extensions_length = u16(h, offset);
    offset += 2;
    if (!has(h, offset, extensions_length)) {
        return std::nullopt;
    }
    std::size_t extensions_end = offset + extensions_length;

    while (offset + 4 <= extensions_end) {
        std::uint16_t type = u16(h, offset);
        std::size_t length = u16(h, offset + 2);
        offset += 4;
        if (length > extensions_end - offset) {
            return std::nullopt;
        }

        if (type == 0 && length >= 5) { // server_name extension
            std::size_t list_length = u16(h, offset);
            if (list_length < 3 || list_length + 2 > length) {
                return std::nullopt;
            }
            std::size_t name_offset = offset + 2;
            std::size_t list_end = name_offset + list_length;
            while (name_offset + 3 <= list_end) {
                std::uint8_t name_type = h[name_offset++];
                std::size_t name_length = u16(h, name_offset);
                name_offset += 2;
                if (name_length > list_end - name_offset) {
                    return std::nullopt;
                }
                if (name_type == 0) {
                    std::string name(reinterpret_cast<const char*>(h.data() + name_offset),
                                     name_length);
                    name = normalize_domain(name);
                    if (valid_domain(name)) {
                        return name;
                    }
                }
                name_offset += name_length;
            }
        }
        offset += length;
    }
    return std::nullopt;
}
}

std::string normalize_domain(std::string name) {
    while (!name.empty() && name.back() == '.') name.pop_back();
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return name;
}

std::optional<std::string> dns_question(std::span<const std::uint8_t> b) {
    if (!has(b, 0, 12) || (b[2] & 0x80) || u16(b, 4) == 0) return std::nullopt;
    std::size_t p = 12;
    std::string name;
    for (int labels = 0; labels < 128; ++labels) {
        if (!has(b, p, 1)) return std::nullopt;
        std::size_t n = b[p++];
        if (n == 0) {
            if (!has(b, p, 4)) return std::nullopt;
            name = normalize_domain(name);
            return valid_domain(name) ? std::optional<std::string>(name) : std::nullopt;
        }
        if (n > 63 || !has(b, p, n) || name.size() + n + 1 > 253) return std::nullopt;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(b.data() + p), n);
        p += n;
    }
    return std::nullopt;
}

bool looks_like_http(std::span<const std::uint8_t> b) {
    static constexpr std::string_view methods[] = {"GET ", "POST ", "HEAD ", "PUT ",
                                                     "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};
    for (auto method : methods)
        if (b.size() >= method.size() && std::memcmp(b.data(), method.data(), method.size()) == 0)
            return true;
    return false;
}

std::optional<std::string> http_host(std::span<const std::uint8_t> b) {
    if (!looks_like_http(b)) return std::nullopt;
    std::string_view text(reinterpret_cast<const char*>(b.data()), b.size());
    std::size_t end = text.find("\r\n\r\n");
    if (end == std::string_view::npos) return std::nullopt;
    std::size_t p = text.find("\r\n");
    if (p == std::string_view::npos) return std::nullopt;
    p += 2;
    while (p < end) {
        std::size_t line_end = text.find("\r\n", p);
        if (line_end == std::string_view::npos || line_end > end) break;
        std::string_view line = text.substr(p, line_end - p);
        if (line.size() >= 5 && std::tolower(static_cast<unsigned char>(line[0])) == 'h' &&
            std::tolower(static_cast<unsigned char>(line[1])) == 'o' &&
            std::tolower(static_cast<unsigned char>(line[2])) == 's' &&
            std::tolower(static_cast<unsigned char>(line[3])) == 't' && line[4] == ':') {
            std::size_t start = 5;
            while (start < line.size() && line[start] == ' ') ++start;
            std::string host(line.substr(start));
            // An HTTP Host may include a port; this project handles DNS hostnames.
            std::size_t colon = host.find(':');
            if (colon != std::string::npos) host.resize(colon);
            host = normalize_domain(host);
            if (valid_domain(host)) return host;
        }
        p = line_end + 2;
    }
    return std::nullopt;
}

bool looks_like_tls(std::span<const std::uint8_t> b) {
    return b.size() >= 6 && b[0] == 22 && b[1] == 3 && b[2] <= 4 &&
           u16(b, 3) <= 18432 && b[5] == 1; // Handshake record, ClientHello.
}

std::optional<std::string> tls_sni(std::span<const std::uint8_t> b) {
    if (!looks_like_tls(b)) return std::nullopt;
    std::vector<std::uint8_t> handshake;
    std::size_t p = 0;
    while (has(b, p, 5)) {
        if (b[p] != 22 || b[p + 1] != 3) return std::nullopt;
        std::size_t record_length = u16(b, p + 3);
        if (record_length > 18432 || !has(b, p + 5, record_length)) return std::nullopt;
        if (handshake.size() + record_length > 65536) return std::nullopt;
        handshake.insert(handshake.end(), b.begin() + p + 5, b.begin() + p + 5 + record_length);
        if (handshake.size() >= 4) {
            std::span<const std::uint8_t> h(handshake);
            if (h[0] != 1) return std::nullopt;
            std::size_t length = u24(h, 1);
            if (length > 65532) return std::nullopt;
            if (handshake.size() >= length + 4) return parse_client_hello(h.subspan(4, length));
        }
        p += 5 + record_length;
    }
    return std::nullopt;
}
