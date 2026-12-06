#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>

std::optional<std::string> dns_question(std::span<const std::uint8_t> payload);
std::optional<std::string> http_host(std::span<const std::uint8_t> payload);
bool looks_like_http(std::span<const std::uint8_t> payload);
bool looks_like_tls(std::span<const std::uint8_t> payload);
std::optional<std::string> tls_sni(std::span<const std::uint8_t> prefix);
std::string normalize_domain(std::string name);
