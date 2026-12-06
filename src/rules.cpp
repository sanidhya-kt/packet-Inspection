#include "rules.hpp"
#include "protocol.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace {
std::uint32_t parse_ip(const std::string& value) {
    in_addr addr{};
    if (inet_pton(AF_INET, value.c_str(), &addr) != 1) {
        throw std::runtime_error("invalid IPv4 address: " + value);
    }
    const auto* p = reinterpret_cast<const unsigned char*>(&addr.s_addr);
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
           (std::uint32_t(p[2]) << 8) | p[3];
}
bool domain_matches(const std::string& actual, const std::string& rule) {
    if (actual == rule) {
        return true;
    }
    return actual.size() > rule.size() && actual.ends_with(rule) &&
           actual[actual.size() - rule.size() - 1] == '.';
}
}

void Rules::load(const std::string& path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("cannot open rules file: " + path);
    }
    std::string line;
    std::size_t number = 0;
    while (std::getline(input, line)) {
        ++number;
        if (std::size_t comment = line.find('#'); comment != std::string::npos) {
            line.erase(comment);
        }
        std::istringstream words(line);
        Rule rule;
        std::string extra;
        if (!(words >> rule.action)) {
            continue;
        }
        if (!(words >> rule.kind >> rule.value) || (words >> extra) ||
            (rule.action != "allow" && rule.action != "deny") ||
            (rule.kind != "ip" && rule.kind != "domain" && rule.kind != "app")) {
            throw std::runtime_error("invalid rule at line " + std::to_string(number));
        }
        if (rule.kind == "ip") {
            std::size_t slash = rule.value.find('/');
            std::string ip = rule.value.substr(0, slash);
            int bits = 32;
            if (slash != std::string::npos) {
                std::string suffix = rule.value.substr(slash + 1);
                bool digits_only = !suffix.empty() &&
                    std::all_of(suffix.begin(), suffix.end(), [](unsigned char c) {
                        return std::isdigit(c);
                    });
                if (!digits_only) {
                    throw std::runtime_error("invalid CIDR at line " + std::to_string(number));
                }
                try {
                    bits = std::stoi(suffix);
                } catch (const std::exception&) {
                    throw std::runtime_error("invalid CIDR at line " + std::to_string(number));
                }
                if (bits > 32) {
                    throw std::runtime_error("invalid CIDR at line " + std::to_string(number));
                }
            }
            rule.mask = bits ? (0xffffffffu << (32 - bits)) : 0;
            try {
                rule.network = parse_ip(ip) & rule.mask;
            } catch (const std::exception&) {
                throw std::runtime_error("invalid IP rule at line " + std::to_string(number));
            }
        } else if (rule.kind == "domain") {
            rule.value = normalize_domain(rule.value);
            if (rule.value.empty() || rule.value.front() == '.' ||
                rule.value.find("..") != std::string::npos) {
                throw std::runtime_error("invalid domain at line " + std::to_string(number));
            }
        } else if (rule.value != "dns" && rule.value != "http" &&
                   rule.value != "tls" && rule.value != "unknown") {
            throw std::runtime_error("invalid application at line " + std::to_string(number));
        }
        rule.display = rule.action + " " + rule.kind + " " + rule.value;
        rules_.push_back(std::move(rule));
    }
    if (input.bad()) {
        throw std::runtime_error("cannot read rules file: " + path);
    }
}

Decision Rules::evaluate(const Flow& flow) const {
    for (const Rule& rule : rules_) {
        bool match = false;
        if (rule.kind == "ip") {
            match = (flow.source.ip & rule.mask) == rule.network ||
                    (flow.destination.ip & rule.mask) == rule.network;
        } else if (rule.kind == "domain") {
            match = domain_matches(flow.domain, rule.value);
        } else {
            match = flow.application == rule.value;
        }
        if (match) {
            return {rule.action, rule.display};
        }
    }
    return {};
}
