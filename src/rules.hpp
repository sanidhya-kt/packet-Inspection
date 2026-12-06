#pragma once

#include "flow.hpp"

#include <cstdint>
#include <string>
#include <vector>

struct Decision {
    std::string verdict = "allow";
    std::string matched_rule;
};

class Rules {
public:
    void load(const std::string& path);
    Decision evaluate(const Flow& flow) const;
private:
    struct Rule {
        std::string action, kind, value, display;
        std::uint32_t network = 0, mask = 0;
    };
    std::vector<Rule> rules_;
};
