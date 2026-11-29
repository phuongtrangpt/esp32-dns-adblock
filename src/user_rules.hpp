#pragma once

#include <cstddef>
#include <memory>

namespace dns {
constexpr size_t MaxListBytes = 64 * 1024;

class RuleList {
public:
    ~RuleList();
    static std::unique_ptr<RuleList> parse(const char* text, size_t size, unsigned& badLine);
    bool contains(const char* domain) const;
    unsigned count() const { return used; }

private:
    char* names = nullptr;
    unsigned* offsets = nullptr;
    unsigned used = 0;
};

void installRules(std::unique_ptr<RuleList> list);
bool fileRule(const char* domain);
unsigned installedRuleCount();
}
