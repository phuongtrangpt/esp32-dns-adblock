#include "user_rules.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <new>
#include <mutex>
#ifdef ARDUINO_ARCH_ESP32
#include <esp_heap_caps.h>
#endif

namespace dns {
bool builtInFileRule(const char* domain);

namespace {
constexpr unsigned MaxRules = 6000;
std::mutex listLock;
std::unique_ptr<RuleList> activeList;

void* allocate(size_t size) {
#ifdef ARDUINO_ARCH_ESP32
    return heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
    return std::malloc(size);
#endif
}

bool domain(char* name) {
    bool dotted = false;
    size_t label = 0;
    const size_t length = std::strlen(name);
    if (length == 0 || length > 253) return false;
    for (char* p = name; *p; ++p) {
        char& c = *p;
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c == '.') {
            if (!label || p[-1] == '-') return false;
            label = 0;
            dotted = true;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
              (c == '-' && label)) || ++label > 63) return false;
    }
    return dotted && label && name[length - 1] != '-';
}

bool address(const char* name) {
    return std::strcmp(name, "0.0.0.0") == 0 || std::strcmp(name, "127.0.0.1") == 0 ||
           std::strcmp(name, "::") == 0 || std::strcmp(name, "::1") == 0;
}

bool whitespace(char c) { return c == ' ' || c == '\t' || c == '\r'; }
}

RuleList::~RuleList() {
    std::free(offsets);
    std::free(names);
}

std::unique_ptr<RuleList> RuleList::parse(const char* text, size_t size, unsigned& badLine) {
    badLine = 0;
    if (!size || size > MaxListBytes || std::memchr(text, 0, size)) return {};
    std::unique_ptr<RuleList> list(new (std::nothrow) RuleList);
    if (!list) return {};
    list->names = static_cast<char*>(allocate(size + 1));
    list->offsets = static_cast<unsigned*>(allocate(MaxRules * sizeof(unsigned)));
    if (!list->names || !list->offsets) return {};
    std::memcpy(list->names, text, size);
    list->names[size] = 0;

    char* start = list->names;
    if (size >= 3 && std::memcmp(start, "\xef\xbb\xbf", 3) == 0) start += 3;
    for (unsigned line = 1; start; ++line) {
        char* next = std::strchr(start, '\n');
        if (next) *next++ = 0;
        char* comment = std::strchr(start, '#');
        if (comment) *comment = 0;
        bool first = true;
        bool hosts = false;
        while (*start) {
            if (whitespace(*start)) {
                ++start;
                continue;
            }
            char* word = start;
            while (*start && !whitespace(*start)) ++start;
            if (*start) *start++ = 0;
            if (first && address(word)) {
                hosts = true;
            } else if ((hosts || first) && std::strcmp(word, "localhost") != 0 &&
                       std::strcmp(word, "localhost.localdomain") != 0 &&
                       std::strcmp(word, "ip6-localhost") != 0 &&
                       std::strcmp(word, "ip6-loopback") != 0 &&
                       std::strcmp(word, "broadcasthost") != 0) {
                const size_t length = std::strlen(word);
                if (word[length - 1] == '.') word[length - 1] = 0;
                if (!domain(word) || list->used == MaxRules) {
                    badLine = line;
                    return {};
                }
                list->offsets[list->used++] = word - list->names;
            } else if (!hosts && !first) {
                badLine = line;
                return {};
            }
            first = false;
        }
        start = next;
    }

    if (!list->used) return {};
    auto first = list->offsets;
    auto end = first + list->used;
    const char* base = list->names;
    std::sort(first, end, [base](unsigned a, unsigned b) { return std::strcmp(base + a, base + b) < 0; });
    list->used = std::unique(first, end, [base](unsigned a, unsigned b) {
        return std::strcmp(base + a, base + b) == 0;
    }) - first;
    return list;
}

bool RuleList::contains(const char* domain) const {
    const auto end = offsets + used;
    const auto found = std::lower_bound(offsets, end, domain, [this](unsigned offset, const char* key) {
        return std::strcmp(names + offset, key) < 0;
    });
    return found != end && std::strcmp(names + *found, domain) == 0;
}

void installRules(std::unique_ptr<RuleList> list) {
    std::lock_guard<std::mutex> guard(listLock);
    list.swap(activeList);
}

bool fileRule(const char* domain) {
    std::lock_guard<std::mutex> guard(listLock);
    return activeList ? activeList->contains(domain) : builtInFileRule(domain);
}

unsigned installedRuleCount() {
    std::lock_guard<std::mutex> guard(listLock);
    return activeList ? activeList->count() : 0;
}
}
