#pragma once

#include "dns.hpp"

#include <array>
#include <mutex>

namespace dns {
class Cache {
public:
    Cache() = default;
    ~Cache();
    Cache(const Cache&) = delete;
    Cache& operator=(const Cache&) = delete;

    size_t lookup(const Packet& query, size_t querySize, const Question& question,
                  uint64_t now, Packet& result);
    void store(const Packet& query, size_t querySize, const Question& question,
               uint64_t now, const Packet& result, size_t size);

private:
    static constexpr size_t EntryCount = 48;
    static constexpr size_t KeySize = HeaderSize + 255 + 4 + 11;
    static constexpr size_t ReplySize = 512;
    struct Entry {
        uint64_t stored = 0;
        uint64_t used = 0;
        uint32_t lifetime = 0;
        uint16_t keySize = 0;
        uint16_t size = 0;
        TtlList ttls;
        std::array<uint8_t, KeySize> key{};
        std::array<uint8_t, ReplySize> wire{};
    };

    void allocate();
    static bool eligible(const Packet& query, size_t size, const Question& question);
    int find(const Packet& query, size_t size, const Question& question) const;
    Entry* entries = nullptr;
    uint64_t touch = 0;
#ifdef ARDUINO_ARCH_ESP32
    bool inPsram = false;
#endif
    std::mutex lock;
};
}
