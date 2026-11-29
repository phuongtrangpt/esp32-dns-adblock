#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace dns {
constexpr size_t MaxPacket = 4096;
constexpr size_t HeaderSize = 12;
using Packet = std::array<uint8_t, MaxPacket + 1>;

struct Question {
    std::array<uint8_t, 255> name{};
    size_t nameSize = 0;
    size_t end = 0;
    uint16_t type = 0;
    uint16_t klass = 0;
    uint16_t udpSize = 512;
    bool edns = false;
};

struct TtlList {
    std::array<uint16_t, 24> offsets{};
    unsigned count = 0;
    uint32_t minimum = 0;
};

uint32_t read32(const uint8_t* bytes);
void write32(uint8_t* bytes, uint32_t value);
bool positiveReplyTtls(const Packet& packet, size_t size, const Question& query, TtlList& ttls);
uint16_t read16(const uint8_t* bytes);
void write16(uint8_t* bytes, uint16_t value);
bool parseQuery(const Packet& packet, size_t size, Question& question);
bool matchesReply(const Packet& reply, size_t size, uint16_t id, const Question& query);
size_t localReply(Packet& packet, const Question* query, uint8_t rcode, bool truncated = false);
bool blocked(const Question& query);
}
