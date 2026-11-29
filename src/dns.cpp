#include "dns.hpp"
#include "user_rules.hpp"
#include "rules.generated.hpp"

#include <algorithm>
#include <cstring>

namespace dns {
uint16_t read16(const uint8_t* bytes) {
    return static_cast<uint16_t>((bytes[0] << 8) | bytes[1]);
}

void write16(uint8_t* bytes, uint16_t value) {
    bytes[0] = value >> 8;
    bytes[1] = value & 0xff;
}

uint32_t read32(const uint8_t* bytes) {
    return (static_cast<uint32_t>(read16(bytes)) << 16) | read16(bytes + 2);
}

void write32(uint8_t* bytes, uint32_t value) {
    write16(bytes, value >> 16);
    write16(bytes + 2, value & 0xffff);
}

static bool decodeName(const Packet& packet, size_t size, size_t& offset, Question& question,
                       bool allowCompression) {
    question.nameSize = 0;
    size_t cursor = offset;
    size_t pointerLimit = offset;
    bool jumped = false;

    while (cursor < size && question.nameSize < question.name.size()) {
        uint8_t length = packet[cursor++];
        if ((length & 0xc0) == 0xc0) {
            if (!allowCompression || cursor >= size) return false;
            const size_t target = ((length & 0x3f) << 8) | packet[cursor++];
            if (target < HeaderSize || target >= pointerLimit) return false;
            if (!jumped) offset = cursor;
            jumped = true;
            cursor = pointerLimit = target;
            continue;
        }
        if (length > 63 || cursor + length > size ||
            question.nameSize + 1 + length > question.name.size()) return false;

        question.name[question.nameSize++] = length;
        if (length == 0) {
            if (!jumped) offset = cursor;
            return true;
        }
        for (size_t i = 0; i < length; ++i) {
            uint8_t value = packet[cursor++];
            if (value >= 'A' && value <= 'Z') value += 'a' - 'A';
            question.name[question.nameSize++] = value;
        }
    }

    return false;
}

static bool readQuestion(const Packet& packet, size_t size, Question& question, bool compressed) {
    if (size < HeaderSize || read16(&packet[4]) != 1) return false;

    size_t offset = HeaderSize;
    if (!decodeName(packet, size, offset, question, compressed) || offset + 4 > size) return false;

    question.type = read16(&packet[offset]);
    question.klass = read16(&packet[offset + 2]);
    question.end = offset + 4;
    return true;
}

bool parseQuery(const Packet& packet, size_t size, Question& question) {
    if (size < HeaderSize || size > MaxPacket || (packet[2] & 0xf8) != 0 ||
        read16(&packet[6]) != 0 || read16(&packet[8]) != 0 ||
        !readQuestion(packet, size, question, false)) return false;

    size_t offset = question.end;
    const uint16_t additional = read16(&packet[10]);
    for (uint16_t i = 0; i < additional; ++i) {
        Question name;
        if (!decodeName(packet, size, offset, name, true) || offset + 10 > size) return false;

        if (read16(&packet[offset]) == 41) {
            if (question.edns || name.nameSize != 1) return false;
            question.edns = true;
            const uint16_t advertised = read16(&packet[offset + 2]);
            question.udpSize = std::max<uint16_t>(512, std::min<uint16_t>(advertised, 1232));
        }
        offset += 10 + read16(&packet[offset + 8]);
        if (offset > size) return false;
    }

    return offset == size;
}

bool matchesReply(const Packet& reply, size_t size, uint16_t id, const Question& query) {
    Question answer;
    return size >= HeaderSize && read16(reply.data()) == id && (reply[2] & 0xf8) == 0x80 &&
           readQuestion(reply, size, answer, true) && query.nameSize == answer.nameSize &&
           query.type == answer.type && query.klass == answer.klass &&
           std::memcmp(query.name.data(), answer.name.data(), query.nameSize) == 0;
}

bool positiveReplyTtls(const Packet& packet, size_t size, const Question& query, TtlList& ttls) {
    Question question;
    if (size < HeaderSize || (packet[2] & 0xfa) != 0x80 || (packet[3] & 0x1f) != 0 ||
        !readQuestion(packet, size, question, false) || question.end != query.end ||
        read16(&packet[8]) != 0 || read16(&packet[10]) > 1) return false;

    unsigned answers = read16(&packet[6]);
    if (answers == 0 || answers > ttls.offsets.size()) return false;

    size_t offset = question.end;
    bool hasAddress = false;
    ttls.count = 0;
    ttls.minimum = 300;
    for (unsigned i = 0; i < answers; ++i) {
        Question name;
        if (!decodeName(packet, size, offset, name, true) || offset + 10 > size) return false;
        const auto type = read16(&packet[offset]);
        const auto klass = read16(&packet[offset + 2]);
        const auto ttl = read32(&packet[offset + 4]);
        const auto length = read16(&packet[offset + 8]);
        size_t data = offset + 10;
        if (ttl == 0 || klass != 1 || data + length > size) return false;
        if (type == 5) {
            size_t end = data;
            if (!decodeName(packet, data + length, end, name, true) || end != data + length) return false;
        } else if (type == query.type && length == (type == 1 ? 4 : 16)) {
            hasAddress = true;
        } else {
            return false;
        }
        ttls.offsets[ttls.count++] = offset + 4;
        ttls.minimum = std::min(ttls.minimum, ttl);
        offset = data + length;
    }
    if (read16(&packet[10]) != 0) {
        if (!query.edns || offset + 11 != size || packet[offset] != 0 ||
            read16(&packet[offset + 1]) != 41 || read32(&packet[offset + 5]) != 0 ||
            read16(&packet[offset + 9]) != 0) return false;
        offset += 11;
    }
    return hasAddress && offset == size;
}

size_t localReply(Packet& packet, const Question* query, uint8_t rcode, bool truncated) {
    packet[2] = 0x80 | (packet[2] & 0x01) | (truncated ? 0x02 : 0);
    packet[3] = 0x80 | (packet[3] & 0x10) | rcode;
    std::fill(packet.begin() + 4, packet.begin() + HeaderSize, 0);

    if (!query) return HeaderSize;

    packet[5] = 1;
    size_t end = query->end;
    if (query->edns) {
        packet[11] = 1;
        const uint8_t opt[] = {0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0};
        std::copy(opt, opt + sizeof opt, packet.begin() + end);
        write16(&packet[end + 3], query->udpSize);
        end += sizeof opt;
    }
    return end;
}

template <size_t Size>
static bool hasRule(const char* name, const char* const (&rules)[Size]) {
    auto found = std::lower_bound(rules, rules + Size - 1, name,
        [](const char* rule, const char* key) { return std::strcmp(rule, key) < 0; });
    return found != rules + Size - 1 && std::strcmp(*found, name) == 0;
}

template <size_t Size>
static bool hasSuffix(const char* name, const char* const (&rules)[Size]) {
    for (const char* suffix = name; suffix; ) {
        if (hasRule(suffix, rules)) return true;
        const char* dot = std::strchr(suffix, '.');
        suffix = dot ? dot + 1 : nullptr;
    }
    return false;
}

bool builtInFileRule(const char* domain) {
    return hasRule(domain, ExactBlockRules);
}

bool blocked(const Question& query) {
    if (query.klass != 1) return false;

    char domain[254]{};
    size_t end = 0;
    for (size_t offset = 0; query.name[offset] != 0; ) {
        const uint8_t length = query.name[offset++];
        for (size_t i = 0; i < length; ++i) {
            const uint8_t value = query.name[offset++];
            if (!((value >= 'a' && value <= 'z') || (value >= '0' && value <= '9') ||
                  value == '-' || value == '_')) return false;
            domain[end++] = static_cast<char>(value);
        }
        if (query.name[offset] != 0) domain[end++] = '.';
    }

    return !hasSuffix(domain, AllowRules) &&
           (hasSuffix(domain, BlockRules) || fileRule(domain));
}
}
