#include "cache.hpp"

#include <algorithm>
#include <cstring>
#include <new>
#ifdef ARDUINO_ARCH_ESP32
#include <esp_heap_caps.h>
#endif

namespace dns {
void Cache::allocate() {
#ifdef ARDUINO_ARCH_ESP32
    void* storage = heap_caps_malloc(sizeof(Entry) * EntryCount, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (storage) {
        entries = static_cast<Entry*>(storage);
        inPsram = true;
        for (size_t i = 0; i < EntryCount; ++i) new (&entries[i]) Entry{};
        return;
    }
#endif
    entries = new (std::nothrow) Entry[EntryCount]{};
}

Cache::~Cache() {
#ifdef ARDUINO_ARCH_ESP32
    if (inPsram) {
        heap_caps_free(entries);
        return;
    }
#endif
    delete[] entries;
}

bool Cache::eligible(const Packet& query, size_t size, const Question& question) {
    if (question.klass != 1 || (question.type != 1 && question.type != 28) ||
        query[2] != 0x01 || (query[3] & 0xdf) != 0 || size > KeySize) return false;
    const auto additional = read16(&query[10]);
    if (additional == 0) return size == question.end;
    return additional == 1 && question.edns && size == question.end + 11 &&
           query[question.end] == 0 && read16(&query[question.end + 1]) == 41 &&
           read32(&query[question.end + 5]) == 0 && read16(&query[question.end + 9]) == 0;
}

int Cache::find(const Packet& query, size_t size, const Question& question) const {
    const size_t suffix = question.end - 4;
    for (size_t i = 0; i < EntryCount; ++i) {
        const auto& entry = entries[i];
        if (entry.keySize == size &&
            std::memcmp(entry.key.data() + 2, query.data() + 2, HeaderSize - 2) == 0 &&
            std::memcmp(entry.key.data() + HeaderSize, question.name.data(), question.nameSize) == 0 &&
            std::memcmp(entry.key.data() + suffix, query.data() + suffix, size - suffix) == 0) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

size_t Cache::lookup(const Packet& query, size_t querySize, const Question& question,
                     uint64_t now, Packet& result) {
    if (!eligible(query, querySize, question)) return 0;

    std::lock_guard<std::mutex> guard(lock);
    if (!entries) return 0;
    const int index = find(query, querySize, question);
    if (index == -1) return 0;
    auto& entry = entries[index];
    // A worker may have inserted this response after the caller took its clock sample.
    const uint64_t age = now >= entry.stored ? (now - entry.stored) / 1000 : 0;
    if (age >= entry.lifetime) {
        entry.keySize = 0;
        return 0;
    }

    entry.used = ++touch;
    std::copy_n(entry.wire.begin(), entry.size, result.begin());
    std::copy_n(query.begin(), 2, result.begin());
    std::copy_n(query.begin() + HeaderSize, question.nameSize, result.begin() + HeaderSize);
    for (unsigned i = 0; i < entry.ttls.count; ++i) {
        auto* field = &result[entry.ttls.offsets[i]];
        write32(field, read32(field) - static_cast<uint32_t>(age));
    }
    return entry.size;
}

void Cache::store(const Packet& query, size_t querySize, const Question& question,
                  uint64_t now, const Packet& result, size_t size) {
    TtlList ttls;
    if (!eligible(query, querySize, question) || size > ReplySize ||
        !positiveReplyTtls(result, size, question, ttls)) return;

    std::lock_guard<std::mutex> guard(lock);
    if (!entries) allocate();
    if (!entries) return;
    int index = find(query, querySize, question);
    if (index != -1 && entries[index].stored > now) return;
    if (index == -1) {
        Entry* selected = std::min_element(entries, entries + EntryCount,
            [](const Entry& a, const Entry& b) {
                if ((a.keySize == 0) != (b.keySize == 0)) return a.keySize == 0;
                return a.used < b.used;
            });
        index = static_cast<int>(selected - entries);
    }

    auto& entry = entries[index];
    entry.stored = now;
    entry.used = ++touch;
    entry.lifetime = ttls.minimum;
    entry.keySize = querySize;
    entry.size = size;
    entry.ttls = ttls;
    std::copy_n(query.begin(), querySize, entry.key.begin());
    std::copy_n(question.name.begin(), question.nameSize, entry.key.begin() + HeaderSize);
    std::copy_n(result.begin(), size, entry.wire.begin());
}
}
