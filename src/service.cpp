#include "service.hpp"

#include <algorithm>
#ifdef ARDUINO_ARCH_ESP32
#include <esp_system.h>
#else
#include <random>
#endif

static uint16_t randomId() {
#ifdef ARDUINO_ARCH_ESP32
    return static_cast<uint16_t>(esp_random());
#else
    static thread_local std::random_device random;
    return static_cast<uint16_t>(random());
#endif
}

static size_t local(const dns::Packet& query, const dns::Question* question,
                    uint8_t rcode, dns::Packet& result, bool truncated = false) {
    const size_t end = question ? question->end : dns::HeaderSize;
    std::copy_n(query.begin(), end, result.begin());
    return dns::localReply(result, question, rcode, truncated);
}

size_t DnsService::tryLocal(const dns::Packet& query, size_t size, dns::Question& question,
                            dns::Packet& result) {
    if (size < dns::HeaderSize || (query[2] & 0x80)) return 0;
    if ((query[2] & 0x78) != 0) return local(query, nullptr, 4, result);
    if (!dns::parseQuery(query, size, question)) return local(query, nullptr, 1, result);
    if (question.type == 251 || question.type == 252) return local(query, &question, 5, result);
    if (dns::blocked(question)) {
        ++stats.blocked;
        return local(query, &question, 3, result);
    }
    const size_t cached = cache.lookup(query, size, question, transport::monotonicMs(), result);
    if (cached) {
        ++stats.cached;
        return cached;
    }
    return NeedsUpstream;
}

size_t DnsService::answer(bool tcp, dns::Packet& query, size_t size, dns::Packet& result) {
    dns::Question question;
    const size_t ready = tryLocal(query, size, question, result);
    return ready == NeedsUpstream ? forward(tcp, query, size, question, result) : ready;
}

size_t DnsService::forward(bool tcp, dns::Packet& query, size_t size, const dns::Question& question,
                           dns::Packet& result) {
    // Another worker may have resolved this name while the request was queued.
    const size_t cached = cache.lookup(query, size, question, transport::monotonicMs(), result);
    if (cached) {
        ++stats.cached;
        return cached;
    }

    constexpr uint32_t FallbackWindowMs = 12000;
    const uint32_t since = fallbackSince.load();
    const bool preferFallback = since != 0 && static_cast<uint32_t>(transport::monotonicMs()) - since < FallbackWindowMs;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        const unsigned i = preferFallback ? 1 - attempt : attempt;
        size_t replySize = 0;
        if (!transport::resolve(upstream[i], tcp, query, size, question, randomId(), result,
                                replySize, transport::Deadline(transport::UpstreamTimeoutMs))) continue;

        ++stats.forwarded;
        if (i == 1) {
            ++stats.fallback;
            if (attempt != 0) {
                const uint32_t now = transport::monotonicMs();
                fallbackSince.store(now ? now : UINT32_MAX);
            }
        } else {
            uint32_t previous = since;
            fallbackSince.compare_exchange_strong(previous, 0);
        }
        if (!tcp && (replySize > question.udpSize || (result[2] & 0x02))) {
            return local(query, &question, 0, result, true);
        }
        cache.store(query, size, question, transport::monotonicMs(), result, replySize);
        return replySize;
    }

    ++stats.failures;
    return local(query, &question, 2, result);
}
