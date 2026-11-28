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

size_t DnsService::answer(bool tcp, dns::Packet& query, size_t size, dns::Packet& result) {
    if (size < dns::HeaderSize || (query[2] & 0x80)) return 0;

    dns::Question question;
    const auto local = [&](const dns::Question* parsed, uint8_t code, bool truncated) {
        const size_t end = parsed ? parsed->end : dns::HeaderSize;
        std::copy_n(query.begin(), end, result.begin());
        return dns::localReply(result, parsed, code, truncated);
    };

    if ((query[2] & 0x78) != 0) return local(nullptr, 4, false);
    if (!dns::parseQuery(query, size, question)) return local(nullptr, 1, false);
    if (question.type == 251 || question.type == 252) return local(&question, 5, false);
    if (dns::blocked(question)) {
        ++stats.blocked;
        return local(&question, 3, false);
    }

    constexpr uint32_t FallbackWindowMs = 12000;
    const uint32_t since = fallbackSince.load();
    const bool preferFallback = since != 0 && transport::monotonicMs() - since < FallbackWindowMs;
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
            return local(&question, 0, true);
        }
        return replySize;
    }

    ++stats.failures;
    return local(&question, 2, false);
}
