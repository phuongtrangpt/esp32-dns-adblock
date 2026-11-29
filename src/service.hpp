#pragma once

#include "cache.hpp"
#include "transport.hpp"

#include <atomic>

struct DnsStats {
    std::atomic<unsigned> blocked{0};
    std::atomic<unsigned> forwarded{0};
    std::atomic<unsigned> cached{0};
    std::atomic<unsigned> fallback{0};
    std::atomic<unsigned> failures{0};
    std::atomic<unsigned> busy{0};
};

struct DnsService {
    sockaddr_in upstream[2]{};
    DnsStats stats;

    static constexpr size_t NeedsUpstream = static_cast<size_t>(-1);
    size_t tryLocal(const dns::Packet& query, size_t size, dns::Question& question,
                    dns::Packet& result);
    size_t forward(bool tcp, dns::Packet& query, size_t size, const dns::Question& question,
                   dns::Packet& result);
    size_t answer(bool tcp, dns::Packet& query, size_t size, dns::Packet& result);

private:
    dns::Cache cache;
    std::atomic<uint32_t> fallbackSince{0};
};
