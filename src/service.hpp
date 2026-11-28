#pragma once

#include "transport.hpp"

#include <atomic>

struct DnsStats {
    std::atomic<unsigned> blocked{0};
    std::atomic<unsigned> forwarded{0};
    std::atomic<unsigned> fallback{0};
    std::atomic<unsigned> failures{0};
    std::atomic<unsigned> busy{0};
};

struct DnsService {
    sockaddr_in upstream[2]{};
    DnsStats stats;

    size_t answer(bool tcp, dns::Packet& query, size_t size, dns::Packet& result);

private:
    std::atomic<uint32_t> fallbackSince{0};
};
