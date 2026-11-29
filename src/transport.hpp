#pragma once

#include "dns.hpp"

#ifdef ARDUINO_ARCH_ESP32
#include <lwip/sockets.h>
#else
#include <netinet/in.h>
#endif

namespace transport {
constexpr unsigned UpstreamTimeoutMs = 650;
constexpr unsigned ClientTimeoutMs = 1200;

struct Deadline {
    explicit Deadline(unsigned milliseconds);
    int64_t until;
};

uint64_t monotonicMs();
int nonblocking(int fd);
bool readFrame(int fd, dns::Packet& packet, size_t& size, const Deadline& deadline);
bool writeFrame(int fd, const dns::Packet& packet, size_t size, const Deadline& deadline);

bool resolve(const sockaddr_in& server, bool tcp, dns::Packet& query, size_t querySize,
             const dns::Question& question, uint16_t upstreamId, dns::Packet& reply,
             size_t& replySize, const Deadline& deadline);
}
