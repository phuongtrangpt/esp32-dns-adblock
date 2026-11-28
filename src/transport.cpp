#include "transport.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace transport {
namespace {
int64_t nowMs() {
    timespec time{};
    clock_gettime(CLOCK_MONOTONIC, &time);
    return static_cast<int64_t>(time.tv_sec) * 1000 + time.tv_nsec / 1000000;
}

bool waitFor(int fd, bool writing, const Deadline& deadline) {
    if (fd < 0 || fd >= FD_SETSIZE) return false;
    while (true) {
        const int64_t remaining = deadline.until - nowMs();
        if (remaining <= 0) return false;

        timeval timeout{static_cast<long>(remaining / 1000),
                        static_cast<long>((remaining % 1000) * 1000)};
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(fd, &ready);
        const int count = select(fd + 1, writing ? nullptr : &ready,
                                 writing ? &ready : nullptr, nullptr, &timeout);
        if (count >= 0) return count > 0;
        if (errno != EINTR) return false;
    }
}

bool retryable() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

bool readBytes(int fd, uint8_t* bytes, size_t size, const Deadline& deadline) {
    size_t done = 0;
    while (done < size && waitFor(fd, false, deadline)) {
        const ssize_t count = recv(fd, bytes + done, size - done, 0);
        if (count > 0) done += count;
        else if (count == 0 || !retryable()) return false;
    }
    return done == size;
}

bool writeBytes(int fd, const uint8_t* bytes, size_t size, const Deadline& deadline) {
    size_t done = 0;
    while (done < size && waitFor(fd, true, deadline)) {
#ifdef MSG_NOSIGNAL
        constexpr int Flags = MSG_NOSIGNAL;
#else
        constexpr int Flags = 0;
#endif
        const ssize_t count = send(fd, bytes + done, size - done, Flags);
        if (count > 0) done += count;
        else if (count == 0 || !retryable()) return false;
    }
    return done == size;
}

bool connectSocket(int fd, const sockaddr_in& address, const Deadline& deadline) {
    if (connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) == 0) return true;
    if (errno != EINPROGRESS || !waitFor(fd, true, deadline)) return false;
    int error = 0;
    socklen_t length = sizeof error;
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0;
}

bool accepted(const dns::Packet& reply) {
    const uint8_t result = reply[3] & 0x0f;
    return (reply[2] & 0x02) || (result != 2 && result != 5);
}
}

Deadline::Deadline(unsigned milliseconds) : until(nowMs() + milliseconds) {}

uint32_t monotonicMs() {
    return static_cast<uint32_t>(nowMs());
}

int nonblocking(int fd) {
    const int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

bool readFrame(int fd, dns::Packet& packet, size_t& size, const Deadline& deadline) {
    uint8_t length[2];
    if (!readBytes(fd, length, sizeof length, deadline)) return false;
    size = dns::read16(length);
    return size >= dns::HeaderSize && size <= dns::MaxPacket &&
           readBytes(fd, packet.data(), size, deadline);
}

bool writeFrame(int fd, const dns::Packet& packet, size_t size, const Deadline& deadline) {
    uint8_t length[2];
    dns::write16(length, static_cast<uint16_t>(size));
    return writeBytes(fd, length, sizeof length, deadline) &&
           writeBytes(fd, packet.data(), size, deadline);
}

bool resolve(const sockaddr_in& server, bool tcp, dns::Packet& query, size_t querySize,
             const dns::Question& question, uint16_t upstreamId, dns::Packet& reply,
             size_t& replySize, const Deadline& deadline) {
    const int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0) return false;

    bool success = false;
    if (nonblocking(fd) == 0 && connectSocket(fd, server, deadline)) {
        const uint16_t clientId = dns::read16(query.data());
        dns::write16(query.data(), upstreamId);
        if (tcp) {
            success = writeFrame(fd, query, querySize, deadline) &&
                      readFrame(fd, reply, replySize, deadline) &&
                      dns::matchesReply(reply, replySize, upstreamId, question) && accepted(reply);
        } else if (send(fd, query.data(), querySize, 0) == static_cast<ssize_t>(querySize)) {
            while (waitFor(fd, false, deadline)) {
                const ssize_t count = recv(fd, reply.data(), reply.size(), 0);
                if (count < 0 && !retryable()) break;
                if (count < static_cast<ssize_t>(dns::HeaderSize)) continue;
                replySize = static_cast<size_t>(count);
                if (dns::matchesReply(reply, replySize, upstreamId, question)) {
                    success = accepted(reply);
                    break;
                }
            }
        }
        dns::write16(query.data(), clientId);
        if (success) dns::write16(reply.data(), clientId);
    }
    close(fd);
    return success;
}
}
