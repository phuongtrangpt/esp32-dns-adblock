#include "service.hpp"

#include <arpa/inet.h>
#include <cstdlib>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc != 4) return 2;

    DnsService service;
    for (unsigned i = 0; i < 2; ++i) {
        service.upstream[i].sin_family = AF_INET;
        service.upstream[i].sin_port = htons(std::atoi(argv[i + 1]));
        service.upstream[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    dns::Packet query{};
    dns::Packet reply{};
    std::string hex;
    while (std::cin >> hex) {
        if (hex.size() % 2 || hex.size() / 2 > query.size()) return 2;
        for (size_t i = 0; i < hex.size(); i += 2) {
            query[i / 2] = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
        }

        constexpr char Digits[] = "0123456789abcdef";
        const size_t size = service.answer(std::string(argv[3]) == "tcp", query, hex.size() / 2, reply);
        for (size_t i = 0; i < size; ++i) {
            std::cout << Digits[reply[i] >> 4] << Digits[reply[i] & 15];
        }
        std::cout << std::endl;
    }
}
