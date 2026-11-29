#include <Arduino.h>
#include <WebServer.h>
#include <WiFi.h>

#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <esp_timer.h>

#include "rules.generated.hpp"
#include "service.hpp"
#include "setup_web.hpp"
#include "user_rules.hpp"

namespace {
constexpr char UpstreamPrimary[] = "1.1.1.1";
constexpr char UpstreamSecondary[] = "8.8.8.8";
constexpr unsigned JobCount = 10;
constexpr unsigned WorkerCount = 4;
constexpr uint16_t DnsPort = 53;

struct Job {
    int tcp = 0;
    sockaddr_in peer{};
    dns::Packet query{};
    dns::Question question{};
    size_t size = 0;
};

bool inPortal = false;
DnsService service;
WebServer web(80);
QueueHandle_t availableJobs;
QueueHandle_t pendingJobs;
Job jobs[JobCount];
dns::Packet replies[WorkerCount];
dns::Packet incomingUdp;
dns::Packet immediateUdp;
std::atomic<bool> tcpBusy{false};
std::atomic<uint32_t> lanIp{0};
std::atomic<uint32_t> lanMask{0};
int udpListener = -1;
int tcpListener = -1;

bool localPeer(uint32_t address) {
    const auto ip = lanIp.load();
    const auto mask = lanMask.load();
    return ip != 0 && mask != 0 && (address & mask) == (ip & mask);
}

int openListener(int type) {
    const int fd = socket(AF_INET, type, 0);
    if (fd < 0) return -1;

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(DnsPort);
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (transport::nonblocking(fd) != 0 ||
        bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0 ||
        (type == SOCK_STREAM && listen(fd, 2) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
}

void acceptQuery(bool tcp) {
    Job* job = nullptr;
    sockaddr_in peer{};
    socklen_t length = sizeof peer;
    if (tcp) {
        const int fd = accept(tcpListener, reinterpret_cast<sockaddr*>(&peer), &length);
        if (fd < 0) return;
        if (!localPeer(peer.sin_addr.s_addr) || transport::nonblocking(fd) != 0) {
            close(fd);
            return;
        }
        if (tcpBusy.exchange(true)) {
            ++service.stats.busy;
            close(fd);
            return;
        }
        if (xQueueReceive(availableJobs, &job, 0) != pdTRUE) {
            ++service.stats.busy;
            close(fd);
            tcpBusy.store(false);
            return;
        }
        job->tcp = fd;
    } else {
        const ssize_t size = recvfrom(udpListener, incomingUdp.data(), incomingUdp.size(), 0,
                                      reinterpret_cast<sockaddr*>(&peer), &length);
        if (size <= 0 || !localPeer(peer.sin_addr.s_addr)) return;

        dns::Question question;
        const size_t ready = service.tryLocal(incomingUdp, size, question, immediateUdp);
        if (ready != DnsService::NeedsUpstream) {
            if (ready) sendto(udpListener, immediateUdp.data(), ready, 0,
                              reinterpret_cast<const sockaddr*>(&peer), sizeof peer);
            return;
        }

        if (xQueueReceive(availableJobs, &job, 0) != pdTRUE) {
            ++service.stats.busy;
            return;
        }
        job->tcp = -1;
        job->size = static_cast<size_t>(size);
        job->peer = peer;
        job->question = question;
        std::copy_n(incomingUdp.begin(), job->size, job->query.begin());
    }
    xQueueSend(pendingJobs, &job, portMAX_DELAY);
}

void listenForQueries(void*) {
    const int last = std::max(udpListener, tcpListener);
    for (;;) {
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(udpListener, &ready);
        FD_SET(tcpListener, &ready);
        timeval timeout{1, 0};
        if (select(last + 1, &ready, nullptr, nullptr, &timeout) <= 0) {
            vTaskDelay(1);
            continue;
        }
        if (FD_ISSET(udpListener, &ready)) acceptQuery(false);
        if (FD_ISSET(tcpListener, &ready)) acceptQuery(true);
        vTaskDelay(1);
    }
}

void answerQueries(void* argument) {
    auto& reply = *static_cast<dns::Packet*>(argument);
    for (;;) {
        Job* job = nullptr;
        xQueueReceive(pendingJobs, &job, portMAX_DELAY);
        if (job->tcp >= 0) {
            for (unsigned frame = 0; frame < 8; ++frame) {
                if (!transport::readFrame(job->tcp, job->query, job->size,
                                          transport::Deadline(transport::ClientTimeoutMs))) break;
                const size_t size = service.answer(true, job->query, job->size, reply);
                if (size == 0 || !transport::writeFrame(job->tcp, reply, size,
                                         transport::Deadline(transport::ClientTimeoutMs))) break;
            }
            close(job->tcp);
            tcpBusy.store(false);
        } else {
            const size_t size = service.forward(false, job->query, job->size, job->question, reply);
            if (size) sendto(udpListener, reply.data(), size, 0,
                        reinterpret_cast<const sockaddr*>(&job->peer), sizeof job->peer);
        }
        xQueueSend(availableJobs, &job, 0);
    }
}

bool startDns() {
    udpListener = openListener(SOCK_DGRAM);
    tcpListener = openListener(SOCK_STREAM);
    if (udpListener < 0 || tcpListener < 0) return false;

    availableJobs = xQueueCreate(JobCount, sizeof(Job*));
    pendingJobs = xQueueCreate(JobCount, sizeof(Job*));
    if (!availableJobs || !pendingJobs) return false;

    for (auto& job : jobs) {
        Job* pointer = &job;
        xQueueSend(availableJobs, &pointer, 0);
    }
    const char* servers[] = {UpstreamPrimary, UpstreamSecondary};
    for (unsigned i = 0; i < 2; ++i) {
        service.upstream[i].sin_family = AF_INET;
        service.upstream[i].sin_port = htons(DnsPort);
        if (inet_pton(AF_INET, servers[i], &service.upstream[i].sin_addr) != 1) return false;
    }

    for (auto& reply : replies) {
        if (xTaskCreate(answerQueries, "dns-worker", 6144, &reply, 2, nullptr) != pdPASS)
            return false;
    }
    return xTaskCreate(listenForQueries, "dns-listener", 4096, nullptr, 2, nullptr) == pdPASS;
}

void startWeb() {
    web.on("/", HTTP_GET, [] {
        if (!localPeer(static_cast<uint32_t>(web.client().remoteIP()))) {
            web.send(403, "text/plain", "LAN only");
            return;
        }
        char page[1900];
        const unsigned custom = dns::installedRuleCount();
        snprintf(page, sizeof page,
            "<!doctype html><html lang='vi'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<meta http-equiv='refresh' content='10'>"
            "<title>ESP32 DNS Adblock</title>"
            "<style>body{background:#171b22;color:#f4f4f4;font:16px system-ui;"
            "max-width:35rem;margin:3rem auto;padding:0 1rem}dd{margin:0 0 1rem;color:#f6ce62}</style>"
            "<h1>ESP32 DNS Adblock</h1><p>Phiên bản %s · %s · đã chạy %lu giây</p>"
            "<p><a style='color:#f6ce62' href='/admin'>Quản trị danh sách chặn</a></p>"
            "<dl><dt>Danh sách chặn / ngoại lệ</dt><dd>%u / %u</dd>"
            "<dt>Truy vấn bị chặn</dt><dd>%u</dd><dt>Truy vấn chuyển tiếp thành công</dt><dd>%u</dd>"
            "<dt>Truy vấn trả từ cache</dt><dd>%u</dd>"
            "<dt>Chuyển tiếp dùng DNS dự phòng</dt><dd>%u</dd>"
            "<dt>Lỗi cả hai DNS chuyển tiếp</dt><dd>%u</dd>"
            "<dt>Yêu cầu bị bỏ do quá tải</dt><dd>%u</dd>"
            "<dt>Heap nội bộ còn trống / mức thấp nhất</dt><dd>%lu / %lu byte</dd></dl></html>",
            FirmwareVersion, WiFi.localIP().toString().c_str(),
            static_cast<unsigned long>(esp_timer_get_time() / 1000000),
            (custom ? dns::StarterRuleCount + custom : dns::BlockRuleCount),
            dns::AllowRuleCount, service.stats.blocked.load(),
            service.stats.forwarded.load(), service.stats.cached.load(), service.stats.fallback.load(),
            service.stats.failures.load(), service.stats.busy.load(),
            static_cast<unsigned long>(ESP.getFreeHeap()),
            static_cast<unsigned long>(ESP.getMinFreeHeap()));
        web.sendHeader("Cache-Control", "no-store");
        web.send(200, "text/html; charset=utf-8", page);
    });
    registerManagement(web, localPeer);
    web.begin();
}

int nibble(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    return -1;
}

bool decodeHex(const char* start, size_t size, char* result, size_t capacity) {
    if (size % 2 || size / 2 >= capacity) return false;
    for (size_t i = 0; i < size; i += 2) {
        const int first = nibble(start[i]);
        const int second = nibble(start[i + 1]);
        if (first < 0 || second < 0 || (first == 0 && second == 0)) return false;
        result[i / 2] = static_cast<char>((first << 4) | second);
    }
    return true;
}

void serialCommand(Stream& port, const char* line) {
    if (strcmp(line, "STATUS") == 0) {
        const unsigned custom = dns::installedRuleCount();
        port.printf("ESP32-DNS %s IP=%s MAC=%s RULES=%u\n", FirmwareVersion,
            WiFi.localIP().toString().c_str(), WiFi.macAddress().c_str(),
            custom ? dns::StarterRuleCount + custom : dns::BlockRuleCount);
        return;
    }
    if (strncmp(line, "WIFI ", 5) != 0) {
        port.println("ERROR unknown command");
        return;
    }
    NetworkSettings next;
    std::memcpy(next.admin, settings.admin, sizeof next.admin);
    const char* ssid = line + 5;
    const char* separator = strchr(ssid, ' ');
    if (!separator || separator == ssid ||
        !decodeHex(ssid, separator - ssid, next.ssid, sizeof next.ssid) ||
        !decodeHex(separator + 1, strlen(separator + 1), next.password, sizeof next.password) ||
        (next.password[0] != '\0' && strlen(next.password) < 8)) {
        port.println("ERROR invalid credentials");
        return;
    }

    if (!stageNetworkSettings(next)) {
        port.println("ERROR could not save Wi-Fi");
        return;
    }
    port.println("OK Wi-Fi saved");
    port.flush();
    delay(350);
    ESP.restart();
}

struct SerialInput {
    char line[205]{};
    size_t length = 0;
    bool overflow = false;

    void poll(Stream& port) {
        while (port.available()) {
            const int value = port.read();
            if (value < 0) break;
            if (value == '\r') continue;
            if (value == '\n') {
                if (!overflow && length) {
                    line[length] = '\0';
                    serialCommand(port, line);
                }
                length = 0;
                overflow = false;
            } else if (length < sizeof line - 1) {
                line[length++] = static_cast<char>(value);
            } else {
                overflow = true;
            }
        }
    }
};

SerialInput usbInput;
SerialInput uartInput;
}

void setup() {
    Serial.begin(115200);
    Serial0.begin(115200);

    pinMode(0, INPUT_PULLUP);
    WiFi.persistent(false);
    const bool hasNetwork = loadNetworkSettings();
    const bool connected = hasNetwork && connectNetwork();
    if (!connected) {
        inPortal = true;
        startSetupPortal(web, hasNetwork);
        return;
    }

    loadManagedRules();
    if (!startDns()) {
        Serial0.println("DNS listener unavailable, restarting");
        delay(3000);
        ESP.restart();
    }
    startWeb();
}

void loop() {
    usbInput.poll(Serial);
    uartInput.poll(Serial0);

    if (inPortal) {
        web.handleClient();
        pollSetupPortal();
        delay(10);
        return;
    }
    pollSetupButton();

    if (WiFi.status() == WL_CONNECTED) {
        lanMask.store(static_cast<uint32_t>(WiFi.subnetMask()));
        lanIp.store(static_cast<uint32_t>(WiFi.localIP()));
        web.handleClient();
    } else {
        lanIp.store(0);
        static uint32_t lastReconnect = millis();
        if (settings.ssid[0] && millis() - lastReconnect >= 30000) {
            lastReconnect = millis();
            WiFi.reconnect();
        }
    }
    delay(10);
}
