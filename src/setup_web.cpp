#include "setup_web.hpp"

#include <DNSServer.h>
#include <LittleFS.h>
#include <Preferences.h>
#include <WiFi.h>

#include <cstring>
#include <cstdlib>
#include <utility>

#include "user_rules.hpp"

NetworkSettings settings;

namespace {
constexpr char Namespace[] = "dns-adblock";
constexpr char ListPath[] = "/adlist.txt";
constexpr char TempPath[] = "/adlist.tmp";
constexpr unsigned SetupPin = 0;
constexpr unsigned SetupHoldMs = 4000;
constexpr unsigned SetupWindowMs = 300000;
const IPAddress PortalIp(192, 168, 4, 1);
NetworkSettings pending;
DNSServer captive;
bool canResume = false;
bool rebootScheduled = false;
uint32_t rebootAt = 0;
uint32_t portalStarted = 0;
bool fsReady = false;
std::unique_ptr<char, decltype(&std::free)> uploadedList(nullptr, &std::free);
size_t uploadSize = 0;
bool uploadComplete = false;
bool uploadTooLarge = false;

const char Style[] PROGMEM = R"HTML(
<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 DNS Adblock</title><style>
*{box-sizing:border-box}body{margin:0;background:#171b22;color:#f4f4f4;font:16px system-ui}
main{max-width:42rem;margin:2rem auto;padding:0 1rem}h1{font-size:1.6rem}label{display:block;margin:.9rem 0}
input:not([type=checkbox]),textarea{width:100%;margin:.35rem 0;padding:.65rem;background:#222a35;color:#fff;border:1px solid #8995a6;border-radius:.4rem;font:inherit}
textarea{resize:vertical}button{padding:.65rem .9rem;border:0;border-radius:.4rem;background:#f6ce62;color:#171b22;font:inherit;font-weight:650;margin:.25rem .4rem .25rem 0}
a{color:#f6ce62}p{line-height:1.5}output{display:block;margin-top:1rem;white-space:pre-wrap}
</style><main>
)HTML";

void reply(WebServer& web, int status, const String& line) {
    web.sendHeader("Cache-Control", "no-store");
    web.send(status, "text/plain; charset=utf-8", line);
}

void page(WebServer& web, const String& body) {
    web.sendHeader("Cache-Control", "no-store");
    web.sendHeader("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'");
    web.send(200, "text/html; charset=utf-8", String(FPSTR(Style)) + body + "</main></html>");
}

void restartSoon() {
    rebootAt = millis() + 850;
    rebootScheduled = true;
}

bool writeSettings(const char* key, const NetworkSettings& value) {
    Preferences storage;
    return storage.begin(Namespace) && storage.putBytes(key, &value, sizeof value) == sizeof value;
}

bool readSettings(Preferences& storage, const char* key, NetworkSettings& value) {
    return storage.getBytesLength(key) == sizeof value &&
           storage.getBytes(key, &value, sizeof value) == sizeof value;
}

bool validStatic(const NetworkSettings& value) {
    IPAddress ip, gateway, mask;
    if (!ip.fromString(value.ip) || !gateway.fromString(value.gateway) ||
        !mask.fromString(value.mask) || ip[0] == 0 || ip[0] == 127 || ip[0] >= 224) return false;
    const uint32_t netmask = (uint32_t(mask[0]) << 24) | (uint32_t(mask[1]) << 16) |
                             (uint32_t(mask[2]) << 8) | mask[3];
    const uint32_t hosts = ~netmask;
    if (netmask == 0 || hosts < 3 || (hosts & (hosts + 1)) || ip == gateway) return false;
    const uint32_t addr = ip;
    const uint32_t gw = gateway;
    const uint32_t subnet = mask;
    return (addr & subnet) == (gw & subnet) && (addr & ~subnet) != 0 &&
           (addr & ~subnet) != ~subnet && (gw & ~subnet) != 0 && (gw & ~subnet) != ~subnet;
}

bool startStation(const NetworkSettings& value) {
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.setSleep(false);
    if (value.ip[0]) {
        IPAddress ip, gateway, mask;
        if (!validStatic(value)) return false;
        ip.fromString(value.ip);
        gateway.fromString(value.gateway);
        mask.fromString(value.mask);
        if (!WiFi.config(ip, gateway, mask)) return false;
    }
    WiFi.begin(value.ssid, value.password);
    return true;
}

bool apClient(WebServer& web) {
    const auto ip = web.client().remoteIP();
    return ip[0] == 192 && ip[1] == 168 && ip[2] == 4 && ip[3] > 1 && ip[3] < 255;
}

bool postAllowed(WebServer& web) {
    if (rebootScheduled || web.header("X-ESP32-Request") != "1") {
        reply(web, 403, "Yêu cầu không hợp lệ hoặc bo đang khởi động lại.");
        return false;
    }
    return true;
}

template <size_t Size>
bool copyField(WebServer& web, const char* key, char (&out)[Size]) {
    const String value = web.arg(key);
    if (value.length() >= Size || std::strlen(value.c_str()) != value.length()) return false;
    std::memcpy(out, value.c_str(), value.length() + 1);
    return true;
}

void savePortal(WebServer& web) {
    if (!apClient(web) || web.hostHeader() != "192.168.4.1") {
        reply(web, 403, "Chỉ truy cập từ điểm phát cài đặt.");
        return;
    }
    if (!postAllowed(web)) return;
    const bool keep = web.arg("keep") == "1";
    NetworkSettings next = keep ? settings : NetworkSettings{};
    char secret[65]{};
    if ((!keep && (!copyField(web, "ssid", next.ssid) || !copyField(web, "pass", next.password))) ||
        !copyField(web, "admin", secret) ||
        (web.arg("static") == "1" && !keep &&
         (!copyField(web, "ip", next.ip) || !copyField(web, "gateway", next.gateway) ||
          !copyField(web, "mask", next.mask) || !validStatic(next)))) {
        reply(web, 400, "Kiểm tra độ dài các trường hoặc IP, gateway và subnet mask.");
        return;
    }
    std::memcpy(next.admin, secret[0] ? secret : settings.admin, sizeof next.admin);
    if (!next.ssid[0] || (next.password[0] && std::strlen(next.password) < 8) ||
        std::strlen(next.admin) < 8 || (keep && !canResume)) {
        reply(web, 400, "Cần tên Wi-Fi, mật khẩu Wi-Fi hợp lệ và mật khẩu quản trị từ 8 ký tự.");
        return;
    }
    if (!stageNetworkSettings(next)) {
        reply(web, 500, "Không lưu được cấu hình.");
        return;
    }
    reply(web, 200, "Đã lưu. Bo sẽ khởi động và thử Wi-Fi trong khoảng 35 giây. Kết nối lại Wi-Fi nhà rồi mở IP của bo. Nếu dùng DHCP, xem IP trong danh sách thiết bị trên modem.");
    restartSoon();
}

void receiveList(WebServer& web) {
    const auto& upload = web.upload();
    switch (upload.status) {
    case UPLOAD_FILE_START:
        uploadedList.reset();
        uploadSize = 0;
        uploadComplete = false;
        uploadTooLarge = web.clientContentLength() > int(dns::MaxListBytes + 2048);
        if (!uploadTooLarge && upload.name == "list" && web.header("X-ESP32-Request") == "1") {
            uploadedList.reset(static_cast<char*>(ps_malloc(dns::MaxListBytes)));
        }
        break;
    case UPLOAD_FILE_WRITE:
        if (!uploadedList) break;
        if (upload.currentSize > dns::MaxListBytes - uploadSize) {
            uploadTooLarge = true;
            uploadedList.reset();
            break;
        }
        std::memcpy(uploadedList.get() + uploadSize, upload.buf, upload.currentSize);
        uploadSize += upload.currentSize;
        break;
    case UPLOAD_FILE_END:
        uploadComplete = uploadedList && uploadSize == upload.totalSize;
        break;
    case UPLOAD_FILE_ABORTED:
        uploadComplete = false;
        uploadedList.reset();
        break;
    }
}

bool mountLists() {
    if (!fsReady) fsReady = LittleFS.begin(false);
    return fsReady;
}

bool saveList(const char* text, size_t size) {
    // The project reserves the existing spiffs data partition for LittleFS.
    // Format only when the first explicit web import needs to initialize it.
    if (!mountLists()) {
        Preferences storage;
        if (!storage.begin(Namespace) || storage.getBool("listfs", false)) return false;
        fsReady = LittleFS.begin(true);
        if (!fsReady || !storage.putBool("listfs", true)) return false;
    }
    if (!fsReady) return false;
    auto file = LittleFS.open(TempPath, "w");
    if (!file) return false;
    const bool written = file.write(reinterpret_cast<const uint8_t*>(text), size) == size;
    file.close();
    auto check = LittleFS.open(TempPath, "r");
    bool verified = written && check && check.size() == size;
    uint8_t chunk[256];
    size_t offset = 0;
    while (verified && offset < size) {
        const size_t left = size - offset;
        const size_t count = left > sizeof chunk ? sizeof chunk : left;
        verified = check.read(chunk, count) == count &&
                   std::memcmp(chunk, text + offset, count) == 0;
        offset += count;
    }
    check.close();
    if (verified && LittleFS.rename(TempPath, ListPath)) return true;
    LittleFS.remove(TempPath);
    return false;
}

bool permitted(WebServer& web, bool (*localPeer)(uint32_t)) {
    if (!localPeer(static_cast<uint32_t>(web.client().remoteIP()))) {
        reply(web, 403, "Chỉ truy cập từ mạng LAN.");
        return false;
    }
    if (!settings.admin[0]) {
        reply(web, 403, "Giữ BOOT 4 giây khi bo đang chạy. Kết nối Wi-Fi cài đặt để tạo mật khẩu quản trị.");
        return false;
    }
    const String authorization = web.header("Authorization");
    const String digestUri = "uri=\"" + web.uri() + "\"";
    if (!authorization.startsWith("Digest ") || authorization.indexOf(digestUri) < 0 ||
        !web.authenticate("admin", settings.admin)) {
        web.requestAuthentication(DIGEST_AUTH, "ESP32 DNS Adblock", "Cần đăng nhập.");
        return false;
    }
    return true;
}
}

bool loadNetworkSettings() {
    Preferences storage;
    if (!storage.begin(Namespace)) return false;
    const bool portal = storage.getBool("portal", false);
    if (portal) storage.remove("portal");
    if (!readSettings(storage, "settings", settings)) {
        char legacy[97]{};
        if (storage.getBytesLength("wifi") == sizeof legacy &&
            storage.getBytes("wifi", legacy, sizeof legacy) == sizeof legacy) {
            std::memcpy(settings.ssid, legacy, sizeof settings.ssid);
            std::memcpy(settings.password, legacy + sizeof settings.ssid, sizeof settings.password);
            settings.ssid[32] = 0;
            settings.password[63] = 0;
        }
    }
    if (portal) return false;
    if (readSettings(storage, "pending", pending)) {
        // Keep the previous configuration across interruptions during a trial.
        storage.remove("pending");
    }
    return settings.ssid[0] || pending.ssid[0];
}

bool stageNetworkSettings(const NetworkSettings& next) {
    return writeSettings("pending", next);
}

bool connectNetwork() {
    if (!pending.ssid[0]) return startStation(settings);
    if (!startStation(pending)) return false;
    const uint32_t start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 35000) delay(100);
    if (WiFi.status() != WL_CONNECTED || static_cast<uint32_t>(WiFi.localIP()) == 0 ||
        !writeSettings("settings", pending)) return false;
    settings = pending;
    return true;
}

void startSetupPortal(WebServer& web, bool previousFailed) {
    WiFi.mode(WIFI_OFF);
    WiFi.mode(WIFI_AP);
    WiFi.softAPConfig(PortalIp, PortalIp, IPAddress(255, 255, 255, 0));
    uint8_t mac[6];
    WiFi.softAPmacAddress(mac);
    char name[30];
    snprintf(name, sizeof name, "ESP32-DNS-SETUP-%02X%02X%02X", mac[3], mac[4], mac[5]);
    WiFi.softAP(name, nullptr, 1, 0, 1);
    canResume = settings.ssid[0] != 0;
    portalStarted = millis();
    static const char* headers[] = {"X-ESP32-Request"};
    web.collectHeaders(headers, 1);
    captive.start(53, "*", PortalIp);

    web.on("/", HTTP_GET, [&web, previousFailed] {
        if (!apClient(web)) {
            reply(web, 403, "Chỉ truy cập từ điểm phát cài đặt.");
            return;
        }
        if (web.hostHeader() != "192.168.4.1") {
            web.sendHeader("Location", "http://192.168.4.1/");
            web.send(302, "text/plain", "");
            return;
        }
        String body = "<h1>Cài đặt ESP32 DNS Adblock</h1>";
        if (previousFailed) body += "<p>Bo chưa kết nối được bằng cấu hình vừa lưu. Kiểm tra Wi-Fi 2.4 GHz và địa chỉ IP.</p>";
        if (canResume) {
            body += "<p><button type=button id=back>Quay về cấu hình đang dùng</button></p>";
        }
        body += R"HTML(
<form id=form autocomplete=off>
<label>Tên Wi-Fi 2.4 GHz<input name=ssid maxlength=32></label>
<label>Mật khẩu Wi-Fi<input name=pass type=password maxlength=63></label>
<label><input type=checkbox name=static value=1 id=fixed> Dùng IP tĩnh</label>
<div id=fields hidden>
<label>Địa chỉ IP<input name=ip placeholder="192.168.10.93"></label>
<label>Gateway<input name=gateway placeholder="192.168.10.1"></label>
<label>Subnet mask<input name=mask value="255.255.255.0"></label>
</div>
<label>Mật khẩu quản trị (từ 8 ký tự)<input name=admin type=password maxlength=64></label>
)HTML";
        if (canResume) body += "<label><input type=checkbox name=keep value=1> Giữ Wi-Fi và IP hiện tại, chỉ đặt mật khẩu quản trị</label>";
        body += R"HTML(
<button>Lưu và kết nối</button></form><output id=msg role=status></output>
<script>
const form=document.querySelector('#form'), msg=document.querySelector('#msg');
document.querySelector('#fixed').onchange=e=>document.querySelector('#fields').hidden=!e.target.checked;
async function post(url, body) {
  try {
    const r=await fetch(url,{method:'POST', headers:{'X-ESP32-Request':'1'},body});
    msg.textContent=await r.text();
  } catch(e) {msg.textContent='Mất kết nối với điểm phát của bo. Kiểm tra lại Wi-Fi.';}
}
form.onsubmit=e=>{e.preventDefault();post('/setup/save',new URLSearchParams(new FormData(form)));};
const back=document.querySelector('#back');
if(back)back.onclick=()=>post('/setup/resume',new URLSearchParams());
</script>
)HTML";
        page(web, body);
    });
    web.on("/setup/save", HTTP_POST, [&web] { savePortal(web); });
    web.on("/setup/resume", HTTP_POST, [&web] {
        if (!canResume || !apClient(web) || web.hostHeader() != "192.168.4.1") {
            reply(web, 403, "Không thể quay lại cấu hình trước.");
            return;
        }
        if (!postAllowed(web)) return;
        reply(web, 200, "Bo đang trở về cấu hình đã lưu.");
        restartSoon();
    });
    web.onNotFound([&web] {
        web.sendHeader("Location", "http://192.168.4.1/");
        web.send(302, "text/plain", "");
    });
    web.begin();
    Serial0.printf("Setup Wi-Fi: %s  http://192.168.4.1/\n", name);
}

void pollSetupPortal() {
    captive.processNextRequest();
    if ((rebootScheduled && int32_t(millis() - rebootAt) >= 0) ||
        (canResume && millis() - portalStarted >= SetupWindowMs)) ESP.restart();
}

void pollSetupButton() {
    static uint32_t held = 0;
    if (digitalRead(SetupPin) == LOW) {
        if (!held) held = millis();
        return;
    }
    if (!held) return;
    const bool releasedAfterHold = millis() - held >= SetupHoldMs;
    held = 0;
    if (!releasedAfterHold) return;
    Preferences storage;
    if (storage.begin(Namespace) && storage.putBool("portal", true)) {
        ESP.restart();
    }
}

void loadManagedRules() {
    if (!mountLists()) return;
    auto file = LittleFS.open(ListPath, "r");
    if (!file || !file.size() || file.size() > dns::MaxListBytes) return;
    const size_t size = file.size();
    auto buffer = std::unique_ptr<char, decltype(&std::free)>(
        static_cast<char*>(ps_malloc(size)), &std::free);
    if (!buffer || file.read(reinterpret_cast<uint8_t*>(buffer.get()), size) != size) return;
    unsigned bad = 0;
    auto list = dns::RuleList::parse(buffer.get(), size, bad);
    if (list) dns::installRules(std::move(list));
}

void registerManagement(WebServer& web, bool (*localPeer)(uint32_t)) {
    static const char* headers[] = {"X-ESP32-Request"};
    web.collectHeaders(headers, 1);
    web.on("/admin", HTTP_GET, [&web, localPeer] {
        if (!permitted(web, localPeer)) return;
        String body = "<h1>Quản trị danh sách chặn</h1><p><a href='/'>Về trang trạng thái</a></p>";
        const unsigned count = dns::installedRuleCount();
        body += count ? "<p>Đang dùng danh sách đã nhập: " + String(count) + " tên miền.</p>"
                      : "<p>Đang dùng bộ danh sách có sẵn.</p>";
        if (count) body += "<p><a href='/admin/download' download>Tải danh sách đã nhập</a></p>";
        body += R"HTML(
<p>Chọn tệp TXT hoặc dán tên miền, mỗi dòng một tên. Hỗ trợ định dạng hosts, tối đa 64 KiB. Danh sách nhập thay phần hostsVN có sẵn và được lưu trên bo.</p>
<p><a href="https://github.com/bigdargon/hostsVN/blob/master/option/hosts-VN" target="_blank" rel="noopener">Nguồn danh sách hostsVN</a></p>
<label>Tệp danh sách<input type=file id=file accept=".txt,text/plain"></label>
<label>Hoặc dán danh sách<textarea id=rules rows=7></textarea></label>
<button id=save>Áp dụng danh sách</button><button id=reset>Khôi phục danh sách gốc</button>
<output id=msg role=status></output><script>
const file=document.querySelector('#file'), rules=document.querySelector('#rules'), msg=document.querySelector('#msg');
async function post(path, body) {
  try {
    const r=await fetch(path,{method:'POST', headers:{'X-ESP32-Request':'1'},body});
    msg.textContent=await r.text();
  } catch(e) {msg.textContent='Không gửi được. Kiểm tra kết nối tới bo.';}
}
file.onchange=async()=>{
  if(!file.files.length)return;
  if(file.files[0].size>65536){rules.value='';msg.textContent='Tệp vượt quá 64 KiB.';return;}
  rules.value=await file.files[0].text();
};
document.querySelector('#save').onclick=()=>{
  if(!rules.value.trim()){msg.textContent='Chọn tệp hoặc dán danh sách.';return;}
  const blob=new Blob([rules.value],{type:'text/plain'});
  if(blob.size>65536){msg.textContent='Danh sách vượt quá 64 KiB.';return;}
  const body=new FormData();
  body.append('list',blob,'adlist.txt');
  post('/admin/list',body);
};
document.querySelector('#reset').onclick=()=>{
  if(confirm('Khôi phục danh sách có sẵn trên bo này?'))post('/admin/reset','1');
};
</script>
)HTML";
        page(web, body);
    });
    web.on("/admin/download", HTTP_GET, [&web, localPeer] {
        if (!permitted(web, localPeer)) return;
        auto file = fsReady ? LittleFS.open(ListPath, "r") : File{};
        if (!file) {
            reply(web, 404, "Chưa có danh sách đã nhập.");
            return;
        }
        web.sendHeader("Cache-Control", "no-store");
        web.sendHeader("Content-Disposition", "attachment; filename=adlist.txt");
        web.streamFile(file, "text/plain");
    });
    web.on("/admin/list", HTTP_POST, [&web, localPeer] {
        auto text = std::move(uploadedList);
        const bool complete = uploadComplete;
        const size_t size = uploadSize;
        uploadComplete = false;
        uploadSize = 0;
        if (!permitted(web, localPeer) || !postAllowed(web)) return;
        if (uploadTooLarge) {
            reply(web, 413, "Tệp vượt quá 64 KiB.");
            return;
        }
        if (!complete || !text) {
            reply(web, 400, "Chưa nhận được tệp đầy đủ.");
            return;
        }
        unsigned bad = 0;
        auto rules = dns::RuleList::parse(text.get(), size, bad);
        if (!rules) {
            reply(web, 400, bad ? "Danh sách lỗi tại dòng " + String(bad) + "."
                                : "Danh sách trống, vượt 64 KiB hoặc bo thiếu bộ nhớ.");
            return;
        }
        if (!saveList(text.get(), size)) {
            reply(web, 500, "Không ghi được danh sách. Danh sách hiện tại vẫn được giữ.");
            return;
        }
        const unsigned count = rules->count();
        dns::installRules(std::move(rules));
        reply(web, 200, "Đã áp dụng và lưu " + String(count) + " tên miền.");
    }, [&web] { receiveList(web); });
    web.on("/admin/reset", HTTP_POST, [&web, localPeer] {
        if (!permitted(web, localPeer) || !postAllowed(web)) return;
        if ((dns::installedRuleCount() && !mountLists()) ||
            (fsReady && LittleFS.exists(ListPath) && !LittleFS.remove(ListPath))) {
            reply(web, 500, "Không xóa được danh sách đã nhập.");
            return;
        }
        dns::installRules({});
        reply(web, 200, "Đã khôi phục danh sách có sẵn.");
    });
}
