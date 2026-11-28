# Thành phần đi kèm

| Thành phần | Nguồn và phiên bản | Giấy phép |
|---|---|---|
| Danh sách hostsVN cho Việt Nam | [bigdargon/hostsVN](https://github.com/bigdargon/hostsVN), ảnh chụp `option/hosts-VN` phiên bản 2611111429 | [MIT, © 2026 BigDargon](licenses/hostsVN-MIT.txt) |
| Arduino core cho ESP32, gồm WiFi, WebServer và Preferences | [Arduino-ESP32 2.0.17](https://github.com/espressif/arduino-esp32/tree/2.0.17), gói PlatformIO 3.20017.241212+sha.dcc1105b | [LGPL 2.1](licenses/Arduino-ESP32-LGPL-2.1.md), xem giấy phép từng thư viện tại nguồn |
| ESP-IDF và các thành phần tích hợp trong Arduino core | [ESP-IDF 4.4.7](https://github.com/espressif/esp-idf/tree/v4.4.7) | [Apache 2.0](licenses/Apache-2.0.txt) và [thông báo các thành phần bên thứ ba](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32/COPYRIGHT.html) |
| Cấu hình bo PlatformIO | Dựa trên [cấu hình DevKitC-1 của platform-espressif32 6.12.0](https://github.com/platformio/platform-espressif32/blob/v6.12.0/boards/esp32-s3-devkitc-1.json), chỉnh cho N16R8 | [Apache 2.0](licenses/Apache-2.0.txt) |

File BIN chứa Arduino-ESP32 và ESP-IDF. Mã nguồn ứng dụng, cấu hình bo và hướng dẫn build được cung cấp kèm theo để người nhận có thể thay thư viện và liên kết lại từ mã nguồn.
