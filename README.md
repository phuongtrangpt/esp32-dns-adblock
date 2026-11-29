# ESP32 DNS Adblock 0.3.0

Firmware lọc quảng cáo qua DNS cho ESP32-S3 N16R8 (16 MB flash, 8 MB PSRAM). Có thể dùng một bo để thử hoặc dùng hai bo chạy song song với modem nhà mạng.

- Lọc tên miền và tên miền con. Firmware đi kèm 1.794 quy tắc, gồm một số máy chủ quảng cáo Xiaomi và danh sách hostsVN cho Việt Nam.
- Trả lời DNS qua UDP và TCP cổng 53. Khi một DNS chuyển tiếp hết thời gian chờ hoặc báo SERVFAIL/REFUSED, bo thử DNS còn lại. Khi DNS dự phòng trả lời được, bo ưu tiên nó trong 12 giây rồi thử lại DNS chính. Hai máy chủ mặc định là `1.1.1.1` và `8.8.8.8`.
- Cache tối đa 48 phản hồi A/AAAA thành công theo TTL (tối đa 5 phút tại bo). Các yêu cầu UDP bị chặn hoặc đã có trong cache được trả lời ngay tại listener. Hàng đợi chuyển tiếp được tăng từ 7 lên 10 chỗ, với 4 luồng xử lý.
- Trang trạng thái tại `http://IP-CUA-BO/` hiển thị số truy vấn chặn, trả từ cache, chuyển tiếp, dùng máy chủ dự phòng, lỗi, thời gian hoạt động và heap. Thống kê được tính từ lúc bật nguồn. Firmware không ghi lịch sử tên miền đã truy cập.
- Mỗi bo kết nối Wi-Fi 2.4 GHz và tự thử kết nối lại. Điểm phát cài đặt cho phép nhập Wi-Fi, chọn DHCP/IP tĩnh và tạo mật khẩu quản trị trên điện thoại. Cấu hình được lưu trên bo.
- Trang **Quản trị danh sách chặn** nhận tệp TXT/hosts hoặc văn bản dán, áp dụng ngay và lưu qua lần khởi động tiếp theo.

## 1. Nạp firmware

Dùng bo **ESP32-S3 N16R8 riêng**. Nạp firmware này sẽ thay ứng dụng đang chạy trên bo, ví dụ firmware AirPrint.

### Windows với file BIN đã gộp

Cài Python rồi mở PowerShell trong thư mục giải nén. Thay `COM14` bằng cổng nạp của bo. File gộp ở địa chỉ `0x0` dùng để cài lần đầu và đặt lại phân vùng lưu Wi-Fi. Nếu bo đã chạy v0.1.0 hoặc v0.2.0 của dự án, dùng tệp APP ở mục bên dưới.

```powershell
py -m pip install esptool==4.9.0 pyserial==3.5
py -m esptool --chip esp32s3 --port COM14 --baud 115200 --no-stub write_flash --flash_mode dio 0x0 firmware/ESP32-DNS-Adblock-v0.3.0-N16R8.bin
```

Nếu chương trình không kết nối được để nạp, giữ **BOOT**, nhấn rồi thả **RST/EN**, sau đó thả **BOOT**. Kiểm tra lại cổng COM vì cổng nạp và cổng lúc firmware chạy có thể khác nhau. Khi nạp xong, nhấn RST một lần nếu bo vẫn ở chế độ nạp.

### Cập nhật từ v0.1.0/v0.2.0 và giữ cấu hình Wi-Fi

Dùng tệp **APP** tại địa chỉ `0x10000` khi bo đã chạy v0.1.0 hoặc v0.2.0 của dự án và đang dùng bảng phân vùng đi kèm. Cách này chỉ ghi phân vùng ứng dụng, giữ Wi-Fi đã lưu trong NVS. Thay `COM29` bằng cổng nạp của bo.

```powershell
py -m esptool --chip esp32s3 --port COM29 --baud 115200 --no-stub write_flash 0x10000 firmware/ESP32-DNS-Adblock-v0.3.0-N16R8-APP.bin
py tools/setup_wifi.py COM29 --status
```

Chờ bo khởi động và kết nối lại Wi-Fi. Dòng trạng thái phải hiện `ESP32-DNS 0.3.0`. Các tệp BIN có mã kiểm tra trong [firmware/SHA256.txt](firmware/SHA256.txt).

### Biên dịch và nạp từ mã nguồn

Có thể dùng PlatformIO trong VS Code hoặc chạy lệnh sau tại thư mục có `platformio.ini`:

```powershell
py -m pip install platformio==6.1.18
py -m platformio run -e s3-n16r8 -t upload --upload-port COM14
```

Trên Linux hoặc macOS, thay `py` bằng `python3` và dùng tên cổng do máy báo, ví dụ `/dev/ttyACM0`.

## 2. Cài mạng bằng điện thoại

1. Bo mới phát **ESP32-DNS-SETUP-XXXXXX**. Chọn đúng mạng đó trên điện thoại và giữ kết nối nếu điện thoại báo Wi-Fi không có Internet.
2. Mở cửa sổ thiết lập nếu điện thoại tự hiện. Nếu chưa hiện hoặc không gửi được biểu mẫu trong cửa sổ nhỏ, mở **http://192.168.4.1/** bằng trình duyệt khi vẫn nối với bo. Điểm phát cài đặt mở và chỉ nhận một thiết bị. Thực hiện khi ở gần bo, rồi để bo trở về mạng nhà sau khi lưu.
3. Nhập tên và mật khẩu Wi-Fi 2.4 GHz, đặt mật khẩu quản trị riêng từ 8 ký tự. Mặc định dùng **DHCP**. Nếu cần IP tĩnh, tích **Dùng IP tĩnh**, điền IP còn trống, gateway và subnet mask. Với mạng có hai bo, DHCP kèm giữ IP trên modem giúp tránh trùng địa chỉ.
4. Bấm **Lưu và kết nối**. Chờ tối đa khoảng 35 giây để thử cấu hình. Nối điện thoại lại Wi-Fi nhà và mở IP của bo. Nếu dùng DHCP, tìm bo theo MAC trong danh sách thiết bị trên modem. Nếu cấu hình mới thất bại, điểm phát cài đặt sẽ hiện lại. Khi từng có cấu hình hoạt động, có nút quay về cấu hình đó.

**Bo đã cài v0.1.0/v0.2.0:** Nạp tệp APP để giữ Wi-Fi. Giữ nút **BOOT 4 giây khi bo đang chạy, rồi thả** để mở điểm phát cài đặt. Tích **Giữ Wi-Fi và IP hiện tại** để chỉ tạo mật khẩu quản trị. Chỉ làm từng bo một vì bo tạm rời Wi-Fi nhà trong lúc cài đặt. Nếu lỡ vào điểm phát trên bo đã cấu hình, có thể bấm quay về hoặc đợi năm phút.

USB vẫn dùng được để cứu hộ hoặc kiểm tra IP:

```powershell
py tools/setup_wifi.py COM29
py tools/setup_wifi.py COM29 --status
```

## 3. Cài một hoặc hai bo trên modem nhà mạng

1. Vào mục **LAN / DHCP** trên modem, giữ địa chỉ IP của mỗi bo theo MAC. Ví dụ `192.168.1.250` và `192.168.1.251`. Chọn IP còn trống và phù hợp với mạng của nhà mình.
2. Thử trên một máy trước. Khi đạt, cấu hình modem phát **DNS 1 = IP bo 1** và **DNS 2 = IP bo 2**. Giữ DHCP và gateway của modem. Nếu chỉ dùng một bo, có thể dùng `94.140.14.14` của AdGuard làm DNS 2. Khi đó DNS công cộng dùng danh sách của họ.
3. Ngắt rồi kết nối lại Wi-Fi trên thiết bị để nhận cấu hình DHCP mới. Nếu modem bị khóa mục DNS trong LAN/DHCP, thử đặt DNS trên từng thiết bị. Một số modem chỉ phát IP của chính modem dù có ô DNS phía Internet. Kiểm tra DNS thực tế mà máy nhận được.
4. Dùng cùng bản firmware và cùng danh sách trên hai bo. Cắm hai nguồn riêng, nạp từng bo một khi cập nhật và kiểm tra bo vừa cập nhật trước khi chuyển sang bo kia.

Hai bo phục vụ song song. Hệ điều hành có thể chọn một trong hai ngay từ đầu hoặc chờ DNS đầu tiên hết thời gian phản hồi. Nếu modem, Wi-Fi hoặc đường Internet cùng mất, hai bo cùng chịu ảnh hưởng. Mỗi bo chỉ phục vụ các máy cùng mạng con IPv4. Không chuyển tiếp cổng 53 hoặc cổng 80 của bo từ Internet.

## 4. Kiểm tra sau khi lắp

Trên Windows, thay IP ví dụ bằng IP thực tế:

```powershell
nslookup example.org 192.168.1.250
nslookup doubleclick.net 192.168.1.250
nslookup globalapi.ad.xiaomi.com 192.168.1.250
```

`example.org` cần trả về địa chỉ. Hai tên miền còn lại trong danh sách phải trả `NXDOMAIN` hoặc thông báo tên miền không tồn tại. Lặp lại với IP bo 2.

Trên điện thoại, tắt dữ liệu di động, dùng Wi-Fi của nhà rồi mở một trang chưa truy cập. Rút nguồn bo 1 và mở một tên miền mới khác, sau đó đổi vai với bo 2. Đợi đủ lâu để máy quyết định chuyển DNS rồi xem bộ đếm trên bo còn sống. Những truy vấn đã có trong cache có thể không xuất hiện trong thống kê. Nếu đang đặt **DNS riêng tư** bằng hostname hoặc dùng VPN/trình duyệt có DNS mã hóa riêng, tạm bỏ cấu hình đó để thử đúng DNS do modem cấp. Nếu modem cấp thêm DNS qua IPv6, thiết bị có thể sử dụng DNS đó. Firmware hỗ trợ truy vấn bản ghi AAAA qua IPv4.

## 5. Cập nhật danh sách chặn trên web

1. Mở IP của bo và bấm **Quản trị danh sách chặn**. Đăng nhập bằng tên người dùng **admin** và mật khẩu đã đặt trong bước cài đặt.
2. Chọn tệp TXT hoặc dán danh sách tên miền. Mỗi dòng nhập một tên miền chính xác hoặc một dòng hosts bắt đầu bằng `0.0.0.0`, `127.0.0.1`, `::` hoặc `::1`. Hỗ trợ chú thích bắt đầu bằng `#`. Giới hạn 64 KiB và 6.000 dòng tên miền hợp lệ trước khi bỏ trùng. Một nguồn phù hợp là [hostsVN Việt Nam](https://github.com/bigdargon/hostsVN).
3. Bấm **Áp dụng danh sách**. Danh sách mới thay phần danh sách nhập trước hoặc ảnh chụp hostsVN mặc định. Các quy tắc gốc trong `lists/block.txt` và ngoại lệ đã biên dịch vẫn áp dụng. Dùng **Khôi phục danh sách gốc** để quay về bộ mặc định.
4. Mở trang trạng thái xem số quy tắc, rồi thử một tên miền vừa thêm bằng `nslookup` chỉ định IP của bo. Với hai bo, nhập cùng tệp trên từng bo. Có thể bấm **Tải danh sách đã nhập** ở bo đầu để lấy tệp nhập sang bo thứ hai. Nếu máy đã lưu kết quả DNS cũ, đợi TTL hoặc xóa cache trên máy trước khi thử.

Thay đổi được lưu lên phân vùng dữ liệu riêng của dự án và nạp lại khi khởi động. Trang quản trị truy cập qua HTTP trong LAN, sử dụng xác thực Digest. Không mở cổng quản trị ra Internet. Firmware v0.3.0 hỗ trợ nhập danh sách thủ công và không tự tải nguồn danh sách theo lịch.

## 6. Đo tải thực tế qua Wi-Fi

Chạy từ máy tính cùng LAN. Lệnh dưới đây lần lượt đo **một bo** và **hai bo song song**, với tải tổng từ 10 đến 100 truy vấn/giây. Chế độ mặc định gửi 75% yêu cầu kiểm tra chặn và 25% yêu cầu cần chuyển tiếp Internet.

```powershell
py tools/load_test.py --server 192.168.1.250 --rate 10 25 50 100 --seconds 20
py tools/load_test.py --server 192.168.1.250 --server 192.168.1.251 --rate 10 25 50 100 --seconds 20
```

- Kết quả tách theo từng bo, gồm tỷ lệ đúng, số timeout, số mã DNS sai và độ trễ p95/p99. Ví dụ p95 bằng 60 ms nghĩa là 95% phản hồi đúng nhận được trong 60 ms trở xuống. Ngưỡng mặc định để so sánh là ít nhất 99% câu trả lời đúng và p95 tối đa 200 ms mỗi bo. Đây là ngưỡng của bài thử, không phải cam kết của firmware.
- Dùng `--mode blocked` để đo riêng phần lọc tại chỗ. `--mode forwarded` hỏi lặp một tên miền để đo hiệu quả cache từ v0.2.0. Xem bộ đếm trả từ cache, bỏ do quá tải và heap trên trang trạng thái. Đo ở vị trí định đặt bo vì chất lượng Wi-Fi và tốc độ DNS chuyển tiếp ảnh hưởng kết quả.
- Thêm `--unique` trong chế độ `forwarded` hoặc `mixed` để gửi mỗi truy vấn chuyển tiếp với tên .invalid mới và chờ NXDOMAIN. Bài này đo đường chuyển tiếp khi bo không có cache. Do máy chủ DNS bên ngoài có thể tự trả lời .invalid, kết quả không đại diện cho thời gian phân giải nhiều tên miền công khai thực tế.
- Khi rút một bo, chạy lại lệnh một bo nhưng trỏ vào bo còn hoạt động, với **cùng mức tải tổng**. Bước này đo xem bo còn lại gánh được bao nhiêu. Kiểm tra thêm việc điện thoại tự đổi DNS bằng cách rút nguồn như mục 4.
- Sau khi tìm được mức đạt, dùng `--rate MUC_DAT --seconds 180` để lặp lại trong ba phút. Xem thời gian hoạt động trên trang trạng thái để phát hiện trường hợp bo tự khởi động lại khi thử.

## Phạm vi bản thử nghiệm

Lọc theo tên miền nên có thể giảm quảng cáo nạp từ máy chủ riêng. Banner được nhúng cùng tên miền với nội dung, quảng cáo chèn trong video và quảng cáo đã lưu sẵn trong ứng dụng có thể vẫn hiện. Với trang báo, Firefox và uBlock Origin có thể gỡ thêm banner ngay trên trang. Hai DNS chuyển tiếp trong firmware dùng cổng 53 thông thường. Truy vấn DNS bên ngoài có thể được nhà cung cấp DNS xử lý theo chính sách của họ. Tên nội bộ do modem tự phân giải có thể cần truy cập bằng IP. Bản này giới hạn gói DNS tại 4.096 byte, không sử dụng làm máy chủ DNS công cộng.

## Kiểm thử trên máy tính

Trên Linux hoặc WSL có Python 3 và g++, chạy `python3 tests/test_dns.py` để kiểm tra phần lõi firmware với các DNS giả lập. Mô phỏng bao gồm câu trả lời bị chặn, ngoại lệ, lỗi DNS chuyển tiếp, chuyển sang DNS dự phòng và DNS qua TCP. Bài tải trên máy tính chạy hai bản lõi đồng thời với tổng 20.000 truy vấn và kiểm tra từng phản hồi. Kết quả này chỉ xác nhận phần lõi trên máy tính. Bài thử rút nguồn trong mục 4 cần làm trên mạng thực tế.

Mã nguồn của dự án dùng giấy phép MIT. Nguồn và giấy phép của các thành phần đi kèm có trong [THIRD-PARTY.md](THIRD-PARTY.md).
