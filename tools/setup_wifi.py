import argparse
import getpass
import time

import serial
from serial.tools import list_ports


def wait_for(port, prefixes, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        message = port.readline().decode("utf-8", errors="replace").strip()
        if message.startswith(prefixes):
            return message
    raise SystemExit("ESP32 không phản hồi. Kiểm tra cổng USB và đóng Serial Monitor.")


def main():
    parser = argparse.ArgumentParser(description="Cấu hình Wi-Fi của ESP32 DNS Adblock qua USB")
    parser.add_argument("port", nargs="?", help="Ví dụ COM14 hoặc /dev/ttyACM0")
    parser.add_argument("--uart", action="store_true", help="Dùng cổng COM qua chip USB-UART")
    parser.add_argument("--status", action="store_true", help="Xem IP LAN và MAC của bo")
    args = parser.parse_args()
    if not args.port:
        for port in list_ports.comports():
            print(f"{port.device}  {port.description}")
        return

    command = b"STATUS\n"
    prefixes = ("ESP32-DNS ",)
    if not args.status:
        ssid = input("Tên Wi-Fi 2.4 GHz: ").encode("utf-8")
        password = getpass.getpass("Mật khẩu Wi-Fi: ").encode("utf-8")
        if not 1 <= len(ssid) <= 32 or not (len(password) == 0 or 8 <= len(password) <= 63):
            parser.error("SSID cần 1–32 byte, mật khẩu cần 8–63 byte hoặc để trống với mạng mở.")
        command = f"WIFI {ssid.hex()} {password.hex()}\n".encode("ascii")
        prefixes = ("OK ", "ERROR ")

    try:
        with serial.Serial() as port:
            port.port = args.port
            port.baudrate = 115200
            port.timeout = 0.25
            port.write_timeout = 2
            port.dtr = not args.uart
            port.rts = False
            port.open()
            time.sleep(0.6)
            port.reset_input_buffer()
            port.write(command)
            message = wait_for(port, prefixes, 6)
    except serial.SerialException as error:
        raise SystemExit(f"Lỗi cổng USB: {error}") from error
    print(message)
    if message.startswith("ERROR "):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
