import argparse
import asyncio
from ipaddress import IPv4Address
from math import ceil
import struct
import sys
from uuid import uuid4


def endpoint(value):
    host, separator, port = value.partition(":")
    try:
        address = IPv4Address(host)
        port = int(port) if separator else 53
    except ValueError as error:
        raise argparse.ArgumentTypeError("Nhập IPv4 nội bộ, có thể kèm :cổng") from error
    if not (address.is_private and not address.is_unspecified and not address.is_multicast
            and int(address) != 0xffffffff and 1 <= port <= 65535):
        raise argparse.ArgumentTypeError("Dùng địa chỉ nội bộ của bo cần thử")
    return str(address), port


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


BLOCKED = wire_name("doubleclick.net")
FORWARDED = wire_name("example.org")


def request(transaction, name):
    return struct.pack("!6H", transaction, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)


def percentile(values, percent):
    if not values:
        return None
    values = sorted(values)
    return values[ceil(len(values) * percent / 100) - 1]


class Target(asyncio.DatagramProtocol):
    def __init__(self, address, timeout):
        self.address = address
        self.timeout = timeout
        self.pending = {}
        self.latency = []
        self.sent = 0
        self.wrong = 0
        self.transport = None
        self.clock = asyncio.get_running_loop().time

    def connection_made(self, transport):
        self.transport = transport

    def send(self, name, expected):
        self.sent += 1
        transaction = self.sent
        self.pending[transaction] = self.clock(), expected
        self.transport.sendto(request(transaction, name))

    def datagram_received(self, data, _address):
        if len(data) < 12 or not (data[2] & 0x80):
            return
        transaction = struct.unpack_from("!H", data)[0]
        item = self.pending.get(transaction)
        if item is None:
            return
        started, expected = item
        elapsed = self.clock() - started
        if elapsed > self.timeout:
            return
        del self.pending[transaction]
        if data[3] & 15 == expected:
            self.latency.append(elapsed * 1000)
        else:
            self.wrong += 1

    def report(self, minimum, maximum):
        correct = len(self.latency)
        p95 = percentile(self.latency, 95)
        p99 = percentile(self.latency, 99)
        pct = 100 * correct / self.sent if self.sent else 0
        passed = pct >= minimum and p95 is not None and p95 <= maximum
        delay = f"p95={p95:.1f} ms · p99={p99:.1f} ms" if p95 is not None else "không có độ trễ"
        host, port = self.address
        print(f"  {host}:{port} · đúng {correct}/{self.sent} ({pct:.2f}%)"
              f" · timeout {len(self.pending)} · sai RCODE {self.wrong} · {delay}"
              f" · {'ĐẠT' if passed else 'CHƯA ĐẠT'}")
        return passed


async def stage(args, rate):
    loop = asyncio.get_running_loop()
    targets = [Target(address, args.timeout) for address in args.server]
    unique_label = uuid4().hex[:12] if args.unique else None
    try:
        for target in targets:
            await loop.create_datagram_endpoint(lambda: target, remote_addr=target.address)
        start = loop.time()
        count = rate * args.seconds
        max_lag = 0.0
        last_sent = start
        for index in range(count):
            scheduled = start + index / rate
            remaining = scheduled - loop.time()
            if remaining > 0:
                await asyncio.sleep(remaining)
            max_lag = max(max_lag, loop.time() - scheduled)
            # Spread forwarded queries evenly across both targets.
            cycle = index // len(targets)
            blocked = args.mode == "blocked" or (args.mode == "mixed" and cycle % 4 != 0)
            if blocked:
                name, expected = BLOCKED, 3
            elif unique_label:
                name, expected = wire_name(f"{unique_label}-{index}.invalid"), 3
            else:
                name, expected = FORWARDED, 0
            targets[index % len(targets)].send(name, expected)
            last_sent = loop.time()
        actual = (count - 1) / (last_sent - start) if count > 1 else float(rate)
        await asyncio.sleep(args.timeout + 0.05)
    finally:
        for target in targets:
            if target.transport is not None:
                target.transport.close()
    print(f"{rate} truy vấn/giây · gửi thực tế khoảng {actual:.1f}/giây"
          f" · độ trễ lịch gửi tối đa {max_lag * 1000:.0f} ms")
    results = [target.report(args.min_success, args.max_p95_ms) for target in targets]
    return all(results)


async def measure(args):
    results = []
    for rate in args.rate:
        results.append((rate, await stage(args, rate)))
    stable = []
    for rate, passed in results:
        if not passed:
            break
        stable.append(rate)
    if stable:
        print(f"Mức đạt liên tục cao nhất trong các mốc đã thử: {max(stable)} truy vấn/giây.")
    else:
        print("Chưa đạt từ mốc tải đầu tiên.")
    return all(passed for _, passed in results)


def main():
    parser = argparse.ArgumentParser(description="Đo tải DNS của một hoặc hai bo ESP32 trong LAN.")
    parser.add_argument("--server", action="append", required=True, type=endpoint)
    parser.add_argument("--rate", type=int, nargs="+", default=[10, 25, 50, 100])
    parser.add_argument("--seconds", type=int, default=15, help="Thời gian mỗi mức tải")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--mode", choices=["blocked", "forwarded", "mixed"], default="mixed")
    parser.add_argument("--unique", action="store_true",
                        help="Đổi tên cho từng truy vấn chuyển tiếp bằng tên .invalid duy nhất")
    parser.add_argument("--min-success", type=float, default=99.0)
    parser.add_argument("--max-p95-ms", type=float, default=200.0)
    args = parser.parse_args()
    if not 1 <= len(args.server) <= 2 or len(set(args.server)) != len(args.server):
        parser.error("Chọn một hoặc hai IP máy chủ khác nhau.")
    if not (1 <= args.seconds <= 180 and 0.1 <= args.timeout <= 10 and
            0 < args.min_success <= 100 and 0 < args.max_p95_ms <= args.timeout * 1000):
        parser.error("Giới hạn thời gian hoặc ngưỡng đo không hợp lệ.")
    if any(not 1 <= rate <= 300 or rate * args.seconds < len(args.server)
           for rate in args.rate):
        parser.error("Chọn từ 1 đến 300 truy vấn/giây và đủ mẫu cho từng bo.")
    if args.unique and args.mode == "blocked":
        parser.error("--unique dùng cho truy vấn chuyển tiếp, chọn --mode forwarded hoặc mixed.")
    args.rate = sorted(set(args.rate))
    try:
        return 0 if asyncio.run(measure(args)) else 1
    except (OSError, KeyboardInterrupt) as error:
        print(f"Bài đo đã dừng. {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
