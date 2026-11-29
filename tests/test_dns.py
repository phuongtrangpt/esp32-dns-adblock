import shutil
import socketserver
import struct
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from generate_rules import generate, load_rules


def query(domain, qtype=1, edns=False):
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split("."))
    packet = struct.pack("!6H", 0x4b21, 0x0100, 1, 0, 0, int(edns))
    packet += name + b"\0" + struct.pack("!HH", qtype, 1)
    if edns:
        packet += struct.pack("!BHHIH", 0, 41, 4096, 0x8000, 0)
    return packet


def response(packet, code=0, truncated=False):
    return packet[:2] + bytes([0x81 | (2 if truncated else 0), 0x80 | code]) + packet[4:]


def positive(packet, ttl=60):
    extra = struct.unpack_from("!H", packet, 10)[0]
    end = len(packet) - 11 * extra
    qtype = struct.unpack_from("!H", packet, end - 4)[0]
    data = bytes.fromhex("c000020a" if qtype == 1 else "20010db800000000000000000000000a")
    record = struct.pack("!HHHIH", 0xc00c, qtype, 1, ttl, len(data)) + data
    return response(packet)[:6] + b"\0\1" + packet[8:end] + record + packet[end:]


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, channel = self.request
        action = self.server.action
        self.server.queries.append(packet)
        for reply in action(packet):
            channel.sendto(reply, self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(1.0)
        length = self.rfile.read(2)
        if len(length) != 2:
            return
        packet = self.rfile.read(struct.unpack("!H", length)[0])
        self.server.queries.append(packet)
        for reply in self.server.action(packet):
            self.wfile.write(struct.pack("!H", len(reply)) + reply)


@contextmanager
def mock(action, tcp=False):
    server_type = socketserver.TCPServer if tcp else socketserver.UDPServer
    with server_type(("127.0.0.1", 0), TCP if tcp else UDP) as server:
        server.action = action
        server.queries = []
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class DNS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        temp = Path(cls.temp.name)
        shutil.copytree(ROOT / "lists", temp / "lists")
        (temp / "lists" / "allow.txt").write_text("test.doubleclick.net\n", encoding="utf-8")
        generate(temp, temp / "rules.generated.hpp")
        cls.exe = str(temp / "host_dns")
        subprocess.run(
            ["g++", "-std=c++11", "-Wall", "-Wextra", "-Werror", "-pedantic",
             "-fsanitize=undefined", "-fno-sanitize-recover=all",
             "-I", str(temp), "-I", str(ROOT / "src"),
             *(str(ROOT / "src" / f"{name}.cpp") for name in ("dns", "transport", "service", "cache", "user_rules")),
             str(ROOT / "tests" / "host_dns.cpp"), "-o", cls.exe], check=True,
        )

    def ask(self, packet, primary, fallback, tcp=False):
        args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]),
                "tcp" if tcp else "udp"]
        result = subprocess.run(args, input=packet.hex(), capture_output=True, text=True,
                                check=True, timeout=4)
        wire = bytes.fromhex(result.stdout.strip())
        if wire:
            self.assertEqual(wire[:2], packet[:2])
        return wire

    def check_no_upstream(self, packet, code, tcp=False):
        with mock(lambda p: [], tcp) as primary, mock(lambda p: [], tcp) as fallback:
            wire = self.ask(packet, primary, fallback, tcp)
            self.assertEqual(wire[3] & 15, code)
            self.assertEqual(primary.queries + fallback.queries, [])
            return wire

    def test_subdomains_uppercase_and_aaaa_blocked(self):
        self.check_no_upstream(query("CDN.DoubleClick.NET", 28), 3)

    def test_vietnamese_and_xiaomi_rules(self):
        for name in ("globalapi.ad.xiaomi.com", "adp.vnecdn.net"):
            with self.subTest(name=name):
                self.check_no_upstream(query(name), 3)

    def test_block_works_over_tcp(self):
        self.check_no_upstream(query("doubleclick.net"), 3, tcp=True)

    def test_block_preserves_edns_marker(self):
        wire = self.check_no_upstream(query("doubleclick.net", edns=True), 3)
        self.assertEqual(wire[10:12], b"\0\1")
        self.assertEqual(wire[-10:-6], bytes.fromhex("002904d0"))

    def test_exceptions_and_label_boundaries(self):
        for name in ("sub.test.doubleclick.net", "notdoubleclick.net", "doubleclick.net.example"):
            with self.subTest(name=name), mock(lambda p: [response(p)]) as primary, \
                 mock(lambda p: []) as fallback:
                packet = query(name)
                self.assertEqual(self.ask(packet, primary, fallback), response(packet))
                self.assertEqual(len(primary.queries), 1)
                self.assertEqual(fallback.queries, [])

    def test_malformed_and_transfer_requests(self):
        packet = query("example.org")
        for broken in (packet[:-1], packet[:12] + b"\xc0\x0c" + packet[-4:],
                       packet + b"\0", packet[:4] + bytes.fromhex("0002") + packet[6:]):
            self.check_no_upstream(broken, 1)
        self.check_no_upstream(query("example.org", 252), 5)

    def test_fallback_for_timeout_servfail_and_refused(self):
        for action in (lambda p: [], lambda p: [response(p, 2)], lambda p: [response(p, 5)]):
            with self.subTest(action=action), mock(action) as primary, \
                 mock(lambda p: [response(p)]) as fallback:
                packet = query("example.org")
                self.assertEqual(self.ask(packet, primary, fallback), response(packet))
                self.assertEqual(len(fallback.queries), 1)

    def test_prefers_working_fallback_after_failure(self):
        with mock(lambda p: []) as primary, mock(lambda p: [response(p)]) as fallback:
            packets = [query("one.example"), query("two.example")]
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
            wire = subprocess.run(args, input="\n".join(packet.hex() for packet in packets),
                                  capture_output=True, text=True, check=True, timeout=4)
            self.assertEqual(wire.stdout.splitlines(), [response(p).hex() for p in packets])
            self.assertEqual(len(primary.queries), 1)
            self.assertEqual(len(fallback.queries), 2)

    def test_nxdomain_does_not_trigger_fallback(self):
        with mock(lambda p: [response(p, 3)]) as primary, mock(lambda p: []) as fallback:
            packet = query("example.org")
            self.assertEqual(self.ask(packet, primary, fallback), response(packet, 3))
            self.assertEqual(fallback.queries, [])

    def test_wrong_transaction_id_and_question_ignored(self):
        def wrong_then_right(packet):
            return [bytes([packet[0] ^ 1]) + response(packet)[1:],
                    response(packet[:12] + query("different.net")[12:]), response(packet)]

        with mock(wrong_then_right) as primary, mock(lambda p: []) as fallback:
            packet = query("example.org")
            self.assertEqual(self.ask(packet, primary, fallback), response(packet))
            self.assertEqual(fallback.queries, [])

    def test_both_upstreams_unavailable(self):
        with mock(lambda p: []) as primary, mock(lambda p: []) as fallback:
            wire = self.ask(query("example.org"), primary, fallback)
            self.assertEqual(wire[3] & 15, 2)

    def test_udp_truncation_and_tcp_forwarding(self):
        with mock(lambda p: [response(p, truncated=True)]) as primary, \
             mock(lambda p: []) as fallback:
            wire = self.ask(query("example.org"), primary, fallback)
            self.assertTrue(wire[2] & 2)
        with mock(lambda p: [response(p, 2)], tcp=True) as primary, \
             mock(lambda p: [response(p)], tcp=True) as fallback:
            packet = query("example.org")
            self.assertEqual(self.ask(packet, primary, fallback, tcp=True), response(packet))
            self.assertEqual(len(fallback.queries), 1)

    def test_drops_malformed_short_packets(self):
        with mock(lambda p: []) as primary, mock(lambda p: []) as fallback:
            self.assertEqual(self.ask(b"\x12\x34", primary, fallback), b"")

    def test_hosts_snapshot_exact_rules(self):
        self.check_no_upstream(query("adtimaserver.vn"), 3)
        with mock(lambda p: [response(p)]) as primary, mock(lambda p: []) as fallback:
            packet = query("unknown-subdomain.adtimaserver.vn")
            self.assertEqual(self.ask(packet, primary, fallback), response(packet))

    def test_core_load_twenty_thousand_queries(self):
        with mock(lambda p: [response(p)]) as primary, mock(lambda p: []) as fallback:
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]

            def run_instance(index):
                messages = []
                expected = []
                for number in range(10000):
                    blocked = number % 4 != 0
                    domain = "doubleclick.net" if blocked else "example.org"
                    packet = struct.pack("!H", number + index * 10000) + query(domain)[2:]
                    messages.append(packet.hex())
                    expected.append(response(packet, 3 if blocked else 0).hex())
                result = subprocess.run(args, input="\n".join(messages), capture_output=True,
                                        text=True, check=True, timeout=30)
                self.assertEqual(result.stdout.splitlines(), expected)

            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(run_instance, range(2)))
            self.assertEqual(len(primary.queries), 5000)
            self.assertEqual(fallback.queries, [])

    def test_load_tool_with_two_mock_boards(self):
        def simulate(packet):
            blocked = b"doubleclick" in packet
            return [response(packet, 3 if blocked else 0)]

        with mock(simulate) as primary, mock(simulate) as secondary:
            command = [sys.executable, str(ROOT / "tools" / "load_test.py"),
                       "--server", f"127.0.0.1:{primary.server_address[1]}",
                       "--server", f"127.0.0.1:{secondary.server_address[1]}",
                       "--rate", "50", "--seconds", "1", "--timeout", "0.5"]
            result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=5)
            self.assertEqual(len(primary.queries), 25)
            self.assertEqual(len(secondary.queries), 25)
            self.assertEqual(result.stdout.count("25/25 (100.00%)"), 2)

    def test_positive_lookup_cache_saves_999_upstream_requests(self):
        with mock(lambda p: [positive(p)]) as primary, mock(lambda p: []) as fallback:
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
            packets = [struct.pack("!H", n) + query("example.org")[2:] for n in range(1000)]
            result = subprocess.run(args, input="\n".join(p.hex() for p in packets),
                                    capture_output=True, text=True, check=True, timeout=5)
            replies = [bytes.fromhex(line) for line in result.stdout.splitlines()]
            self.assertEqual(len(replies), len(packets))
            for request, reply in zip(packets, replies):
                self.assertEqual(reply[:2], request[:2])
                self.assertEqual(reply[3] & 15, 0)
                self.assertEqual(reply[-4:], bytes.fromhex("c000020a"))
            self.assertEqual(len(primary.queries), 1)
            self.assertEqual(fallback.queries, [])

    def test_ttl_ages_then_forwards_after_expiry(self):
        with mock(lambda p: [positive(p, 2)]) as primary, mock(lambda p: []) as fallback:
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
            with subprocess.Popen(args, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                def ttl(name, tx):
                    packet = struct.pack("!H", tx) + query(name)[2:]
                    child.stdin.write(packet.hex() + "\n")
                    child.stdin.flush()
                    wire = bytes.fromhex(child.stdout.readline())
                    self.assertEqual(wire[:2], packet[:2])
                    self.assertEqual(wire[12:len(packet)], packet[12:])
                    return struct.unpack("!I", wire[-10:-6])[0]

                self.assertEqual(ttl("Example.Org", 10), 2)
                time.sleep(1.05)
                self.assertEqual(ttl("eXAMPLE.oRG", 11), 1)
                self.assertEqual(len(primary.queries), 1)
                time.sleep(1.05)
                self.assertEqual(ttl("example.org", 12), 2)
                self.assertEqual(len(primary.queries), 2)
                child.stdin.close()

    def test_cache_separates_types_flags_and_edns_options(self):
        plain = query("example.org")
        aaaa = query("example.org", 28)
        edns = query("example.org", edns=True)
        empty_edns = edns[:-4] + bytes(4)
        cd = plain[:3] + b"\x10" + plain[4:]
        packets = [plain, aaaa, plain, aaaa, edns, edns, empty_edns, empty_edns, cd, cd]
        with mock(lambda p: [positive(p)]) as primary, mock(lambda p: []) as fallback:
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
            result = subprocess.run(args, input="\n".join(p.hex() for p in packets),
                                    capture_output=True, text=True, check=True, timeout=5)
            self.assertEqual(len(result.stdout.splitlines()), len(packets))
            self.assertEqual(len(primary.queries), 7)

    def test_cache_keeps_cname_chain_and_evicts_old_entries(self):
        def cname(packet):
            alias = b"\x05alias\x07example\x03org\0"
            record = struct.pack("!HHHIH", 0xc00c, 5, 1, 30, len(alias)) + alias
            offset = len(packet) + 12
            address = struct.pack("!HHHIH", 0xc000 | offset, 1, 1, 60, 4) + bytes.fromhex("c000020a")
            return response(packet)[:6] + b"\0\2" + packet[8:] + record + address

        with mock(lambda p: [cname(p)]) as primary, mock(lambda p: []) as fallback:
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
            packets = [query(f"domain-{i}.example.org") for i in range(48)]
            packets.extend([packets[0], query("overflow.example.org"), packets[0], packets[1]])
            result = subprocess.run(args, input="\n".join(p.hex() for p in packets),
                                    capture_output=True, text=True, check=True, timeout=5)
            self.assertEqual(len(result.stdout.splitlines()), len(packets))
            self.assertEqual(len(primary.queries), 50)
            self.assertEqual(primary.queries[-1][2:], packets[1][2:])

    def test_cache_does_not_keep_zero_ttl_or_negative_replies(self):
        packet = query("example.org")
        for answer in (lambda p: positive(p, 0), lambda p: response(p, 3), response):
            with self.subTest(answer=answer), mock(lambda p: [answer(p)]) as primary, \
                 mock(lambda p: []) as fallback:
                args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp"]
                subprocess.run(args, input=f"{packet.hex()}\n{packet.hex()}", capture_output=True,
                               text=True, check=True, timeout=5)
                self.assertEqual(len(primary.queries), 2)

    def test_load_tool_unique_queries(self):
        with mock(lambda p: [response(p, 3)]) as primary:
            addr = f"127.0.0.1:{primary.server_address[1]}"
            command = [sys.executable, str(ROOT / "tools" / "load_test.py"), "--server", addr,
                       "--rate", "5", "--seconds", "1", "--timeout", "0.5", "--mode", "forwarded", "--unique"]
            result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=5)
            self.assertIn("5/5 (100.00%)", result.stdout)
            self.assertEqual(len(set(packet[12:] for packet in primary.queries)), 5)

    def test_web_adlist_import_matches_exactly_and_keeps_base_rules(self):
        with mock(lambda p: [response(p)]) as primary, mock(lambda p: []) as fallback:
            local = Path(self.temp.name) / "custom.txt"
            local.write_bytes(b"\xef\xbb\xbf# sample\r\n0.0.0.0 Ads.Sample.TEST other.test\r\n"
                              b"ads.sample.test.\n127.0.0.1 localhost\n")
            names = ("ads.sample.test", "other.test", "cdn.doubleclick.net",
                     "sub.ads.sample.test", "adtimaserver.vn", "test.doubleclick.net")
            packets = [query(name) for name in names]
            args = [self.exe, str(primary.server_address[1]), str(fallback.server_address[1]), "udp", str(local)]
            result = subprocess.run(args, input="\n".join(p.hex() for p in packets),
                                    capture_output=True, text=True, check=True, timeout=5)
            self.assertEqual([bytes.fromhex(line)[3] & 15 for line in result.stdout.splitlines()],
                             [3, 3, 3, 0, 0, 0])
            self.assertEqual(len(primary.queries), 3)

    def test_web_adlist_accepts_existing_hosts_vn_and_rejects_invalid_files(self):
        args = [self.exe, "0", "0", "udp"]
        valid = ROOT / "lists" / "block-hostsvn-vn.txt"
        subprocess.run([*args, str(valid)], input="", capture_output=True, text=True, check=True, timeout=5)
        invalid = Path(self.temp.name) / "invalid.txt"
        for data in (b"ads.test\n||broken.test^", b"one.test two.test", b"ads.test\0",
                     b"#" * 65537, b"bad..domain", b"# no entries"):
            invalid.write_bytes(data)
            result = subprocess.run([*args, str(invalid)], input="", capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 3, data[:40])

    def test_rule_generator_hosts_and_idn(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.txt"
            path.write_text("0.0.0.0 Ads.Example.COM localhost # note\nbáo.example\n",
                            encoding="utf-8")
            self.assertEqual(load_rules(path), {"ads.example.com", "xn--bo-mia.example"})
            path.write_text("||example.org^\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_rules(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
