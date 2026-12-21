"""Run with:  python -m unittest discover -s tests

Network-facing code is tested against local servers and captured command
output, so the suite needs no network and no ping binary.
"""
import argparse
import csv
import datetime as dt
import http.server
import io
import json
import math
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import netlog  # noqa: E402

WINDOWS_REPLY = """
Pinging 192.168.1.1 from 192.168.1.20 with 32 bytes of data:
Reply from 192.168.1.1: bytes=32 time=3ms TTL=64

Ping statistics for 192.168.1.1:
    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 3ms, Maximum = 3ms, Average = 3ms
"""
WINDOWS_SUB_MS = "Reply from 192.168.1.1: bytes=32 time<1ms TTL=64\n"
WINDOWS_TIMEOUT = """
Pinging 1.1.1.1 with 32 bytes of data:
Request timed out.

Ping statistics for 1.1.1.1:
    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),
"""
# Windows exits 0 for this one, so only the text can tell it apart from a reply.
WINDOWS_UNREACHABLE = "Reply from 192.168.1.20: Destination host unreachable.\n"
WINDOWS_GERMAN = "Antwort von 192.168.1.1: Bytes=32 Zeit=4ms TTL=64\n"
LINUX_REPLY = """PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.
64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.138 ms

--- 192.0.2.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.138/0.138/0.138/0.000 ms
"""
LINUX_LOST = """PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 0 received, 100% packet loss, time 0ms
"""
# Captured from iputils ping on Ubuntu 24.04; each of these exits with code 2.
LINUX_UNKNOWN_HOST = "ping: no-such-host.invalid: Name or service not known\n"
LINUX_NO_ROUTE = "ping: connect: Network is unreachable\n"
LINUX_NO_DEVICE = "ping: SO_BINDTODEVICE wlan9: No such device\n"
# English-language Windows wording, written out rather than captured on a machine.
# Windows exits with code 1 for these, the same as for a plain timeout.
WINDOWS_GENERAL_FAILURE = """
Pinging 192.168.1.1 from 192.168.1.20 with 32 bytes of data:
PING: transmit failed. General failure.

Ping statistics for 192.168.1.1:
    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),
"""
WINDOWS_UNKNOWN_HOST = "Ping request could not find host nosuch.invalid. Please check the name and try again.\n"
MACOS_REPLY = """PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=12.345 ms

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 1 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 12.345/12.345/12.345/0.000 ms
"""

# Shape of real Windows 11 output for a Wi-Fi 7 adapter; names changed.
NETSH_WLAN = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Example Wi-Fi 7 Wireless LAN Card
    GUID                   : 00000000-0000-0000-0000-000000000000
    Physical address       : 02:00:00:00:00:01
    Interface type         : Primary
    State                  : connected
    SSID                   : Home, 6G
    AP BSSID               : 02:00:00:00:00:2c
         Colocated APs:    : 2
            MldID : 255, LinkID: 15, BSSID: 02:00:00:00:00:2a,  Band: 2.4 GHz,  Channel: 7
            MldID : 255, LinkID: 15, BSSID: 02:00:00:00:00:2b,  Band: 5 GHz,  Channel: 36
    Band                   : 6 GHz
    Channel                : 69
    Network type           : Infrastructure
    Radio type             : 802.11be
    Authentication         : WPA3-Personal  (H2E)
    Receive rate (Mbps)    : 2882.4
    Transmit rate (Mbps)   : 2882.4
    Signal                 : 90%
    Rssi                   : -47
    Profile                : Home, 6G
"""
NETSH_WLAN_OLD = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Home
    BSSID                  : 02:00:00:00:00:2b
    Channel                : 40
    Receive rate (Mbps)    : 866.7
    Transmit rate (Mbps)   : 866.7
    Signal                 : 86%
"""
NETSH_WLAN_DOWN = """
    Name                   : Wi-Fi
    State                  : disconnected
    Radio status           : Hardware On
"""
IW_LINK = """Connected to 02:00:00:00:00:2b (on wlan0)
\tSSID: Home
\tfreq: 5200
\tRX: 1234 bytes (12 packets)
\tTX: 5678 bytes (34 packets)
\tsignal: -52 dBm
\trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
\ttx bitrate: 780.0 MBit/s VHT-MCS 8 80MHz short GI VHT-NSS 2
"""
ROUTE_PRINT = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.30     70
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25
          0.0.0.0          0.0.0.0         On-link         10.2.0.2      5
===========================================================================
Persistent Routes:
  None
"""

# Captured from Windows 11. The second adapter is up with no lease: it lists
# a gateway but no address of its own.
NETSH_ADDRESSES = """
Configuration for interface "Ethernet 2"
    DHCP enabled:                         Yes
    IP Address:                           192.168.1.20
    Subnet Prefix:                        192.168.1.0/24 (mask 255.255.255.0)
    Default Gateway:                      192.168.1.1
    Gateway Metric:                       0
    InterfaceMetric:                      25
"""
NETSH_ADDRESSES_NO_LEASE = """
Configuration for interface "Wi-Fi 2"
    DHCP enabled:                         Yes
    Default Gateway:                      192.168.1.1
    Gateway Metric:                       0
    InterfaceMetric:                      55
"""


class PingTests(unittest.TestCase):
    def test_parse_replies(self):
        self.assertEqual(netlog.parse_ping(WINDOWS_REPLY), 3)
        self.assertEqual(netlog.parse_ping(WINDOWS_SUB_MS), 0)
        self.assertEqual(netlog.parse_ping(WINDOWS_GERMAN), 4)
        self.assertEqual(netlog.parse_ping(LINUX_REPLY), 0.14)
        self.assertEqual(netlog.parse_ping(MACOS_REPLY), 12.35)

    def test_parse_losses(self):
        for text in (WINDOWS_TIMEOUT, WINDOWS_UNREACHABLE, LINUX_LOST, ""):
            self.assertIsNone(netlog.parse_ping(text))

    def test_commands(self):
        self.assertEqual(netlog.ping_cmd("h", 1.0, src_ip="10.0.0.2", system="Windows"),
                         ["ping", "-4", "-n", "1", "-w", "1000", "-S", "10.0.0.2", "h"])
        self.assertEqual(netlog.ping_cmd("h", 1.5, iface="eth0", system="Linux"),
                         ["ping", "-4", "-n", "-c", "1", "-W", "2", "-I", "eth0", "h"])
        self.assertEqual(netlog.ping_cmd("h", 0.5, src_ip="10.0.0.2", system="Linux")[-3:],
                         ["-I", "10.0.0.2", "h"])
        self.assertEqual(netlog.ping_cmd("h", 0.5, iface="en0", src_ip="10.0.0.2", system="Darwin"),
                         ["ping", "-n", "-c", "1", "-W", "500", "-b", "en0", "h"])
        self.assertEqual(netlog.ping_cmd("h", 1, system="Darwin")[-1], "h")

    def test_ping_once_maps_results(self):
        with mock.patch.object(netlog, "_run", return_value=(0, LINUX_REPLY)):
            self.assertEqual(netlog.ping_once("h"), 0.14)
        with mock.patch.object(netlog, "_run", return_value=(0, WINDOWS_UNREACHABLE)):
            self.assertEqual(netlog.ping_once("h"), "TIMEOUT")
        with mock.patch.object(netlog, "_run", return_value=(None, "")):
            self.assertEqual(netlog.ping_once("h"), "TIMEOUT")
        with mock.patch.object(netlog, "_run", return_value=(-1, "")):
            self.assertEqual(netlog.ping_once("h"), "ERR")

    def test_a_ping_that_was_never_sent_is_not_a_timeout(self):
        """A bad name, no route or a missing adapter is this machine's fault,
        so it must not be logged as the target failing to answer."""
        cases = [  # (system, exit code, output, expected)
            ("Linux", 2, LINUX_UNKNOWN_HOST, "ERR"),
            ("Linux", 2, LINUX_NO_ROUTE, "ERR"),
            ("Linux", 2, LINUX_NO_DEVICE, "ERR"),
            ("Linux", 1, LINUX_LOST, "TIMEOUT"),
            ("Windows", 1, WINDOWS_GENERAL_FAILURE, "ERR"),
            ("Windows", 1, WINDOWS_UNKNOWN_HOST, "ERR"),
            ("Windows", 1, WINDOWS_TIMEOUT, "TIMEOUT"),
            ("Windows", 0, WINDOWS_UNREACHABLE, "TIMEOUT"),
            ("Darwin", 68, "ping: cannot resolve nosuch.invalid: Unknown host\n", "ERR"),
            ("Darwin", 2, "", "TIMEOUT"),
        ]
        for system, rc, text, expected in cases:
            with mock.patch.object(netlog, "SYSTEM", system), \
                    mock.patch.object(netlog, "_run", return_value=(rc, text)):
                self.assertEqual(netlog.ping_once("h"), expected, (system, rc, text))
        # a reply is a reply, whatever the exit code
        with mock.patch.object(netlog, "SYSTEM", "Linux"), \
                mock.patch.object(netlog, "_run", return_value=(2, LINUX_REPLY)):
            self.assertEqual(netlog.ping_once("h"), 0.14)

    def test_source_without_address(self):
        sources = netlog.Sources([{"name": "wifi", "interface": "Wi-Fi"}])
        with mock.patch.object(netlog, "iface_ip", return_value=None), \
                mock.patch.object(netlog, "SYSTEM", "Windows"):
            sources.refresh(force=True)
            self.assertEqual(netlog._ping_probe("h", 1, {"name": "wifi", "interface": "Wi-Fi"}, sources), "NOIP")


class _FakeDns(threading.Thread):
    """A resolver on localhost that answers, refuses or stays silent."""

    def __init__(self, mode):
        super().__init__(daemon=True)
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.question = None

    def run(self):
        data, addr = self.sock.recvfrom(2048)
        self.question = data[12:]
        if self.mode == "silent":
            return
        flags, answers = (0x8180, 1) if self.mode == "ok" else (0x8183, 0)
        reply = data[:2] + struct.pack(">HHHHH", flags, 1, answers, 0, 0) + data[12:]
        if answers:
            reply += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([127, 0, 0, 1])
        self.sock.sendto(b"\x00\x00junk-from-another-query", addr)  # must be ignored
        self.sock.sendto(reply, addr)


class DnsTests(unittest.TestCase):
    def _ask(self, mode, timeout=1.0):
        server = _FakeDns(mode)
        server.start()
        try:
            return netlog.dns_once("127.0.0.1", "example.com", timeout, port=server.port), server
        finally:
            server.join(2)
            server.sock.close()

    def test_answer_is_timed(self):
        result, server = self._ask("ok")
        self.assertIsInstance(result, float)
        self.assertLess(result, 500)
        self.assertEqual(server.question, b"\x07example\x03com\x00\x00\x01\x00\x01")

    def test_error_answer(self):
        self.assertEqual(self._ask("nxdomain")[0], "FAIL")

    def test_no_answer(self):
        self.assertEqual(self._ask("silent", timeout=0.3)[0], "TIMEOUT")


class WifiTests(unittest.TestCase):
    def test_windows(self):
        w = netlog.parse_netsh_wlan(NETSH_WLAN)
        self.assertEqual(w, {"state": "connected", "ssid": "Home, 6G", "bssid": "02:00:00:00:00:2c",
                             "band": "6", "channel": "69", "rssi": "-47",
                             "rx_mbps": "2882.4", "tx_mbps": "2882.4"})

    def test_windows_older_build(self):
        w = netlog.parse_netsh_wlan(NETSH_WLAN_OLD)
        self.assertEqual((w["bssid"], w["band"], w["rssi"]), ("02:00:00:00:00:2b", "5", "-57"))

    def test_windows_disconnected(self):
        w = netlog.parse_netsh_wlan(NETSH_WLAN_DOWN)
        self.assertEqual(w["state"], "disconnected")
        self.assertEqual(w["ssid"], "")
        self.assertEqual(netlog.parse_netsh_wlan(""), {})

    def test_linux(self):
        w = netlog.parse_iw_link(IW_LINK)
        self.assertEqual(w, {"state": "connected", "bssid": "02:00:00:00:00:2b", "ssid": "Home",
                             "band": "5", "channel": 40, "rssi": "-52",
                             "rx_mbps": "866.7", "tx_mbps": "780.0"})
        self.assertEqual(netlog.parse_iw_link("Not connected.\n"), {"state": "disconnected"})

    def test_frequencies(self):
        self.assertEqual(netlog.freq_to_band_channel(2412), ("2.4", 1))
        self.assertEqual(netlog.freq_to_band_channel(2437), ("2.4", 6))
        self.assertEqual(netlog.freq_to_band_channel(5180), ("5", 36))
        self.assertEqual(netlog.freq_to_band_channel(5955), ("6", 1))
        self.assertEqual(netlog.freq_to_band_channel(6295), ("6", 69))

    def test_macos(self):
        doc = {"SPAirPortDataType": [{"spairport_airport_interfaces": [
            {"_name": "awdl0"},
            {"_name": "en0", "spairport_current_network_information": {
                "_name": "Home", "spairport_network_channel": "36 (5GHz, 80MHz)",
                "spairport_network_rate": 867, "spairport_signal_noise": "-52 dBm / -92 dBm"}}]}]}
        w = netlog.parse_system_profiler(json.dumps(doc))
        self.assertEqual((w["ssid"], w["channel"], w["band"], w["rssi"], w["tx_mbps"]),
                         ("Home", "36", "5", "-52", "867"))
        self.assertEqual(netlog.parse_system_profiler("not json"), {})

    def test_slow_wifi_lookup_never_blocks_a_round(self):
        release, calls = threading.Event(), []

        def slow():
            calls.append(1)
            release.wait(2)
            return {"state": "connected"}

        with mock.patch.object(netlog, "wifi_state", slow):
            poller = netlog.WifiPoller(min_interval=60)
            self.assertEqual(poller.get(), {})   # nothing known yet, and no waiting
            self.assertEqual(poller.get(), {})
            release.set()
            for _ in range(100):
                if poller.get():
                    break
                threading.Event().wait(0.01)
            self.assertEqual(poller.get(), {"state": "connected"})
            self.assertEqual(len(calls), 1)      # one lookup, not one per round
            self.assertEqual(netlog.WifiPoller(min_interval=0).get(), {"state": "connected"})

    def test_windows_interface_address(self):
        self.assertEqual(netlog.parse_netsh_addresses(NETSH_ADDRESSES), ["192.168.1.20"])
        self.assertEqual(netlog.parse_netsh_addresses(NETSH_ADDRESSES_NO_LEASE), [])
        self.assertEqual(netlog.parse_netsh_addresses("The filename, directory name, or volume label syntax is incorrect."), [])
        with mock.patch.object(netlog, "SYSTEM", "Windows"), \
                mock.patch.object(netlog, "_run", return_value=(0, NETSH_ADDRESSES_NO_LEASE)):
            self.assertIsNone(netlog.iface_ip("Wi-Fi 2"))
        with mock.patch.object(netlog, "SYSTEM", "Windows"), \
                mock.patch.object(netlog, "_run", return_value=(0, NETSH_ADDRESSES)):
            self.assertEqual(netlog.iface_ip("Ethernet 2"), "192.168.1.20")

    def test_windows_says_when_location_services_hide_the_link(self):
        # Wording as reported for Windows 11 24H2 with Location services off; not captured on a machine.
        notice = ("Network shell commands need location permission to access WLAN information. "
                  "Turn on Location services on the Location page in Privacy & security settings.\n")
        with mock.patch.object(netlog, "SYSTEM", "Windows"):
            with mock.patch.object(netlog, "_run", return_value=(1, notice)):
                self.assertIn("Location services", netlog.wifi_withheld())
            with mock.patch.object(netlog, "_run", return_value=(0, NETSH_WLAN)):
                self.assertIsNone(netlog.wifi_withheld())
            with mock.patch.object(netlog, "_run",
                                   return_value=(1, "There is no wireless interface on the system.\n")):
                self.assertIsNone(netlog.wifi_withheld())
        with mock.patch.object(netlog, "SYSTEM", "Linux"):
            self.assertIsNone(netlog.wifi_withheld())

    def test_route_print_picks_lowest_metric_gateway(self):
        self.assertEqual(netlog.parse_route_print(ROUTE_PRINT), "192.168.1.1")
        self.assertIsNone(netlog.parse_route_print(""))


class _SpeedHandler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        n = int(self.path.split("bytes=")[1]) if "bytes=" in self.path else 0
        type(self).seen.append(("GET", self.path, self.headers.get("Host"), self.client_address[0]))
        if "missing" in self.path:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        self.wfile.write(b"x" * n)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append(("POST", len(body), self.headers.get("Host"), self.client_address[0]))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class SpeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SpeedHandler)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _SpeedHandler.seen.clear()

    def test_download(self):
        rate = netlog.speed_down(self.base + "/__down?bytes=2000000", src_ip="127.0.0.1")
        self.assertGreater(rate, 1)
        method, path, host, client = _SpeedHandler.seen[0]
        self.assertEqual((method, path, client), ("GET", "/__down?bytes=2000000", "127.0.0.1"))
        self.assertEqual(host, self.base[len("http://"):])

    def test_upload_sends_every_byte(self):
        rate = netlog.speed_up(self.base + "/__up", 300000)
        self.assertGreater(rate, 1)
        self.assertEqual(_SpeedHandler.seen[0][:2], ("POST", 300000))

    def test_failures(self):
        self.assertEqual(netlog.speed_down(self.base + "/missing"), "FAIL")
        self.assertEqual(netlog.speed_down(self.base + "/__down?bytes=0"), "FAIL")
        self.assertEqual(netlog.speed_down("http://127.0.0.1:9/x", timeout=1), "FAIL")
        self.assertEqual(netlog.speed_up("http://127.0.0.1:9/x", 10, timeout=1), "FAIL")

    def test_round_names_columns_by_source(self):
        with mock.patch.object(netlog, "SYSTEM", "Windows"):  # where a source may be an address
            cfg = _config(source=["eth=127.0.0.1"], speed_every=600)
        cfg["speed"].update(down_url=self.base + "/__down?bytes=100000", up_url=self.base + "/__up",
                            up_bytes=50000)
        row = netlog.speed_round(cfg, netlog.Sources(cfg["sources"]))
        self.assertEqual(list(row), ["eth_down_mbps", "eth_up_mbps"])
        self.assertEqual(list(row), netlog.speed_columns(cfg))
        self.assertTrue(all(isinstance(v, float) for v in row.values()))


def _config(**flags):
    base = dict(config=None, target=None, source=None, dns=None, dns_query=None, interval=None,
                timeout=None, out=None, no_wifi=False, keep_awake=False, speed_every=None)
    base.update(flags)
    return netlog.build_config(argparse.Namespace(**base))


class ConfigTests(unittest.TestCase):
    def test_flags(self):
        with mock.patch.object(netlog, "SYSTEM", "Windows"):
            cfg = _config(target=["router=192.168.1.1", "net=1.1.1.1"],
                          source=["eth=Ethernet 2", "wifi=192.168.1.30"], dns=["router=192.168.1.1"],
                          interval=5, no_wifi=True)
        self.assertEqual(cfg["sources"], [{"name": "eth", "interface": "Ethernet 2"},
                                          {"name": "wifi", "ip": "192.168.1.30"}])
        self.assertEqual(netlog.ping_columns(cfg), ["eth_router_ms", "eth_net_ms", "wifi_router_ms",
                                                    "wifi_net_ms", "dns_router_ms"])
        self.assertEqual((cfg["interval"], cfg["wifi"], cfg["speed"]), (5, False, None))

    def test_file_then_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            with open(path, "w") as fh:
                json.dump({"interval": 10, "targets": [{"name": "a", "host": "10.0.0.1"}],
                           "speed": {"every": 300}}, fh)
            cfg = _config(config=path, target=["b=10.0.0.2"], interval=3)
        self.assertEqual(cfg["interval"], 3)
        self.assertEqual([t["name"] for t in cfg["targets"]], ["a", "b"])
        self.assertEqual(cfg["speed"]["every"], 300)
        self.assertEqual(cfg["speed"]["up_bytes"], netlog.SPEED_DEFAULTS["up_bytes"])

    def test_config_with_byte_order_mark(self):
        # Windows PowerShell 5's Set-Content -Encoding utf8 starts the file with a BOM.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            with open(path, "wb") as fh:
                fh.write(b"\xef\xbb\xbf" + json.dumps({"interval": 7}).encode("utf-8"))
            cfg = _config(config=path)
        self.assertEqual(cfg["interval"], 7)

    def test_example_config_is_valid(self):
        path = os.path.join(os.path.dirname(os.path.abspath(netlog.__file__)), "config.example.json")
        cfg = _config(config=path)
        self.assertTrue(cfg["targets"])
        # Copying the example must not switch on something that uses gigabytes a day.
        self.assertIsNone(cfg["speed"])

    def test_a_source_must_be_an_interface_name_outside_windows(self):
        """Only Windows chooses the adapter from the source address. On Linux
        an address-only source sent every ping out of the default adapter and
        reported a dead Wi-Fi link as healthy."""
        for system in ("Linux", "Darwin"):
            with mock.patch.object(netlog, "SYSTEM", system):
                with self.assertRaises(SystemExit) as caught:
                    _config(target=["r=10.0.0.1"], source=["wifi=192.168.1.30"])
                self.assertIn("interface name", str(caught.exception))
                cfg = _config(target=["r=10.0.0.1"], source=["wifi=wlan0"])
                self.assertEqual(cfg["sources"], [{"name": "wifi", "interface": "wlan0"}])
        with mock.patch.object(netlog, "SYSTEM", "Windows"):
            cfg = _config(target=["r=10.0.0.1"], source=["wifi=192.168.1.30"])
            self.assertEqual(cfg["sources"], [{"name": "wifi", "ip": "192.168.1.30"}])

    def test_linux_is_warned_about_two_adapters_on_one_network(self):
        # The note is worded "if ...": whether they share a network is not checked.
        both = [{"name": "eth", "interface": "eth0"}, {"name": "wifi", "interface": "wlan0"}]
        with mock.patch.object(netlog, "SYSTEM", "Linux"):
            with mock.patch.object(netlog, "_sysctl", return_value=0):
                self.assertIn("arp_ignore=1", netlog.arp_note(both))
                self.assertIsNone(netlog.arp_note(both[:1]))       # one adapter cannot be confused
            with mock.patch.object(netlog, "_sysctl", return_value=1):
                self.assertIsNone(netlog.arp_note(both))            # already set
            with mock.patch.object(netlog, "_sysctl", return_value=None):
                self.assertIsNone(netlog.arp_note(both))            # cannot tell, so say nothing
        with mock.patch.object(netlog, "SYSTEM", "Windows"), mock.patch.object(netlog, "_sysctl", return_value=0):
            self.assertIsNone(netlog.arp_note(both))

    def test_rejects_bad_input(self):
        for flags in (dict(target=["nohost"]), dict(target=["bad name=1.1.1.1"]),
                      dict(target=["a=1.1.1.1", "a=8.8.8.8"]), dict(interval=0),
                      dict(target=["x=1.1.1.1"], speed_every=5)):
            with self.assertRaises(SystemExit, msg=str(flags)):
                _config(**flags)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            for bad in ('{"targts": []}', '{"targets": null}', "not json", '{"speed": {"evry": 9}}'):
                with open(path, "w") as fh:
                    fh.write(bad)
                with self.assertRaises(SystemExit, msg=bad):
                    _config(config=path)

    def test_autofill(self):
        cfg = _config()
        with mock.patch.object(netlog, "default_gateway", return_value="192.168.1.1"):
            self.assertTrue(netlog.autofill(cfg))
        self.assertEqual(netlog.ping_columns(cfg), ["router_ms", "internet_ms", "dns_router_ms"])
        self.assertFalse(netlog.autofill(cfg))


class RunTests(unittest.TestCase):
    def test_rows_are_written_as_they_happen(self):
        replies = iter([1, 250, "TIMEOUT", 2, 3, 4] * 50)
        lock = threading.Lock()

        def fake_ping(host, timeout, src_ip=None, iface=None):
            with lock:
                return next(replies)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(target=["a=10.0.0.1"], interval=0.05, timeout=0.01, out=tmp, no_wifi=True)
            out = io.StringIO()
            with mock.patch.object(netlog, "ping_once", fake_ping), \
                    mock.patch.object(netlog, "default_source_ip", return_value="10.0.0.9"):
                paths = netlog.cmd_run(cfg, duration=0.3, verbose=True, out=out)
            self.assertEqual(len(paths), 1)
            with open(paths[0], newline="") as fh:
                rows = list(csv.DictReader(fh))
        self.assertGreaterEqual(len(rows), 4)
        self.assertEqual(list(rows[0]), ["timestamp", "a_ms", "default_src"])
        self.assertEqual([r["a_ms"] for r in rows[:4]], ["1", "250", "TIMEOUT", "2"])
        self.assertEqual(rows[0]["default_src"], "10.0.0.9")
        self.assertIn("a_ms=250", out.getvalue())

    def test_a_crashing_probe_does_not_stop_the_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(target=["a=10.0.0.1"], interval=0.05, out=tmp, no_wifi=True)
            with mock.patch.object(netlog, "ping_once", side_effect=RuntimeError("boom")):
                paths = netlog.cmd_run(cfg, duration=0.12, out=io.StringIO())
            with open(paths[0], newline="") as fh:
                self.assertEqual(next(csv.DictReader(fh))["a_ms"], "ERR")

    def test_a_fatal_error_is_recorded_before_the_logger_stops(self):
        """Unattended, the console is gone by the time anyone looks, so the
        reason has to reach events.log."""
        real_write, calls = netlog.CsvLog.write, []

        def failing(log, when, row):
            calls.append(1)
            if len(calls) > 2:
                raise OSError(28, "No space left on device")
            real_write(log, when, row)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(target=["a=10.0.0.1"], interval=0.02, timeout=0.01, out=tmp, no_wifi=True)
            with mock.patch.object(netlog, "ping_once", return_value=1), \
                    mock.patch.object(netlog.CsvLog, "write", failing), \
                    self.assertRaises(OSError):
                netlog.cmd_run(cfg, duration=5, out=io.StringIO())
            with open(os.path.join(tmp, "events.log")) as fh:
                text = fh.read()
        self.assertIn("logger stopped by an error after 2 rows: OSError: [Errno 28] No space left on device", text)

    def test_new_file_at_midnight(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = netlog.CsvLog(tmp, "ping", ["timestamp", "a_ms"])
            log.write(dt.datetime(2026, 1, 1, 23, 59, 59), {"a_ms": 1})
            log.write(dt.datetime(2026, 1, 2, 0, 0, 1), {"a_ms": 2})
            log.close()
            self.assertEqual(len(log.paths), 2)
            with open(log.paths[1]) as fh:
                self.assertEqual(fh.read().splitlines(), ["timestamp,a_ms", "2026-01-02 00:00:01,2"])


class EventTests(unittest.TestCase):
    T0 = dt.datetime(2026, 1, 1, 12, 0, 0)

    def _feed(self, values, slow_ms=100, extra=None):
        out = io.StringIO()
        events, history, last = netlog.Events(out=out), {}, {}
        for n, value in enumerate(values):
            row = dict(extra[n] if extra else {}, a_ms=value)
            netlog.watch_row(events, self.T0 + dt.timedelta(seconds=2 * n), row, ["a_ms"],
                             slow_ms, history, last)
        return out.getvalue().splitlines(), events

    def test_one_bad_reading_is_not_an_event(self):
        lines, _ = self._feed([1, "TIMEOUT", 1, 250, 1, 1])
        self.assertEqual(lines, [])

    def test_loss_starts_after_two_and_clears_after_five(self):
        lines, events = self._feed([1, "TIMEOUT", "TIMEOUT", "TIMEOUT", 1, 1, 1, 1, 1, 1])
        self.assertEqual(lines, [
            "2026-01-01 12:00:04  event detected - no reply, a_ms",
            "2026-01-01 12:00:16  cleared - no reply, a_ms (lasted about 4s)",  # 12:00:02 to 12:00:06
        ])
        self.assertEqual(events.active, {})

    def test_slow_event_reports_the_worst_reading(self):
        lines, _ = self._feed([150, 300, 900, 120] + [5] * 5)
        self.assertEqual(lines[0], "2026-01-01 12:00:02  event detected - slow, a_ms: 300 ms")
        self.assertEqual(lines[1], "2026-01-01 12:00:16  cleared - slow, a_ms (lasted about 6s, worst 900 ms)")

    def test_the_reading_that_began_an_event_counts_toward_it(self):
        """Two readings start an event, but the first of them is part of it
        and is often the worst. It used to be dropped: "worst 105 ms"."""
        lines, _ = self._feed([1200, 105, 1, 1, 1, 1, 1])
        self.assertEqual(lines[1], "2026-01-01 12:00:12  cleared - slow, a_ms (lasted about 2s, worst 1200 ms)")
        lines, _ = self._feed([1200, 1, 105, 110, 1, 1, 1, 1, 1])     # the lone 1200 is not part of the later event
        self.assertEqual(lines[1], "2026-01-01 12:00:16  cleared - slow, a_ms (lasted about 2s, worst 110 ms)")

    def test_an_error_reply_and_a_probe_that_never_ran_are_not_called_no_reply(self):
        lines, events = self._feed(["FAIL", "FAIL", 7, 7, 7, 7, 7])
        self.assertEqual([line.split("  ", 1)[1] for line in lines],
                         ["event detected - error reply, a_ms", "cleared - error reply, a_ms (lasted about 2s)"])
        lines, events = self._feed(["ERR", "ERR", "ERR", 7, 7, 7, 7, 7])
        self.assertEqual([line.split("  ", 1)[1] for line in lines],
                         ["event detected - probe could not run, a_ms",
                          "cleared - probe could not run, a_ms (lasted about 4s)"])
        self.assertEqual(events.active, {})

    def test_slow_event_stays_open_through_losses(self):
        lines, events = self._feed([150, 300] + ["TIMEOUT"] * 8)
        self.assertEqual([line.split("  ", 1)[1] for line in lines],
                         ["event detected - slow, a_ms: 300 ms", "event detected - no reply, a_ms"])
        self.assertEqual(sorted(events.active), ["a_ms.lost", "a_ms.slow"])

    def test_threshold_is_a_setting(self):
        lines, _ = self._feed([30, 30, 30], slow_ms=20)
        self.assertEqual(len(lines), 1)

    def test_scattered_bad_readings_are_reported_as_unsteady(self):
        lines, _ = self._feed(([1, 1, 1, 1, "TIMEOUT"] * 8) + [1] * 60)
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("event detected - unsteady, a_ms: 6 of the last 30 readings slow or lost", lines[0])
        self.assertIn("cleared - unsteady, a_ms", lines[1])

    def test_source_without_address_is_skipped(self):
        lines, _ = self._feed(["NOIP"] * 10)
        self.assertEqual(lines, [])

    def test_route_and_wifi_changes(self):
        link = {"wifi_state": "connected", "wifi_band": "5", "wifi_channel": 36}
        extra = [dict(link, default_src="192.168.1.5")] * 2 + \
                [dict(link, default_src="10.2.0.2", wifi_channel=149)] + \
                [{"wifi_state": "disconnected", "default_src": ""}]
        lines, _ = self._feed([1, 1, 1, 1], extra=extra)
        self.assertEqual([line.split("  ", 1)[1] for line in lines], [
            "default route source changed: 192.168.1.5 -> 10.2.0.2 (a VPN or adapter switching)",
            "wifi changed: 5 GHz channel 36 -> 5 GHz channel 149",
            "default route source changed: 10.2.0.2 -> none (a VPN or adapter switching)",
            "wifi changed: 5 GHz channel 149 -> disconnected",
        ])

    def test_run_writes_events_to_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(target=["a=10.0.0.1"], interval=0.02, timeout=0.01, out=tmp, no_wifi=True)
            with mock.patch.object(netlog, "ping_once", return_value="TIMEOUT"), \
                    mock.patch.object(netlog, "default_source_ip", return_value="10.0.0.9"):
                netlog.cmd_run(cfg, duration=0.2, out=io.StringIO())
            with open(os.path.join(tmp, "events.log")) as fh:
                text = fh.read()
            self.assertIn("logger started: a_ms every 0.02s", text)
            self.assertIn("event detected - no reply, a_ms", text)
            self.assertIn("logger stopped after", text)
            # the event file must not be mistaken for a log
            out = io.StringIO()
            netlog.summarize([tmp], out=out)
            self.assertIn("a_ms", out.getvalue())

    def test_low_speed_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(target=["a=10.0.0.1"], out=tmp, speed_every=600)
            cfg["speed"]["min_down_mbps"] = 50
            out, stop = io.StringIO(), threading.Event()
            events = netlog.Events(out=out)

            def one_round(*args, **kwargs):
                stop.set()
                return {"down_mbps": 4.2, "up_mbps": "FAIL"}

            with mock.patch.object(netlog, "speed_round", one_round):
                netlog._speed_loop(cfg, None, stop, threading.Event(), events)
            self.assertIn("low speed, down_mbps: 4.2 Mbps (floor 50)", out.getvalue())
            self.assertIn("speed check failed, up_mbps", out.getvalue())


def _write_log(folder, name, header, rows, bom=False):
    path = os.path.join(folder, name)
    with open(path, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return path


class SummaryTests(unittest.TestCase):
    def test_stats(self):
        st = netlog.column_stats([1.0, 2.0, 3.0, 150.0, math.inf, None])
        self.assertEqual((st["n"], st["lost"], st["slow"], st["median"], st["max"]), (5, 1, 1, 2.0, 150.0))
        self.assertAlmostEqual(st["bad_pct"], 40.0)
        self.assertEqual(netlog.percentile(list(range(1, 101)), 0.99), 99)
        self.assertEqual(netlog.column_stats([])["median"], None)

    def test_together(self):
        secs = [2.0 * i for i in range(100)]
        a = [False] * 100
        b = [False] * 100
        for i in (10, 40, 70):
            a[i] = True
            b[i + 1] = True
        b[90] = True
        share, base, occasions, shared = netlog.together(secs, a, b, 4.0)
        self.assertEqual(share, 1.0)
        self.assertAlmostEqual(base, 0.20)
        self.assertEqual((occasions, shared), (3, 3))
        self.assertIsNone(netlog.together(secs[:5], [False] * 5, [True] * 5, 2.0))

    def test_together_measures_seconds_not_rows(self):
        """Either side of a logging gap two rows are neighbours in the file
        and a minute apart in time. Exactly four seconds apart still counts."""
        secs = [0.0, 2.0, 4.0, 66.0, 68.0, 70.0, 74.0]
        a = [False, False, True, False, False, True, False]
        b = [False, False, False, True, False, False, True]
        share = netlog.together(secs, a, b, 4.0)[0]
        self.assertEqual(share, 0.5)    # 70 and 74 match; 4 and 66 do not
        self.assertEqual(netlog.near(secs, b, 4.0), [False, False, False, True, True, True, True])

    def test_together_ignores_rows_where_a_column_was_not_logged(self):
        """Older rows from before a target was added used to count as "fine",
        which shrank the comparison figure and made unrelated targets look linked."""
        secs = [2.0 * i for i in range(100)]
        b = [i % 10 == 4 for i in range(100)]
        a = [i % 20 == 4 or i % 20 == 17 for i in range(100)]
        alone = netlog.together(secs, a, b, 4.0)
        older = [-2.0 * i for i in range(900, 0, -1)]
        padded = netlog.together(older + secs, [None] * 900 + a, [None] * 900 + b, 4.0)
        self.assertEqual(padded, alone)
        self.assertAlmostEqual(alone[0], alone[1])   # half and half: no relationship either way

    def test_one_long_overlap_is_one_occasion(self):
        """The share counts readings, so one long outage can fill it. What
        says how often the two were seen together is the count of occasions."""
        secs = [2.0 * i for i in range(1000)]
        a = [500 <= i < 508 for i in range(1000)]
        b = [503 <= i < 512 for i in range(1000)]
        self.assertEqual(netlog.together(secs, a, b, 4.0, gap_s=10.0)[2:], (1, 1))
        for i in (100, 200, 300, 400):   # four more blips of a, on its own
            a[i] = True
        share, _, occasions, shared = netlog.together(secs, a, b, 4.0, gap_s=10.0)
        self.assertAlmostEqual(share, 7 / 12)          # still most of its bad readings
        self.assertEqual((occasions, shared), (5, 1))  # but only one time out of five

    def _log(self, tmp):
        start = dt.datetime(2026, 3, 1, 20, 0, 0)
        rows = []
        for i in range(600):
            t = start + dt.timedelta(seconds=2 * i)
            if 300 <= i < 330:
                continue  # the machine slept for a minute
            burst = 100 <= i < 120
            rows.append([t.strftime("%Y-%m-%d %H:%M:%S"), 1, 300 if burst else 4,
                         "TIMEOUT" if burst else 5, 9,
                         "10.2.0.2" if 400 <= i < 420 else "192.168.1.20", "5", 40 if i < 500 else 44])
        return _write_log(tmp, "ping_x.csv", ["timestamp", "eth_router_ms", "wifi_router_ms", "wifi_cam_ms",
                                              "dns_router_ms", "default_src", "wifi_band", "wifi_channel"], rows)

    def test_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._log(tmp)
            out = io.StringIO()
            stats = netlog.summarize([tmp], out=out)
        text = out.getvalue()
        self.assertEqual(stats["eth_router_ms"]["bad_pct"], 0)
        self.assertEqual((stats["wifi_router_ms"]["slow"], stats["wifi_cam_ms"]["lost"]), (20, 20))
        self.assertEqual(stats["wifi_cam_ms"]["median"], 5)
        self.assertIn("logging gaps (machine asleep or logger not running): 1", text)
        self.assertIn("(62s)", text)
        self.assertIn("when wifi_router_ms is bad, wifi_cam_ms is too 100% of the time", text)
        self.assertNotIn("when eth_router_ms", text)
        self.assertIn("default route source address (a VPN or adapter switching): 2 changes", text)
        self.assertIn("192.168.1.20 -> 10.2.0.2", text)
        self.assertIn("Wi-Fi band, channel or access point: 1 change\n", text)
        timeline = [l for l in text.splitlines() if l.startswith("wifi_cam_ms") and "X" in l][0]
        self.assertEqual(timeline.count("X"), 4)  # 20 lost rows at 6 rows per character
        self.assertIn("wifi_router_ms", text.split("by 1-minute block")[1])

    def test_a_probe_that_never_ran_is_not_counted_as_loss(self):
        """NOIP and ERR mean nothing was measured. Counted as lost, they made
        an adapter without an address look like a dead target and tied
        unrelated columns together. A resolver's error answer is a failed
        lookup, and is said to be one."""
        with tempfile.TemporaryDirectory() as tmp:
            rows = []
            for i in range(100):
                off = 30 <= i < 35
                rows.append(["2026-03-01 20:%02d:%02d" % divmod(2 * i, 60), "NOIP" if off else 1,
                             "ERR" if off else 4, "FAIL" if off else 7])
            _write_log(tmp, "ping_x.csv", ["timestamp", "wifi_router_ms", "wifi_camera_ms", "dns_router_ms"], rows)
            out = io.StringIO()
            stats = netlog.summarize([tmp], out=out)
        text = out.getvalue()
        self.assertEqual((stats["wifi_router_ms"]["n"], stats["wifi_router_ms"]["lost"]), (95, 0))
        self.assertEqual(stats["wifi_camera_ms"]["bad_pct"], 0)
        self.assertEqual(stats["dns_router_ms"]["lost"], 5)
        self.assertIn("not probed, so left out of the figures above:", text)
        self.assertRegex(text, r"wifi_router_ms +5 rounds NOIP")
        self.assertRegex(text, r"wifi_camera_ms +5 rounds ERR")
        self.assertIn("error replies, counted as lost above:", text)
        self.assertRegex(text, r"dns_router_ms +5 rounds FAIL")
        self.assertIn("no two columns go bad together", text)
        timeline = [l for l in text.splitlines() if l.startswith("wifi_router_ms") and "....-" in l][0]
        self.assertEqual(timeline.count("-"), 5)   # still visible, just not as loss

    def test_bad_readings_during_a_speed_check_are_pointed_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "ping_x.csv", ["timestamp", "router_ms", "internet_ms", "speed_active"],
                       [["2026-03-01 20:00:%02d" % (2 * i), 1, 350 if 10 <= i < 16 else 20, int(10 <= i < 16)]
                        for i in range(30)])
            out = io.StringIO()
            netlog.summarize([tmp], out=out)
        self.assertIn("while a speed check was running", out.getvalue())
        self.assertRegex(out.getvalue(), r"internet_ms +6 of its 6")
        self.assertNotRegex(out.getvalue(), r"router_ms +0 of")

    def test_a_single_overlap_is_called_a_possible_coincidence(self):
        """Two unrelated devices that each blip once a day and happen to
        overlap used to read as "88% of the time (0% expected by chance)"."""
        start = dt.datetime(2026, 3, 1)
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "ping_x.csv", ["timestamp", "tv_ms", "printer_ms"],
                       [[(start + dt.timedelta(seconds=2 * i)).strftime("%Y-%m-%d %H:%M:%S"),
                         "TIMEOUT" if 2000 <= i < 2008 else 4, "TIMEOUT" if 2003 <= i < 2012 else 6]
                        for i in range(4000)])
            out = io.StringIO()
            netlog.summarize([tmp], out=out)
        self.assertIn("1 of 1 separate occasion, which could be coincidence", out.getvalue())
        self.assertNotIn("expected by chance", out.getvalue())

    def test_last_means_the_same_window_for_both_logs(self):
        """--last counted back from each log's own final row, so a speed log
        that ended two days earlier was shown beside the newest latency rows."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "ping_x.csv", ["timestamp", "a_ms"],
                       [["2026-03-03 10:%02d:00" % i, 5] for i in range(40)])
            _write_log(tmp, "speed_x.csv", ["timestamp", "down_mbps", "up_mbps"],
                       [["2026-03-01 10:%02d:00" % i, 300, 40] for i in range(40)])
            out = io.StringIO()
            netlog.summarize([tmp], last="30m", out=out)
        self.assertIn("latency  2026-03-03 10:09:00", out.getvalue())
        self.assertNotIn("speed checks", out.getvalue())

    def test_time_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._log(tmp)
            pick = lambda **kw: netlog.summarize([tmp], out=io.StringIO(), **kw)["wifi_cam_ms"]
            self.assertEqual(pick(since="20:03", until="20:04")["lost"], 20)
            self.assertEqual(pick(since="2026-03-01 20:10")["lost"], 0)
            self.assertEqual(pick(last="5m")["n"], 151)
            out = io.StringIO()
            self.assertEqual(netlog.summarize([tmp], since="23:00", out=out), {})
            with self.assertRaises(SystemExit):
                netlog.summarize([tmp], last="soon", out=io.StringIO())

    def test_reads_csv_from_other_tools(self):
        """No _ms suffix, a UTF-8 byte-order mark, extra non-latency columns."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "cam.csv", ["timestamp", "router", "cam", "note"],
                       [["2026-03-01 10:00:0%d" % i, 1, "TIMEOUT" if i == 3 else 7, "x"] for i in range(6)],
                       bom=True)
            stats = netlog.summarize([os.path.join(tmp, "*.csv")], out=io.StringIO())
        self.assertEqual(sorted(stats), ["cam", "router"])
        self.assertEqual(stats["cam"]["lost"], 1)

    def test_speed_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "speed_x.csv", ["timestamp", "eth_down_mbps", "eth_up_mbps"],
                       [["2026-03-01 10:%02d:00" % i, 300 if i != 4 else 3, 40 if i != 5 else "FAIL000"]
                        for i in range(8)])
            out = io.StringIO()
            netlog.summarize([tmp], out=out)
        text = out.getvalue()
        self.assertIn("speed checks", text)
        self.assertIn("low: 03-01 10:04  3 Mbps", text)
        self.assertRegex(text, r"eth_up_mbps\s+7\s+40\s+40\s+40\s+1")


class CliTests(unittest.TestCase):
    def test_summary_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_log(tmp, "ping_x.csv", ["timestamp", "a_ms"],
                       [["2026-03-01 10:00:0%d" % i, i] for i in range(5)])
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(netlog.main(["summary", tmp, "--only", "a_"]), 0)
            self.assertIn("a_ms", out.getvalue())

    def test_summary_of_a_missing_file_is_a_plain_error(self):
        with self.assertRaises(SystemExit) as caught:
            netlog.main(["summary", os.path.join(tempfile.gettempdir(), "netlog-no-such-file.csv")])
        self.assertIn("cannot read the logs", str(caught.exception))

    def test_no_command_prints_help(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(netlog.main([]), 2)
        self.assertIn("summary", out.getvalue())


if __name__ == "__main__":
    unittest.main()
