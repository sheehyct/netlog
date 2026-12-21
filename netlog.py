#!/usr/bin/env python3
"""netlog: log latency, DNS, Wi-Fi link state and throughput to CSV.

It probes several targets at once, optionally out of several network
adapters, so that when something feels slow the log shows which segment
went bad. Standard library only, Python 3.8+, IPv4.

    python netlog.py check            one round, printed
    python netlog.py run              log until Ctrl+C
    python netlog.py summary logs     read the logs back
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import functools
import glob
import http.client
import json
import math
import os
import platform
import random
import re
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

__version__ = "0.2.0"

SYSTEM = platform.system()  # "Windows", "Linux" or "Darwin"
# Non-numeric cell values. The two groups must stay apart: only the first says
# anything about the target.
LOST = ("TIMEOUT", "FAIL")  # the probe ran and got no usable answer
NOT_RUN = ("NOIP", "ERR")   # the probe never ran, so nothing was measured
SLOW_MS = 100.0
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_AGENT = "netlog/" + __version__
WIFI_FIELDS = ("state", "ssid", "bssid", "band", "channel", "rssi", "rx_mbps", "tx_mbps")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DEFAULTS = {
    "interval": 2.0,
    "timeout": 1.0,
    "slow_ms": SLOW_MS,
    "out_dir": "logs",
    "targets": [],
    "sources": [],
    "dns": [],
    "dns_query": "example.com",
    "wifi": True,
    "speed": None,
    "keep_awake": False,
}
SPEED_DEFAULTS = {
    "every": 600,
    "down_url": "https://speed.cloudflare.com/__down?bytes=10000000",
    "up_url": "https://speed.cloudflare.com/__up",
    "up_bytes": 4000000,
    "max_seconds": 15,
    "min_down_mbps": None,
    "min_up_mbps": None,
}


# ---------------------------------------------------------------- system

def _run(cmd, timeout):
    """Run a command. Returns (returncode, stdout).

    (None, "") on timeout and (-1, "") if it could not be started.
    """
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=timeout,
                           creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return None, ""
    except OSError:
        return -1, ""
    return p.returncode, p.stdout.decode(errors="replace")


def default_gateway():
    """IPv4 address of the default gateway, or None."""
    if SYSTEM == "Windows":
        _, out = _run(["route", "print", "-4", "0.0.0.0"], 5)
        return parse_route_print(out)
    if SYSTEM == "Darwin":
        _, out = _run(["route", "-n", "get", "default"], 5)
        m = re.search(r"gateway:\s*((?:\d{1,3}\.){3}\d{1,3})", out)
    else:
        _, out = _run(["ip", "-4", "route", "show", "default"], 5)
        m = re.search(r"default via ((?:\d{1,3}\.){3}\d{1,3})", out)
    return m.group(1) if m else None


def parse_route_print(text):
    """Lowest-metric default gateway from Windows `route print -4 0.0.0.0`."""
    best = None
    pat = r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+((?:\d{1,3}\.){3}\d{1,3})\s+\S+\s+(\d+)\s*$"
    for m in re.finditer(pat, text, re.M):
        if best is None or int(m.group(2)) < best[0]:
            best = (int(m.group(2)), m.group(1))
    return best[1] if best else None


def default_source_ip():
    """Local address the OS would use to reach the internet right now.

    Logged every round because a VPN coming up changes it, and a VPN change
    looks exactly like an outage to probes bound to the physical adapters.
    No packet is sent.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 53))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def iface_ip(name):
    """Current IPv4 address of a named interface, or None."""
    if SYSTEM == "Windows":
        _, out = _run(["netsh", "interface", "ipv4", "show", "addresses", name], 5)
        found = parse_netsh_addresses(out)
    elif SYSTEM == "Darwin":
        _, out = _run(["ipconfig", "getifaddr", name], 5)
        found = IPV4_RE.findall(out)
    else:
        _, out = _run(["ip", "-4", "-o", "addr", "show", "dev", name], 5)
        found = re.findall(r"inet ((?:\d{1,3}\.){3}\d{1,3})", out)
    # 169.254.x.x means the adapter is up but has no lease: treat as no address.
    return next((ip for ip in found if not ip.startswith("169.254.")), None)


def parse_netsh_addresses(text):
    """IPv4 addresses from Windows `netsh interface ipv4 show addresses NAME`.

    An adapter with no lease still lists its default gateway, so only the
    line directly above each "a.b.c.d/nn" subnet line is taken. That also
    keeps this independent of the display language.
    """
    lines, found = text.splitlines(), []
    for i in range(1, len(lines)):
        if re.search(r"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", lines[i]):
            found += IPV4_RE.findall(lines[i - 1])
    return found


def keep_awake():
    """Ask the OS not to idle-sleep while this process runs.

    Closing a laptop lid still puts it to sleep.
    """
    if SYSTEM == "Windows":
        import ctypes
        fn = ctypes.windll.kernel32.SetThreadExecutionState
        fn.argtypes, fn.restype = [ctypes.c_uint], ctypes.c_uint
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        return "on" if fn(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) else "request refused"
    if SYSTEM == "Darwin" and shutil.which("caffeinate"):
        subprocess.Popen(["caffeinate", "-i", "-w", str(os.getpid())])
        return "on"
    return "not supported on this OS"


class Sources:
    """Looks up the address of each named source adapter.

    Interface names are re-resolved every `ttl` seconds because DHCP leases
    change and adapters come and go.
    """

    def __init__(self, sources, ttl=30.0):
        self._sources, self._ttl = sources, ttl
        self._ips, self._at = {}, None

    def refresh(self, force=False):
        now = time.monotonic()
        if not force and self._at is not None and now - self._at < self._ttl:
            return
        self._at = now
        for s in self._sources:
            if s.get("interface"):
                self._ips[s["name"]] = iface_ip(s["interface"])

    def ip(self, source):
        return self._ips.get(source["name"]) or source.get("ip")


# ---------------------------------------------------------------- probes

def ping_cmd(host, timeout, src_ip=None, iface=None, system=None):
    """Command line for a single ping on this OS."""
    system = system or SYSTEM
    ms = max(1, int(round(timeout * 1000)))
    if system == "Windows":
        cmd = ["ping", "-4", "-n", "1", "-w", str(ms)]
        if src_ip:
            cmd += ["-S", src_ip]
    elif system == "Darwin":
        cmd = ["ping", "-n", "-c", "1", "-W", str(ms)]
        if iface:
            cmd += ["-b", iface]
        elif src_ip:
            cmd += ["-S", src_ip]
    else:
        cmd = ["ping", "-4", "-n", "-c", "1", "-W", str(max(1, math.ceil(timeout)))]
        if iface or src_ip:
            cmd += ["-I", iface or src_ip]
    return cmd + [host]


_REPLY_RE = re.compile(r"([=<])\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)


def parse_ping(output):
    """Round-trip time in ms from ping output, or None if there was no reply.

    Reply lines are found by "TTL" plus a value in ms, which holds on
    Windows, Linux and macOS and does not depend on the display language.
    Windows prints "<1ms" for anything under a millisecond: logged as 0.
    """
    for line in output.splitlines():
        if "ttl" not in line.lower():
            continue
        m = _REPLY_RE.search(line)
        if m:
            if m.group(1) == "<":
                return 0
            v = float(m.group(2).replace(",", "."))
            return int(v) if v == int(v) else round(v, 2)
    return None


_NOT_SENT_RE = re.compile(r"general failure|transmit failed|could not find host", re.I)


def ping_not_sent(rc, output, system=None):
    """True when ping gave up before waiting for the target: a name that does
    not resolve, no route, an adapter that is not there. That is a fault on
    this machine and must not be logged as the target failing to answer.

    Linux and macOS say so in the exit code. Windows exits 1 either way, so
    there it is read from the (English) text.
    """
    system = system or SYSTEM
    if system == "Windows":
        return bool(_NOT_SENT_RE.search(output))
    if system == "Darwin":
        return rc not in (None, 0, 2)
    return rc == 2


def ping_once(host, timeout=1.0, src_ip=None, iface=None):
    rc, out = _run(ping_cmd(host, timeout, src_ip, iface), timeout + 2)
    if rc == -1:
        return "ERR"
    v = parse_ping(out)
    if v is None:
        return "ERR" if ping_not_sent(rc, out) else "TIMEOUT"
    return v


def _ping_probe(host, timeout, source, sources):
    if source is None:
        return ping_once(host, timeout)
    ip, iface = sources.ip(source), source.get("interface")
    if not ip and (SYSTEM == "Windows" or not iface):
        return "NOIP"
    return ping_once(host, timeout, src_ip=ip, iface=iface)


def dns_query_packet(name, qid):
    """A minimal recursive A-record query."""
    labels = name.strip(".").split(".")
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in labels) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


def dns_once(server, name="example.com", timeout=1.0, port=53):
    """Time one lookup against a specific resolver, bypassing the OS cache.

    Returns ms, "FAIL" for an error answer or empty answer, "TIMEOUT" or "ERR".
    """
    pkt = dns_query_packet(name, random.randrange(65536))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(pkt, (server, port))
        while True:
            data, _ = s.recvfrom(2048)
            if len(data) >= 12 and data[:2] == pkt[:2]:
                break
        ms = (time.perf_counter() - t0) * 1000
        flags, _, answers = struct.unpack(">HHH", data[2:8])
        return round(ms, 1) if (flags & 0x000F) == 0 and answers > 0 else "FAIL"
    except socket.timeout:
        return "TIMEOUT"
    except OSError:
        return "ERR"
    finally:
        s.close()


# ---------------------------------------------------------------- wi-fi

def freq_to_band_channel(mhz):
    if 2412 <= mhz <= 2472:
        return "2.4", (mhz - 2407) // 5
    if mhz == 2484:
        return "2.4", 14
    if 5000 <= mhz < 5925:
        return "5", (mhz - 5000) // 5
    if 5925 <= mhz <= 7125:
        return "6", (mhz - 5950) // 5
    return "", ""


def parse_netsh_wlan(text):
    """Parse `netsh wlan show interfaces` (English-language Windows)."""
    blocks, cur = [], None
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip(), val.strip()
        if key == "Name":
            cur = {}
            blocks.append(cur)
        if cur is not None:
            cur.setdefault(key, val)
    b = next((x for x in blocks if x.get("State") == "connected"), blocks[0] if blocks else None)
    if not b:
        return {}
    rssi = b.get("Rssi", "")
    pct = b.get("Signal", "").rstrip("% ")
    if not rssi and pct.isdigit():
        rssi = str(int(pct) // 2 - 100)  # older builds only report a percentage
    band = b.get("Band", "").replace("GHz", "").strip()
    channel = b.get("Channel", "")
    if not band and channel.isdigit():
        band = "2.4" if int(channel) <= 14 else "5"
    return {"state": b.get("State", ""), "ssid": b.get("SSID", ""),
            "bssid": b.get("AP BSSID") or b.get("BSSID", ""), "band": band,
            "channel": channel, "rssi": rssi,
            "rx_mbps": b.get("Receive rate (Mbps)", ""),
            "tx_mbps": b.get("Transmit rate (Mbps)", "")}


def parse_iw_link(text):
    """Parse Linux `iw dev <iface> link`."""
    m = re.search(r"Connected to ([0-9A-Fa-f:]{17})", text)
    if not m:
        return {"state": "disconnected"}
    out = {"state": "connected", "bssid": m.group(1)}

    def grab(pattern):
        hit = re.search(pattern, text, re.M)
        return hit.group(1).strip() if hit else ""

    out["ssid"] = grab(r"^\s*SSID: (.*)$")
    freq = grab(r"^\s*freq: (\d+)")
    if freq:
        out["band"], out["channel"] = freq_to_band_channel(int(freq))
    out["rssi"] = grab(r"^\s*signal: (-?\d+)")
    out["rx_mbps"] = grab(r"^\s*rx bitrate: ([\d.]+)")
    out["tx_mbps"] = grab(r"^\s*tx bitrate: ([\d.]+)")
    return out


def parse_system_profiler(text):
    """Parse macOS `system_profiler SPAirPortDataType -json`.

    Written from the documented output shape and not yet run on a Mac.
    Recent macOS hides the SSID unless the terminal has Location access.
    """
    try:
        ifaces = json.loads(text)["SPAirPortDataType"][0]["spairport_airport_interfaces"]
    except (ValueError, KeyError, IndexError, TypeError):
        return {}
    for i in ifaces:
        cur = i.get("spairport_current_network_information")
        if not cur:
            continue
        chan = str(cur.get("spairport_network_channel", ""))
        num = re.match(r"\s*(\d+)", chan)
        band = re.search(r"(\d(?:\.\d)?)\s*GHz", chan)
        rssi = re.match(r"\s*(-?\d+)", str(cur.get("spairport_signal_noise", "")))
        return {"state": "connected", "ssid": str(cur.get("_name", "")),
                "channel": num.group(1) if num else "",
                "band": band.group(1) if band else "",
                "rssi": rssi.group(1) if rssi else "",
                "tx_mbps": str(cur.get("spairport_network_rate", ""))}
    return {"state": "disconnected"}


def _iw_path():
    return shutil.which("iw") or next(
        (p for p in ("/usr/sbin/iw", "/sbin/iw") if os.path.exists(p)), None)


def wifi_state():
    """Current Wi-Fi link as a dict of WIFI_FIELDS (missing keys mean unknown)."""
    if SYSTEM == "Windows":
        _, out = _run(["netsh", "wlan", "show", "interfaces"], 5)
        return parse_netsh_wlan(out)
    if SYSTEM == "Darwin":
        _, out = _run(["system_profiler", "SPAirPortDataType", "-json"], 20)
        return parse_system_profiler(out)
    iw = _iw_path()
    if not iw:
        return {}
    _, out = _run([iw, "dev"], 5)
    m = re.search(r"Interface (\S+)", out)
    if not m:
        return {}
    _, out = _run([iw, "dev", m.group(1), "link"], 5)
    return parse_iw_link(out)


def wifi_withheld():
    """A sentence to print when Windows is keeping the Wi-Fi details back, else None.

    From Windows 11 24H2 on, `netsh wlan` answers with a notice about location
    permission instead of the link details until Location services are on.
    The Wi-Fi columns stay blank in that case and nothing else says why.
    """
    if SYSTEM != "Windows":
        return None
    _, out = _run(["netsh", "wlan", "show", "interfaces"], 5)
    if "location" in out.lower() and not parse_netsh_wlan(out):
        return ("Windows is holding the Wi-Fi details back until Location services are on "
                "(Settings > Privacy & security > Location, including desktop apps)")
    return None


def _sysctl(name):
    try:
        with open("/proc/sys/" + name) as fh:
            return int(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def arp_note(sources):
    """A warning for Linux machines probing out of two adapters, else None.

    By default Linux answers ARP for any of its addresses on every adapter.
    A device on the network can then learn the wrong adapter for an address
    and send its replies there, where the probe tied to the other adapter
    never sees them. That source shows loss that did not happen.
    """
    names = [s["interface"] for s in sources if s.get("interface")]
    if SYSTEM != "Linux" or len(names) < 2:
        return None
    everywhere = _sysctl("net/ipv4/conf/all/arp_ignore")
    if everywhere is None:
        return None
    if all(max(everywhere, _sysctl("net/ipv4/conf/%s/arp_ignore" % n) or 0) >= 1 for n in names):
        return None
    return ("note: if these adapters are on the same network, Linux answers ARP for either address on both, "
            "and a source can then show loss that is not real. To stop that:\n"
            "      sudo sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2")


class WifiPoller:
    """Supplies wifi_state() to the logging loop.

    Where the OS command is quick it is run every round. Where it is slow
    (macOS) it is refreshed in the background and the last answer reused, so
    it never delays a round.
    """

    def __init__(self, min_interval=None):
        self.min_interval = (15.0 if SYSTEM == "Darwin" else 0.0) if min_interval is None else min_interval
        self._lock, self._busy = threading.Lock(), False
        self._at, self._val = None, {}

    def get(self):
        if self.min_interval <= 0:
            return wifi_state()
        with self._lock:
            stale = self._at is None or time.monotonic() - self._at >= self.min_interval
            if stale and not self._busy:
                self._busy = True
                threading.Thread(target=self._refresh, daemon=True).start()
            return self._val

    def _refresh(self):
        val = {}
        try:
            val = wifi_state()
        finally:
            with self._lock:
                self._val, self._at, self._busy = val, time.monotonic(), False


# ---------------------------------------------------------------- speed

def bind_socket(sock, src_ip=None, iface=None):
    """Tie a socket to one adapter.

    Windows sends from the adapter that owns the source address. Linux and
    macOS route by destination, so they also need the interface name.
    """
    try:
        if iface and SYSTEM == "Linux":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
        elif iface and SYSTEM == "Darwin":
            sock.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(iface))  # IP_BOUND_IF
    except OSError:
        pass  # needs root on Linux kernels before 5.7; fall back to the address
    if src_ip:
        sock.bind((src_ip, 0))


def _connect(url, timeout, src_ip=None, iface=None):
    """Open a connection and return (connection, host header, request path)."""
    u = urllib.parse.urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    addr = socket.getaddrinfo(u.hostname, port, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        bind_socket(sock, src_ip, iface)
        sock.connect(addr)
        if u.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
    except BaseException:
        sock.close()
        raise
    conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
    conn.sock = sock
    return conn, u.netloc, (u.path or "/") + ("?" + u.query if u.query else "")


def _mbps(nbytes, seconds):
    return round(nbytes * 8 / max(seconds, 1e-6) / 1e6, 1)


def speed_down(url, max_seconds=15, src_ip=None, iface=None, timeout=10):
    """Download rate in Mbps, timed after the connection is established."""
    try:
        conn, host, path = _connect(url, timeout, src_ip, iface)
    except (OSError, ssl.SSLError):
        return "FAIL"
    try:
        t0 = time.perf_counter()
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", USER_AGENT)
        conn.endheaders()
        resp = conn.getresponse()
        if resp.status != 200:
            return "FAIL"
        got = 0
        while time.perf_counter() - t0 < max_seconds:
            chunk = resp.read(65536)
            if not chunk:
                break
            got += len(chunk)
        return _mbps(got, time.perf_counter() - t0) if got else "FAIL"
    except (OSError, http.client.HTTPException):
        return "FAIL"
    finally:
        conn.close()


def speed_up(url, nbytes, max_seconds=15, src_ip=None, iface=None, timeout=10):
    """Upload rate in Mbps, timed until the server acknowledges the body."""
    try:
        conn, host, path = _connect(url, timeout, src_ip, iface)
    except (OSError, ssl.SSLError):
        return "FAIL"
    try:
        block = os.urandom(65536)
        t0 = time.perf_counter()
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(nbytes))
        conn.endheaders()
        sent = 0
        while sent < nbytes and time.perf_counter() - t0 < max_seconds:
            chunk = block[:min(len(block), nbytes - sent)]
            conn.send(chunk)
            sent += len(chunk)
        if sent == nbytes:
            resp = conn.getresponse()
            resp.read()
            if resp.status != 200:
                return "FAIL"
        return _mbps(sent, time.perf_counter() - t0)
    except (OSError, http.client.HTTPException):
        return "FAIL"
    finally:
        conn.close()


def speed_round(cfg, sources, stop=None):
    """One download and one upload per source, one source at a time."""
    sp, row = cfg["speed"], {}
    for n, s in enumerate(cfg["sources"] or [None]):
        if n and stop is not None and stop.wait(3):
            break
        prefix = s["name"] + "_" if s else ""
        ip, iface = (sources.ip(s), s.get("interface")) if s else (None, None)
        if s and not ip and (SYSTEM == "Windows" or not iface):
            row[prefix + "down_mbps"] = row[prefix + "up_mbps"] = "NOIP"
            continue
        row[prefix + "down_mbps"] = speed_down(sp["down_url"], sp["max_seconds"], ip, iface)
        row[prefix + "up_mbps"] = speed_up(sp["up_url"], sp["up_bytes"], sp["max_seconds"], ip, iface)
    return row


def speed_columns(cfg):
    cols = []
    for s in cfg["sources"] or [None]:
        prefix = s["name"] + "_" if s else ""
        cols += [prefix + "down_mbps", prefix + "up_mbps"]
    return cols


def _speed_loop(cfg, sources, stop, active, events=None):
    log = CsvLog(cfg["out_dir"], "speed", ["timestamp"] + speed_columns(cfg))
    try:
        while not stop.is_set():
            when, t0 = dt.datetime.now(), time.monotonic()
            active.set()
            try:
                row = speed_round(cfg, sources, stop)
            finally:
                active.clear()
            log.write(when, row)
            for col, value in row.items():
                floor = cfg["speed"]["min_down_mbps" if col.endswith("down_mbps") else "min_up_mbps"]
                if events is None:
                    continue
                if value == "FAIL":
                    events.say(dt.datetime.now(), "speed check failed, " + col)
                elif floor is not None and isinstance(value, (int, float)) and value < floor:
                    events.say(dt.datetime.now(), "low speed, %s: %s Mbps (floor %g)" % (col, value, floor))
            stop.wait(max(1.0, cfg["speed"]["every"] - (time.monotonic() - t0)))
    finally:
        log.close()


# ---------------------------------------------------------------- config

def _pair(text, flag):
    name, sep, value = text.partition("=")
    if not sep or not name.strip() or not value.strip():
        raise SystemExit("--%s expects NAME=VALUE, got %r" % (flag, text))
    return name.strip(), value.strip()


def build_config(args):
    """Defaults, then the config file, then command-line flags.

    Flags replace single values and add to the target, source and dns lists.
    """
    cfg = json.loads(json.dumps(DEFAULTS))
    path = getattr(args, "config", None)
    if path:
        try:
            # utf-8-sig also reads a file that starts with a byte-order mark,
            # which Windows PowerShell 5 writes with Set-Content -Encoding utf8.
            with open(path, encoding="utf-8-sig") as fh:
                user = json.load(fh)
        except (OSError, ValueError) as exc:
            raise SystemExit("cannot read config %s: %s" % (path, exc))
        if not isinstance(user, dict):
            raise SystemExit("config %s must be a JSON object" % path)
        unknown = sorted(set(user) - set(DEFAULTS))
        if unknown:
            raise SystemExit("unknown config keys: " + ", ".join(unknown))
        cfg.update(user)
    for key, attr in (("interval", "interval"), ("timeout", "timeout"), ("slow_ms", "slow_ms"),
                      ("out_dir", "out"), ("dns_query", "dns_query")):
        if getattr(args, attr, None) is not None:
            cfg[key] = getattr(args, attr)
    for text in getattr(args, "target", None) or []:
        name, host = _pair(text, "target")
        cfg["targets"].append({"name": name, "host": host})
    for text in getattr(args, "source", None) or []:
        name, value = _pair(text, "source")
        key = "ip" if IPV4_RE.fullmatch(value) else "interface"
        cfg["sources"].append({"name": name, key: value})
    for text in getattr(args, "dns", None) or []:
        name, server = _pair(text, "dns")
        cfg["dns"].append({"name": name, "server": server})
    if getattr(args, "no_wifi", False):
        cfg["wifi"] = False
    if getattr(args, "keep_awake", False):
        cfg["keep_awake"] = True
    if getattr(args, "speed_every", None) is not None:
        cfg["speed"] = dict(cfg["speed"] or {}, every=args.speed_every)
    if cfg["speed"] is True:
        cfg["speed"] = {}
    if cfg["speed"] is not None:
        if not isinstance(cfg["speed"], dict):
            raise SystemExit("speed must be an object, true or null")
        unknown = sorted(set(cfg["speed"]) - set(SPEED_DEFAULTS))
        if unknown:
            raise SystemExit("unknown speed keys: " + ", ".join(unknown))
        cfg["speed"] = dict(SPEED_DEFAULTS, **cfg["speed"])
    validate(cfg)
    return cfg


def validate(cfg):
    for key in ("interval", "timeout", "slow_ms"):
        if not isinstance(cfg[key], (int, float)) or cfg[key] <= 0:
            raise SystemExit("%s must be a positive number" % key)
    for kind in ("targets", "sources", "dns"):
        if not isinstance(cfg[kind], list):
            raise SystemExit("%s must be a list" % kind)
    for kind, need in (("targets", "host"), ("dns", "server")):
        for item in cfg[kind]:
            if not isinstance(item, dict) or not item.get("name") or not item.get(need):
                raise SystemExit("each entry in %s needs a name and a %s" % (kind, need))
    for item in cfg["sources"]:
        if not isinstance(item, dict) or not item.get("name") or not (item.get("ip") or item.get("interface")):
            raise SystemExit("each source needs a name and an ip or an interface")
        if SYSTEM != "Windows" and not item.get("interface"):
            # Only Windows picks the adapter from the source address. Elsewhere the
            # packet leaves by the default route whatever address it carries, and
            # the column would describe the wrong adapter.
            raise SystemExit("source %s is given as an address. On Linux and macOS use the interface name "
                             "(eth0, wlan0, en0 ...): an address there does not choose the adapter" % item["name"])
    for kind in ("targets", "sources", "dns"):
        for item in cfg[kind]:
            if not NAME_RE.match(str(item["name"])):
                raise SystemExit("bad name %r in %s: use letters, digits, - and _" % (item["name"], kind))
    cols = ping_columns(cfg)
    dupes = sorted({c for c in cols if cols.count(c) > 1})
    if dupes:
        raise SystemExit("these names produce the same column twice: " + ", ".join(dupes))
    if cfg["speed"] and cfg["speed"]["every"] < 30:
        raise SystemExit("speed tests must be at least 30 seconds apart")
    for key in ("min_down_mbps", "min_up_mbps"):
        floor = (cfg["speed"] or {}).get(key)
        if floor is not None and (not isinstance(floor, (int, float)) or floor <= 0):
            raise SystemExit("speed.%s must be a positive number or null" % key)


def autofill(cfg):
    """With no targets given, watch the default gateway and one internet host."""
    if cfg["targets"]:
        return False
    gw = default_gateway()
    if gw:
        cfg["targets"].append({"name": "router", "host": gw})
        if not cfg["dns"]:
            cfg["dns"].append({"name": "router", "server": gw})
    cfg["targets"].append({"name": "internet", "host": "1.1.1.1"})
    return True


def ping_columns(cfg):
    cols = []
    for s in cfg["sources"] or [None]:
        for t in cfg["targets"]:
            cols.append((s["name"] + "_" if s else "") + t["name"] + "_ms")
    return cols + ["dns_%s_ms" % d["name"] for d in cfg["dns"]]


def build_probes(cfg, sources):
    """List of (column name, zero-argument callable)."""
    probes, cols = [], iter(ping_columns(cfg))
    for s in cfg["sources"] or [None]:
        for t in cfg["targets"]:
            probes.append((next(cols), functools.partial(
                _ping_probe, t["host"], cfg["timeout"], s, sources)))
    for d in cfg["dns"]:
        probes.append((next(cols), functools.partial(
            dns_once, d["server"], d.get("query") or cfg["dns_query"], cfg["timeout"])))
    return probes


# ---------------------------------------------------------------- events

class Events:
    """Writes a line when trouble starts and another when it clears.

    A condition must hold for `start_after` readings in a row to count and be
    absent for `clear_after` readings to clear, so one slow ping is not an
    event. Lines go to the console and to events.log.
    """

    def __init__(self, path=None, out=None, start_after=2, clear_after=5):
        self.path, self.out = path, out
        self.start_after, self.clear_after = start_after, clear_after
        self.active = {}
        self._run, self._good, self._lock = {}, {}, threading.Lock()

    def say(self, when, text):
        line = "%s  %s" % (when.strftime("%Y-%m-%d %H:%M:%S"), text)
        with self._lock:
            if self.path:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            if self.out is not None:
                print(line, file=self.out, flush=True)

    def check(self, when, key, label, is_bad, value=None, unit="", clear_after=None):
        if is_bad:
            self._good[key] = 0
            number = value if isinstance(value, (int, float)) else 0
            cur = self.active.get(key)
            if cur:
                cur["last"], cur["peak"] = when, max(cur["peak"], number)
                return
            # The readings that lead up to an event belong to it: the first
            # one is often the worst, and it is when the trouble began.
            run = self._run.setdefault(key, {"start": when, "peak": number, "n": 0})
            run["n"], run["peak"] = run["n"] + 1, max(run["peak"], number)
            if run["n"] >= self.start_after:
                del self._run[key]
                self.active[key] = {"start": run["start"], "last": when, "peak": run["peak"], "label": label}
                self.say(when, "event detected - %s%s" % (
                    label, "" if value is None else ": %s%s" % (value, unit)))
            return
        self._run.pop(key, None)
        cur = self.active.get(key)
        if not cur:
            return
        self._good[key] = self._good.get(key, 0) + 1
        if self._good[key] >= (clear_after or self.clear_after):
            worst = ", worst %s%s" % (_fmt(cur["peak"]), unit) if cur["peak"] else ""
            self.say(when, "cleared - %s (lasted about %s%s)" % (  # the words it was reported under
                cur["label"], _span((cur["last"] - cur["start"]).total_seconds()), worst))
            del self.active[key]


def watch_row(events, when, row, columns, slow_ms, history, last):
    """Feed one logged row to the event rules."""
    for col in columns:
        value = row.get(col)
        if value == "NOIP":
            continue  # reported once per source by the caller, not once per column
        events.check(when, col + ".err", "probe could not run, " + col, value == "ERR")
        if value == "ERR":
            continue  # nothing was measured, so it is neither a reply nor a loss
        lost = value in LOST
        slow = isinstance(value, (int, float)) and value > slow_ms
        # FAIL is a resolver that answered with an error, which is not silence.
        events.check(when, col + ".lost", ("error reply, " if value == "FAIL" else "no reply, ") + col, lost)
        if not lost:  # a lost reading says nothing about whether replies are still slow
            events.check(when, col + ".slow", "slow, " + col, slow, value if slow else None, " ms")
        # Scattered bad readings never make two in a row, so count them over
        # a window. Readings inside an event above are already reported.
        recent = history.setdefault(col, collections.deque(maxlen=30))
        if col + ".lost" in events.active or col + ".slow" in events.active:
            recent.clear()
            continue
        recent.append(lost or slow)
        events.check(when, col + ".unsteady", "unsteady, " + col,
                     len(recent) == 30 and sum(recent) >= 6,
                     "%d of the last 30 readings slow or lost" % sum(recent), clear_after=15)
    src = row.get("default_src", "")
    if last.get("src") not in (None, src):
        events.say(when, "default route source changed: %s -> %s (a VPN or adapter switching)" % (
            last["src"] or "none", src or "none"))
    last["src"] = src
    state = row.get("wifi_state", "")
    if state:
        band, channel = row.get("wifi_band", ""), row.get("wifi_channel", "")
        link = state if state != "connected" else " ".join(part for part in (
            "%s GHz" % band if band else "", "channel %s" % channel if channel else "",
            str(row.get("wifi_bssid", ""))) if part) or state
        if last.get("wifi") not in (None, link):
            events.say(when, "wifi changed: %s -> %s" % (last["wifi"], link))
        last["wifi"] = link


# ---------------------------------------------------------------- logging

class CsvLog:
    """Append-only CSV. New file at each start and at local midnight; every
    row is flushed so nothing is lost if the machine dies and the file can
    be read while it is being written."""

    def __init__(self, out_dir, prefix, header):
        self.out_dir, self.prefix, self.header = out_dir, prefix, list(header)
        self.paths, self._fh, self._writer, self._day = [], None, None, None

    def write(self, when, row):
        if self._fh is None or when.date() != self._day:
            self.close()
            os.makedirs(self.out_dir, exist_ok=True)
            path = os.path.join(self.out_dir, "%s_%s.csv" % (self.prefix, when.strftime("%Y%m%d_%H%M%S")))
            self._fh = open(path, "a", newline="", encoding="utf-8")
            self._writer, self._day = csv.writer(self._fh), when.date()
            self._writer.writerow(self.header)
            self.paths.append(path)
        self._writer.writerow([when.strftime("%Y-%m-%d %H:%M:%S")] +
                              [row.get(c, "") for c in self.header[1:]])
        self._fh.flush()

    def close(self):
        if self._fh is not None:
            fh, self._fh = self._fh, None
            try:
                fh.close()
            except OSError:
                pass  # a full disk fails here too; the write that failed first is the one to report


def run_round(pool, probes, timeout):
    futures = [(col, pool.submit(fn)) for col, fn in probes]
    row = {}
    for col, fut in futures:
        try:
            row[col] = fut.result(timeout=timeout + 5)
        except Exception:
            row[col] = "ERR"
    return row


def cmd_run(cfg, duration=None, verbose=False, stop=None, out=None):
    """Log until stopped. Returns the list of CSV files written."""
    out = out or sys.stdout
    stop = stop or threading.Event()
    sources = Sources(cfg["sources"])
    sources.refresh(force=True)  # before the clock starts: the lookup is slow on Windows
    probes = build_probes(cfg, sources)
    header = ["timestamp"] + [c for c, _ in probes] + ["default_src"]
    if cfg["speed"]:
        header.append("speed_active")
    wifi = WifiPoller() if cfg["wifi"] else None
    if wifi:
        header += ["wifi_" + f for f in WIFI_FIELDS]
    log = CsvLog(cfg["out_dir"], "ping", header)
    events = Events(os.path.join(cfg["out_dir"], "events.log"), out)
    history, last = {}, {}
    speed_active = threading.Event()
    if cfg["speed"]:
        threading.Thread(target=_speed_loop, args=(cfg, sources, stop, speed_active, events),
                         daemon=True).start()
    if cfg["keep_awake"]:
        print("keep awake: " + keep_awake(), file=out, flush=True)
    if cfg["interval"] < cfg["timeout"] + 0.5:
        print("note: interval is close to the timeout, so a lost probe will delay the next round",
              file=out, flush=True)
    withheld = wifi_withheld() if wifi else None
    if withheld:
        print("note: the Wi-Fi columns will be blank. " + withheld, file=out, flush=True)
    note = arp_note(cfg["sources"])
    if note:
        print(note, file=out, flush=True)
    events.say(dt.datetime.now(), "logger started: %s every %gs to %s (Ctrl+C to stop)" % (
        ", ".join(c for c, _ in probes), cfg["interval"], os.path.abspath(cfg["out_dir"])))

    pool = cf.ThreadPoolExecutor(max_workers=len(probes) + 2)
    deadline = time.monotonic() + duration if duration else None
    next_tick = beat = time.monotonic()
    rows = 0
    try:
        while not stop.is_set():
            sources.refresh()
            when = dt.datetime.now()
            testing = speed_active.is_set()
            wifi_future = pool.submit(wifi.get) if wifi else None
            row = run_round(pool, probes, cfg["timeout"])
            row["default_src"] = default_source_ip()
            if cfg["speed"]:
                row["speed_active"] = int(testing or speed_active.is_set())
            if wifi_future is not None:
                try:
                    state = wifi_future.result(timeout=10)
                except Exception:
                    state = {}
                for f in WIFI_FIELDS:
                    row["wifi_" + f] = state.get(f, "")
            log.write(when, row)
            rows += 1
            for s in cfg["sources"]:
                events.check(when, "source." + s["name"], "no address on source " + s["name"],
                             not sources.ip(s))
            watch_row(events, when, row, [c for c, _ in probes], cfg["slow_ms"], history, last)
            if verbose:
                print(when.strftime("%H:%M:%S  ") + "  ".join(
                    "%s=%s" % (c, row[c]) for c, _ in probes), file=out, flush=True)
            elif time.monotonic() - beat >= 300:
                print("%s  running, %d rows, %d open events" % (
                    when.strftime("%Y-%m-%d %H:%M:%S"), rows, len(events.active)), file=out, flush=True)
                beat = time.monotonic()
            if deadline is not None and time.monotonic() >= deadline:
                break
            next_tick += cfg["interval"]
            delay = next_tick - time.monotonic()
            if delay <= 0:
                next_tick = time.monotonic()  # fell behind (slow round or resume from sleep)
            else:
                stop.wait(delay)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        # Unattended, the console may be gone by the time anyone looks, so the
        # reason has to be in events.log.
        try:
            events.say(dt.datetime.now(), "logger stopped by an error after %d rows: %s: %s" % (
                rows, type(exc).__name__, exc))
        except Exception:
            pass
        raise
    finally:
        stop.set()
        pool.shutdown(wait=False)
        log.close()
    events.say(dt.datetime.now(), "logger stopped after %d rows: %s" % (
        rows, ", ".join(log.paths) or "nothing written"))
    return log.paths


def cmd_check(cfg, out=None):
    """One round, printed. Use it to confirm the setup before a long run."""
    out = out or sys.stdout
    sources = Sources(cfg["sources"])
    sources.refresh(force=True)
    print("%s, Python %s" % (platform.platform(), platform.python_version()), file=out)
    print("default route: gateway %s, source %s" % (
        default_gateway() or "not found", default_source_ip() or "none"), file=out)
    for s in cfg["sources"]:
        print("source %-10s %s%s" % (s["name"], sources.ip(s) or "no address",
              " (%s)" % s["interface"] if s.get("interface") else ""), file=out)
    note = arp_note(cfg["sources"])
    if note:
        print(note, file=out)
    probes = build_probes(cfg, sources)
    with cf.ThreadPoolExecutor(max_workers=len(probes) + 1) as pool:
        row = run_round(pool, probes, cfg["timeout"])
    width = max(len(c) for c in list(row) + (speed_columns(cfg) if cfg["speed"] else []))
    for col, value in row.items():
        print("%-*s  %s" % (width, col, value), file=out)
    if cfg["wifi"]:
        state = wifi_state()
        print("wifi: " + (", ".join("%s=%s" % (f, state[f]) for f in WIFI_FIELDS if state.get(f))
                          or wifi_withheld() or "no information on this system"), file=out)
    if cfg["speed"]:
        for col, value in speed_round(cfg, sources).items():
            print("%-*s  %s" % (width, col, value), file=out)
    return row


# ---------------------------------------------------------------- summary

def _parse_time(text):
    try:
        return dt.datetime.strptime(str(text).strip().replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _cell(value):
    """float for a reading, inf for a lost probe, None for anything that is
    not a measurement: blank, text, or a probe that never ran (NOIP, ERR)."""
    if value is None:
        return None
    value = value.strip()
    if value.startswith(LOST):
        return math.inf
    try:
        return float(value)
    except ValueError:
        return None


def _marker(value, markers):
    return (value or "").strip().startswith(markers)


def read_logs(paths):
    """Load CSV files (paths, folders or globs). Returns (ping rows, speed rows)."""
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(glob.glob(os.path.join(p, "*.csv")))
        else:
            files += sorted(glob.glob(p)) or [p]
    ping, speed = [], []
    for path in files:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            names = reader.fieldnames or []
            is_speed = any(n.endswith(("down_mbps", "up_mbps")) for n in names)
            for r in reader:
                r["_t"] = _parse_time(r.get("timestamp", ""))
                if r["_t"] is not None:
                    (speed if is_speed else ping).append(r)
    ping.sort(key=lambda r: r["_t"])
    speed.sort(key=lambda r: r["_t"])
    return ping, speed


_NOT_LATENCY = {"timestamp", "_t", "default_src", "speed_active"}


def latency_columns(rows):
    """Columns holding latency. Files written by netlog end them in _ms; for
    any other CSV, take every column that holds only numbers and loss markers."""
    names = []
    for r in rows:
        for k in r:
            if k is not None and k not in names:
                names.append(k)
    named = [n for n in names if n.endswith("_ms")]
    if named:
        return named
    found = []
    for n in names:
        if n in _NOT_LATENCY or n.startswith("wifi_"):
            continue
        cells = [r.get(n) for r in rows if (r.get(n) or "").strip()]
        if cells and all(_cell(c) is not None or _marker(c, NOT_RUN) for c in cells):
            found.append(n)
    return found


def percentile(ordered, p):
    """Nearest-rank percentile of an already sorted list."""
    if not ordered:
        return None
    return ordered[max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))]


def column_stats(values, slow_ms=SLOW_MS):
    """values: floats, inf for lost, None for missing."""
    nums = sorted(v for v in values if v is not None and v != math.inf)
    lost = sum(1 for v in values if v == math.inf)
    n = len(nums) + lost
    slow = sum(1 for v in nums if v > slow_ms)
    return {"n": n, "lost": lost, "slow": slow,
            "bad_pct": 100.0 * (slow + lost) / n if n else 0.0,
            "median": percentile(nums, 0.5), "p95": percentile(nums, 0.95),
            "p99": percentile(nums, 0.99), "max": nums[-1] if nums else None}


def near(secs, flags, window_s):
    """For every row, whether a flagged row lies within window_s seconds of it.

    secs must be ascending. This works on time and not on row counts, so two
    rows either side of a logging gap are not mistaken for neighbours.
    """
    marks = [t for t, f in zip(secs, flags) if f]
    out, lo = [], 0
    for t in secs:
        while lo < len(marks) and marks[lo] < t - window_s:
            lo += 1
        out.append(lo < len(marks) and marks[lo] <= t + window_s)
    return out


def together(secs, bad_a, bad_b, window_s=4.0, gap_s=10.0):
    """When a is bad, how often b is bad within window_s seconds, against how
    often that is true of any reading.

    secs is each row's time in seconds, ascending. bad_a and bad_b hold True,
    False, or None where that column was not measured. Rows where either was
    not measured count toward neither figure: otherwise older logs that never
    had one of the columns would make the second figure look small and the
    pair look related.

    Returns (share, baseline, occasions, shared) or None if a was never bad
    alongside a reading of b. occasions is how many separate times a went bad
    (bad readings more than gap_s apart), and shared is how many of those had
    b bad as well. The share counts readings, so one long outage can fill it
    on its own; the occasions say how many independent times it was seen.
    """
    close = near(secs, bad_b, window_s)
    rows = hits = base = bad = occasions = shared = 0
    last, counted = None, False
    for t, a, b, c in zip(secs, bad_a, bad_b, close):
        if a is None or b is None:
            continue
        rows += 1
        base += c
        if a:
            bad += 1
            hits += c
            if last is None or t - last > gap_s:
                occasions += 1
                counted = False
            if c and not counted:
                shared += 1
                counted = True
            last = t
    if not bad:
        return None
    return hits / bad, base / rows, occasions, shared


def _fmt(v):
    if v is None:
        return "-"
    if v >= 10 or v == int(v):
        return "%.0f" % v
    return "%.2f" % v if v < 1 else "%.1f" % v


def _span(seconds):
    seconds = int(round(seconds))
    if seconds < 120:
        return "%ds" % seconds
    if seconds < 7200:
        return "%dm%02ds" % divmod(seconds, 60)
    return "%dh%02dm" % divmod(seconds // 60, 60)


def _pick_bucket(span_seconds):
    for minutes in (1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440):
        if span_seconds / (minutes * 60) <= 24:
            return minutes
    return 1440


def _window(rows, since, until, last, end=None):
    """Rows inside the requested time window. `end` is the newest time across
    everything loaded, so that "--last 30m" means the same half hour for the
    latency log and the speed log."""
    if not rows:
        return rows
    end = end or rows[-1]["_t"]

    def at(text):
        if re.fullmatch(r"\d{1,2}:\d{2}(:\d{2})?", text):
            text = "%s %s" % (end.strftime("%Y-%m-%d"), text)
        if len(text) == 16:
            text += ":00"
        when = _parse_time(text)
        if when is None:
            raise SystemExit("cannot read time %r (use 'YYYY-MM-DD HH:MM' or 'HH:MM')" % text)
        return when

    if last:
        m = re.fullmatch(r"(\d+(?:\.\d+)?)([mhd])", last)
        if not m:
            raise SystemExit("--last expects a number and m, h or d, like 30m or 2h")
        since_t = end - dt.timedelta(seconds=float(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)])
    else:
        since_t = at(since) if since else None
    until_t = at(until) if until else None
    return [r for r in rows if (since_t is None or r["_t"] >= since_t)
            and (until_t is None or r["_t"] <= until_t)]


def summarize(paths, since=None, until=None, last=None, slow_ms=SLOW_MS, bucket=None,
              window_s=4.0, only=None, out=None):
    """Print what the logs show. Returns the per-column stats."""
    out = out or sys.stdout

    def say(text=""):
        print(text, file=out)

    ping, speed = read_logs(paths)
    newest = max((rows[-1]["_t"] for rows in (ping, speed) if rows), default=None)
    ping, speed = _window(ping, since, until, last, newest), _window(speed, since, until, last, newest)
    if not ping and not speed:
        say("no rows in that selection")
        return {}
    stats = {}
    if ping:
        cols = latency_columns(ping)
        if only:
            cols = [c for c in cols if any(o in c for o in only)]
        cells = {c: [r.get(c) for r in ping] for c in cols}
        series = {c: [_cell(v) for v in cells[c]] for c in cols}
        times = [r["_t"] for r in ping]
        steps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        step = statistics.median(steps) if steps else 0.0
        say("latency  %s to %s  (%d rows, one every %gs)" % (
            times[0].strftime("%Y-%m-%d %H:%M:%S"), times[-1].strftime("%Y-%m-%d %H:%M:%S"),
            len(ping), step))
        width = max([len(c) for c in cols] + [6])
        say("%-*s %8s %7s %7s %7s %7s %9s %7s %7s" % (
            width, "column", "samples", "median", "p95", "p99", "max",
            "over %g" % slow_ms, "lost", "bad %"))
        for c in cols:
            st = stats[c] = column_stats(series[c], slow_ms)
            say("%-*s %8d %7s %7s %7s %7s %9d %7d %7.2f" % (
                width, c, st["n"], _fmt(st["median"]), _fmt(st["p95"]), _fmt(st["p99"]),
                _fmt(st["max"]), st["slow"], st["lost"], st["bad_pct"]))

        # Rounds where the probe never ran measured nothing about the target.
        # They stay out of the figures above, but they are evidence about the
        # logging machine, so they are listed rather than dropped.
        for title, markers in (
                ("not probed, so left out of the figures above:",
                 (("NOIP", "the source adapter had no address"), ("ERR", "the probe could not run"))),
                ("error replies, counted as lost above:",
                 (("FAIL", "the resolver answered, but with an error"),))):
            lines = []
            for c in cols:
                for marker, meaning in markers:
                    count = sum(1 for v in cells[c] if _marker(v, marker))
                    if count:
                        lines.append("  %-*s %d round%s %s (%s)" % (
                            width, c, count, "" if count == 1 else "s", marker, meaning))
            if lines:
                say()
                say(title)
                for line in lines:
                    say(line)

        # The logger itself stopping (sleep, reboot, closed window) is not a network fault.
        limit = max(10.0, 5 * step)
        gaps = [(times[i], times[i + 1]) for i, s in enumerate(steps) if s > limit]
        if gaps:
            say()
            say("logging gaps (machine asleep or logger not running): %d" % len(gaps))
            for a, b in gaps[:10]:
                say("  %s to %s  (%s)" % (a.strftime("%m-%d %H:%M:%S"), b.strftime("%m-%d %H:%M:%S"),
                                          _span((b - a).total_seconds())))

        # True, False, or None where nothing was measured.
        bad = {c: [None if v is None else v == math.inf or v > slow_ms for v in series[c]] for c in cols}
        count_bad = {c: sum(1 for x in bad[c] if x) for c in cols}
        marks = {c: [("-" if _marker(raw, NOT_RUN) else "") if v is None
                     else "X" if v == math.inf else "!" if v > slow_ms else "."
                     for raw, v in zip(cells[c], series[c])] for c in cols}

        # A speed check loads the line on purpose, so slow readings during one
        # may be the check itself. Counted, not explained.
        busy = [(r.get("speed_active") or "").strip() == "1" for r in ping]
        during = [(c, sum(1 for b, x in zip(busy, bad[c]) if b and x)) for c in cols]
        if any(n for _, n in during):
            say()
            say("slow or lost while a speed check was running (the check loads the line itself):")
            for c, n in during:
                if n:
                    say("  %-*s %d of its %d" % (width, c, n, count_bad[c]))

        if cols:
            say()
            per = max(1, math.ceil(len(ping) / 100))
            say("timeline, %s per character (. ok  ! over %g ms  X lost  - not probed, worst shown)" % (
                _span(per * step) if step else "1 row", slow_ms))
            for c in cols:
                line = ""
                for i in range(0, len(ping), per):
                    chunk = marks[c][i:i + per]
                    line += next((m for m in "X!-." if m in chunk), " ")
                say("%-*s %s" % (width, c, line))
            say("%-*s %s%s" % (width, "", times[0].strftime("%H:%M"),
                               times[-1].strftime("%H:%M").rjust(max(6, math.ceil(len(ping) / per) - 5))))

        minutes = bucket if bucket and bucket > 0 else _pick_bucket((times[-1] - times[0]).total_seconds())
        groups = {}
        for i, t in enumerate(times):
            key = t.replace(second=0, microsecond=0) - dt.timedelta(
                minutes=(t.hour * 60 + t.minute) % minutes)
            groups.setdefault(key, []).append(i)
        if len(groups) > 1 and cols:
            say()
            say("by %d-minute block: median ms / bad %%" % minutes)
            cell = max(12, min(22, max(len(c) for c in cols)))
            say("%-12s" % "start" + "".join(" %*s" % (cell, c[-cell:]) for c in cols))
            for key in sorted(groups):
                line = "%-12s" % key.strftime("%m-%d %H:%M")
                for c in cols:
                    st = column_stats([series[c][i] for i in groups[key]], slow_ms)
                    text = "%s / %.1f" % (_fmt(st["median"]), st["bad_pct"]) if st["n"] else "-"
                    line += " %*s" % (cell, text)
                say(line)

        secs = [(t - times[0]).total_seconds() for t in times]
        pairs = []
        for a in cols:
            if count_bad[a] < 5:
                continue
            for b in cols:
                if a == b or count_bad[b] < 5:
                    continue
                res = together(secs, bad[a], bad[b], window_s, limit)
                if res and res[0] - res[1] >= 0.15 and res[0] >= 1.5 * res[1]:
                    # Pairs seen on several separate occasions first: one overlap proves little.
                    pairs.append((res[3] >= 3, res[0] / max(res[1], 1e-9), a, b, res))
        if len(cols) > 1:
            say()
            if pairs:
                say("go bad together (within %gs of each other):" % window_s)
                for _, _, a, b, (share, base, occasions, shared) in sorted(pairs, reverse=True)[:12]:
                    say("  when %s is bad, %s is too %.0f%% of the time (%s at any moment; %d of %d separate "
                        "occasion%s%s)" % (
                            a, b, 100 * share, "under 1%" if base < 0.005 else "%.0f%%" % (100 * base),
                            shared, occasions, "" if occasions == 1 else "s",
                            "" if shared >= 3 else ", which could be coincidence"))
            else:
                say("no two columns go bad together more often than chance")

        def changes(label, *keys):
            seen, prev = [], None
            for r in ping:
                cur = tuple((r.get(k) or "").strip() for k in keys)
                if not any(cur):
                    continue
                if prev is not None and cur != prev:
                    seen.append((r["_t"], prev, cur))
                prev = cur
            if seen:
                say()
                say("%s: %d change%s" % (label, len(seen), "" if len(seen) == 1 else "s"))
                for when, old, new in seen[:10]:
                    say("  %s  %s -> %s" % (when.strftime("%m-%d %H:%M:%S"),
                                            " ".join(old).strip() or "none", " ".join(new).strip() or "none"))

        changes("default route source address (a VPN or adapter switching)", "default_src")
        changes("Wi-Fi band, channel or access point", "wifi_band", "wifi_channel", "wifi_bssid")
        changes("Wi-Fi connection state", "wifi_state")

    if speed:
        cols = [c for c in speed[0] if c and c.endswith("_mbps")]
        say()
        say("speed checks  %s to %s  (%d rows)" % (
            speed[0]["_t"].strftime("%Y-%m-%d %H:%M"), speed[-1]["_t"].strftime("%Y-%m-%d %H:%M"), len(speed)))
        width = max([len(c) for c in cols] + [6])
        say("%-*s %8s %8s %8s %8s %7s" % (width, "column", "samples", "median", "min", "max", "failed"))
        for c in cols:
            vals = [_cell(r.get(c)) for r in speed]
            nums = sorted(v for v in vals if v is not None and v != math.inf)
            med = percentile(nums, 0.5)
            say("%-*s %8d %8s %8s %8s %7d" % (
                width, c, len(nums), _fmt(med), _fmt(nums[0] if nums else None),
                _fmt(nums[-1] if nums else None), sum(1 for v in vals if v == math.inf)))
            low = [(r["_t"], v) for r, v in zip(speed, vals)
                   if v is not None and v != math.inf and med and v < 0.25 * med]
            for when, v in low[:10]:
                say("  low: %s  %s Mbps" % (when.strftime("%m-%d %H:%M"), _fmt(v)))
    return stats


# ---------------------------------------------------------------- cli

def _probe_flags(p):
    p.add_argument("-c", "--config", help="JSON config file (see config.example.json)")
    p.add_argument("-t", "--target", action="append", metavar="NAME=HOST",
                   help="host to ping; repeat for more (default: gateway and 1.1.1.1)")
    p.add_argument("-s", "--source", action="append", metavar="NAME=ADAPTER",
                   help="send every ping out of this adapter too; an interface name "
                        "(on Windows its IPv4 address also works)")
    p.add_argument("--dns", action="append", metavar="NAME=SERVER", help="resolver to time lookups against")
    p.add_argument("--dns-query", help="name to look up (default example.com)")
    p.add_argument("--timeout", type=float, help="seconds to wait for a reply (default 1)")
    p.add_argument("--no-wifi", action="store_true", help="do not record Wi-Fi link state")
    p.add_argument("--speed-every", type=int, metavar="SECONDS",
                   help="also run a small download and upload this often (uses data)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netlog", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version="netlog " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    run = sub.add_parser("run", help="log to CSV until stopped")
    _probe_flags(run)
    run.add_argument("-i", "--interval", type=float, help="seconds between rounds (default 2)")
    run.add_argument("-o", "--out", help="folder for the CSV files (default logs)")
    run.add_argument("--slow-ms", type=float, help="report a reply as slow above this (default 100)")
    run.add_argument("--duration", type=float, metavar="SECONDS", help="stop after this long")
    run.add_argument("--keep-awake", action="store_true", help="ask the OS not to idle-sleep")
    run.add_argument("-v", "--verbose", action="store_true", help="print every round")
    check = sub.add_parser("check", help="run one round and print it")
    _probe_flags(check)
    summ = sub.add_parser("summary", help="read logs back")
    summ.add_argument("paths", nargs="+", help="CSV files, folders or globs")
    summ.add_argument("--last", help="only the final stretch, like 30m, 2h or 1d")
    summ.add_argument("--since", help="'YYYY-MM-DD HH:MM', or HH:MM on the last day logged")
    summ.add_argument("--until", help="same format as --since")
    summ.add_argument("--slow-ms", type=float, default=SLOW_MS, help="count a reply as slow above this (default 100)")
    summ.add_argument("--bucket", type=int, metavar="MINUTES", help="block size for the per-period table")
    summ.add_argument("--window", type=float, default=4.0, metavar="SECONDS",
                      help="how close two bad samples must be to count as together (default 4)")
    summ.add_argument("--only", action="append", metavar="TEXT", help="only columns containing this text")
    args = ap.parse_args(argv)

    if args.cmd == "summary":
        try:
            summarize(args.paths, args.since, args.until, args.last, args.slow_ms,
                      args.bucket, args.window, args.only)
        except OSError as exc:
            raise SystemExit("cannot read the logs: %s" % exc)
        return 0
    if args.cmd not in ("run", "check"):
        ap.print_help()
        return 2
    cfg = build_config(args)
    if shutil.which("ping") is None:
        raise SystemExit("the ping command was not found on PATH")
    if autofill(cfg):
        print("no targets given, using: " + ", ".join(
            "%s=%s" % (t["name"], t["host"]) for t in cfg["targets"]))
    if args.cmd == "check":
        cmd_check(cfg)
    else:
        cmd_run(cfg, duration=args.duration, verbose=args.verbose)
    return 0


if __name__ == "__main__":
    sys.exit(main())
