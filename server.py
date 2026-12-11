#!/usr/bin/env python3
"""Wi-Fi Monitor backend (Windows + Linux, standard library only).

Everything shown in the dashboard is read from the operating system:
  * adapter / traffic counters  -> Get-NetAdapter* (Windows), /proc/net/dev (Linux)
  * signal / SSID / channel     -> netsh wlan (Windows), /proc/net/wireless + iw (Linux)
  * devices                     -> ARP table + SSDP/UPnP + NetBIOS + reverse DNS + port probes
  * vendors                     -> IEEE OUI registry (downloaded once, cached in oui.csv)
"""
import base64
import collections
import ctypes
import csv
import io
import json
import math
import mimetypes
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import extras
import features

PORT = int(os.environ.get("WIFI_MONITOR_PORT", "3456"))
ROOT = os.path.dirname(os.path.abspath(__file__))
IS_WIN = os.name == "nt"
NO_WINDOW = subprocess.CREATE_NO_WINDOW if IS_WIN else 0


# --------------------------------------------------------------------------- helpers
def run(cmd, timeout=6):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", creationflags=NO_WINDOW)
        return r.stdout or ""
    except Exception:
        return ""


def run_ps(script, timeout=10):
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-EncodedCommand", encoded], timeout)


def to_int(value, default=0):
    try:
        return int(float(value))
    except Exception:
        return default


BUSY = {"n": 0, "until": 0.0}
BUSY_LOCK = threading.Lock()


class busy:
    """Marks heavy work (scan / speed test) so the outage detector ignores it."""

    def __enter__(self):
        with BUSY_LOCK:
            BUSY["n"] += 1

    def __exit__(self, *exc):
        with BUSY_LOCK:
            BUSY["n"] -= 1
            BUSY["until"] = time.time() + 12


def is_busy():
    return BUSY["n"] > 0 or time.time() < BUSY["until"]

# --------------------------------------------------------------------------- vendors (OUI)
BUILTIN_OUI = {
    "B4B024": "TP-Link", "50C7BF": "TP-Link", "D80D17": "TP-Link", "D0C24E": "Samsung Electronics",
    "AC5F3E": "Samsung Electronics", "3C5AB4": "Google", "F4F5D8": "Google", "A483E7": "Apple",
    "F01898": "Apple", "28CFE9": "Apple", "DCA632": "Raspberry Pi", "B827EB": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "64CC2E": "Xiaomi", "482CA0": "Xiaomi", "7C10C9": "ASUSTek",
    "04D4C4": "ASUSTek", "005056": "VMware", "080027": "VirtualBox",
}
OUI = dict(BUILTIN_OUI)
OUI_INFO = {"source": "builtin", "count": len(OUI)}


def _parse_oui_csv(text):
    reader = csv.reader(io.StringIO(text))
    next(reader, None)
    table = {}
    for row in reader:
        if len(row) >= 3 and len(row[1]) == 6:
            table[row[1].upper()] = row[2].strip()
    return table


def load_oui():
    path = os.path.join(ROOT, "oui.csv")
    try:
        if not os.path.isfile(path):
            req = urllib.request.Request("https://standards-oui.ieee.org/oui/oui.csv",
                                         headers={"User-Agent": "Mozilla/5.0 WiFi-Monitor"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = resp.read()
            with open(path, "wb") as fh:
                fh.write(data)
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            table = _parse_oui_csv(fh.read())
        if len(table) > 1000:
            OUI.update(table)
            OUI_INFO.update({"source": "IEEE", "count": len(OUI)})
    except Exception:
        pass


def vendor_of(mac):
    return OUI.get(mac.replace(":", "").upper()[:6], "")


def is_private_mac(mac):
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


# --------------------------------------------------------------------------- network info
_net_cache = {"t": 0.0, "v": None}


def _windows_net_info():
    script = r"""
$ErrorActionPreference='SilentlyContinue'
$a = Get-NetAdapter -Physical | Where-Object { $_.PhysicalMediaType -like '*802.11*' -and $_.Status -eq 'Up' } | Select-Object -First 1
if (-not $a) { $a = Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1 }
$vpn = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $a.ifIndex -and ($_.Name -match 'tun|vpn|wireguard|proton|ppp|nord' -or $_.InterfaceDescription -match 'vpn|wireguard|tap-windows|tunnel|proton') } | Select-Object -First 1
if ($a) {
  $c = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex
  [pscustomobject]@{
    name = $a.Name; desc = $a.InterfaceDescription; status = "$($a.Status)"; mac = $a.MacAddress
    rxSpeed = [int64]$a.ReceiveLinkSpeed; txSpeed = [int64]$a.TransmitLinkSpeed
    wifi = [bool]($a.PhysicalMediaType -like '*802.11*')
    ip = ($c.IPv4Address | Select-Object -First 1 -ExpandProperty IPAddress)
    gateway = ($c.IPv4DefaultGateway | Select-Object -First 1 -ExpandProperty NextHop)
    vpn = $vpn.InterfaceDescription
  } | ConvertTo-Json -Compress
}
"""
    try:
        return json.loads(run_ps(script, 20))
    except Exception:
        return {}


def _linux_net_info():
    iface = ""
    try:
        with open("/proc/net/wireless", "r") as fh:
            lines = fh.read().splitlines()[2:]
        if lines:
            iface = lines[0].split(":")[0].strip()
    except Exception:
        pass
    wifi = bool(iface)
    route = run(["ip", "-4", "route", "show", "default"])
    gw_m = re.search(r"default via (\S+)(?: dev (\S+))?", route)
    gateway = gw_m.group(1) if gw_m else ""
    if not iface and gw_m and gw_m.group(2):
        iface = gw_m.group(2)
    ip = ""
    if iface:
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", run(["ip", "-4", "addr", "show", "dev", iface]))
        ip = m.group(1) if m else ""
    mac = ""
    try:
        with open("/sys/class/net/%s/address" % iface) as fh:
            mac = fh.read().strip().upper()
    except Exception:
        pass
    desc = iface
    try:
        dev = os.path.realpath("/sys/class/net/%s/device" % iface)
        drv = os.path.basename(os.path.realpath(os.path.join(dev, "driver")))
        if drv:
            desc = "%s (%s)" % (iface, drv)
    except Exception:
        pass
    vpn = ""
    try:
        for n in os.listdir("/sys/class/net"):
            if re.match(r"(tun|tap|wg|proton|ppp|nordlynx)", n):
                with open("/sys/class/net/%s/operstate" % n) as fh:
                    if fh.read().strip() in ("up", "unknown"):
                        vpn = n
                        break
    except Exception:
        pass
    return {"name": iface, "desc": desc, "status": "Up" if ip else "Down", "mac": mac,
            "rxSpeed": 0, "txSpeed": 0, "wifi": wifi, "ip": ip, "gateway": gateway, "vpn": vpn}


def refresh_net_info():
    info = _windows_net_info() if IS_WIN else _linux_net_info()
    if not info:
        info = _net_cache["v"] or {"name": "", "desc": "", "status": "Down", "mac": "", "ip": "",
                                   "gateway": "", "rxSpeed": 0, "txSpeed": 0, "wifi": False, "vpn": ""}
    info["mac"] = (info.get("mac") or "").replace("-", ":").upper()
    info["vpn"] = info.get("vpn") or ""
    _net_cache.update({"t": time.time(), "v": info})
    return info


def get_net_info(force=False):
    if _net_cache["v"] is not None and not force:
        return _net_cache["v"]
    return refresh_net_info()


def netinfo_loop():
    while True:
        time.sleep(15)
        try:
            refresh_net_info()
        except Exception:
            pass

# --------------------------------------------------------------------------- live metrics
def parse_netsh(text):
    def grab(label):
        m = re.search(r"^\s*" + label + r"\s*:\s*(.+?)\s*$", text, re.M | re.I)
        return m.group(1) if m else None
    sig = grab("Signal")
    out = {
        "ssid": grab("SSID"), "bssid": grab("BSSID"), "band": grab("Band"),
        "radio": grab("Radio type"),
        "channel": to_int(grab("Channel"), 0) or None,
        "signalPct": to_int(sig.replace("%", ""), -1) if sig else -1,
        "rxRate": to_int(grab(r"Receive rate \(Mbps\)")),
        "txRate": to_int(grab(r"Transmit rate \(Mbps\)")),
        "blocked": ("location" in text.lower() or "error 5" in text.lower()) and not sig,
    }
    return out


_pid_cache = {"t": 0.0, "map": {}}
_conn_cache = {"t": 0.0, "list": []}
_wlan_cache = {"t": 0.0, "wl": None}


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("InterfaceGuid", ctypes.c_ubyte * 16),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", ctypes.c_uint32),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TunnelType", ctypes.c_uint32),
        ("MediaType", ctypes.c_uint32),
        ("PhysicalMediumType", ctypes.c_uint32),
        ("AccessType", ctypes.c_uint32),
        ("DirectionType", ctypes.c_uint32),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_uint32),
        ("AdminStatus", ctypes.c_uint32),
        ("MediaConnectState", ctypes.c_uint32),
        ("NetworkGuid", ctypes.c_ubyte * 16),
        ("ConnectionType", ctypes.c_uint32),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


def win_if_stats(alias):
    """Read live link speed, bytes and packets directly via iphlpapi.GetIfTable2 (~1ms)."""
    if not IS_WIN:
        return None
    try:
        iphlp = ctypes.windll.iphlpapi
        tbl = ctypes.c_void_p()
        if iphlp.GetIfTable2(ctypes.byref(tbl)) != 0:
            return None
        try:
            cnt = ctypes.c_ulong.from_address(tbl.value).value
            rows = (MIB_IF_ROW2 * cnt).from_address(tbl.value + 8)
            target = (alias or "Wi-Fi").lower()
            for r in rows:
                if r.Alias.lower() == target:
                    return {
                        "rx": int(r.InOctets),
                        "tx": int(r.OutOctets),
                        "rxp": int(r.InUcastPkts),
                        "txp": int(r.OutUcastPkts),
                        "rxMbps": round(r.ReceiveLinkSpeed / 1e6),
                        "txMbps": round(r.TransmitLinkSpeed / 1e6),
                    }
        finally:
            iphlp.FreeMibTable(tbl)
    except Exception:
        return None
    return None


def pid_names():
    if time.time() - _pid_cache["t"] < 8:
        return _pid_cache["map"]
    mapping = {}
    for row in csv.reader(io.StringIO(run(["tasklist", "/fo", "csv", "/nh"], 8))):
        if len(row) >= 2 and row[1].isdigit():
            mapping[int(row[1])] = re.sub(r"\.exe$", "", row[0], flags=re.I)
    _pid_cache.update({"t": time.time(), "map": mapping})
    return mapping


def _raw_windows(info):
    name = info.get("name") or "Wi-Fi"
    fast = win_if_stats(name)
    rx = fast["rx"] if fast else 0
    tx = fast["tx"] if fast else 0
    rxp = fast["rxp"] if fast else 0
    txp = fast["txp"] if fast else 0

    now = time.time()
    if now - _conn_cache["t"] >= 3.0:
        names = pid_names()
        conns = []
        out = run(["netstat", "-ano", "-p", "tcp"], 6)
        for m in re.finditer(r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED\s+(\d+)", out, re.M):
            remote = m.group(3)
            if remote.startswith(("127.", "[::1]", "[fe80", "0.0.0.0")):
                continue
            conns.append({"LocalPort": m.group(2), "RemoteAddress": remote.strip("[]"),
                          "RemotePort": m.group(4), "Process": names.get(int(m.group(5)), "system")})
        _conn_cache.update({"t": now, "list": conns[:40]})

    # Query netsh wlan every 1.5s (instant when Location is on; if blocked, retry every 5s)
    wl_interval = 5.0 if (_wlan_cache["wl"] and _wlan_cache["wl"].get("blocked")) else 1.5
    if _wlan_cache["wl"] is None or now - _wlan_cache["t"] >= wl_interval:
        _wlan_cache.update({"t": now, "wl": parse_netsh(run(["netsh", "wlan", "show", "interfaces"], 4))})
    wl = dict(_wlan_cache["wl"])
    if fast:
        if not wl.get("rxRate"):
            wl["rxRate"] = fast["rxMbps"]
        if not wl.get("txRate"):
            wl["txRate"] = fast["txMbps"]
    return {"rx": rx, "tx": tx, "rxp": rxp, "txp": txp, "conns": _conn_cache["list"], "wl": wl, "rssi": None}


def _raw_linux(info):
    iface = info.get("name") or ""
    rx = tx = rxp = txp = 0
    try:
        with open("/proc/net/dev") as fh:
            for line in fh.read().splitlines()[2:]:
                n, rest = line.split(":", 1)
                if n.strip() == iface:
                    c = rest.split()
                    rx, rxp, tx, txp = int(c[0]), int(c[1]), int(c[8]), int(c[9])
    except Exception:
        pass
    wl = {"ssid": None, "bssid": None, "band": None, "radio": None, "channel": None,
          "signalPct": -1, "rxRate": 0, "txRate": 0, "blocked": False}
    rssi = None
    try:
        with open("/proc/net/wireless") as fh:
            for line in fh.read().splitlines()[2:]:
                if line.split(":")[0].strip() == iface:
                    c = line.split(":", 1)[1].split()
                    rssi = to_int(c[2].rstrip("."), 0) or None
                    wl["signalPct"] = max(0, min(100, to_int(c[1].rstrip("."), 0) * 100 // 70))
    except Exception:
        pass
    link = run(["iw", "dev", iface, "link"]) if iface else ""
    m = re.search(r"SSID:\s*(.+)", link)
    wl["ssid"] = m.group(1).strip() if m else (run(["iwgetid", "-r"]).strip() or None)
    m = re.search(r"freq:\s*(\d+)", link)
    if m:
        f = int(m.group(1))
        wl["band"] = "5 GHz" if f >= 5000 else "2.4 GHz"
        wl["channel"] = int((f - 5000) / 5) if f >= 5000 else int((f - 2407) / 5)
    m = re.search(r"signal:\s*(-?\d+)", link)
    if m:
        rssi = int(m.group(1))
    m = re.search(r"rx bitrate:\s*([\d.]+)", link)
    wl["rxRate"] = to_int(m.group(1)) if m else 0
    m = re.search(r"tx bitrate:\s*([\d.]+)", link)
    wl["txRate"] = to_int(m.group(1)) if m else 0
    m = re.search(r"Connected to\s+([0-9a-f:]{17})", link, re.I)
    wl["bssid"] = m.group(1).upper() if m else None
    conns = []
    for line in run(["ss", "-tnp", "state", "established"]).splitlines():
        c = line.split()
        if len(c) >= 4 and c[0].isdigit():
            peer = c[3].rsplit(":", 1)
            local = c[2].rsplit(":", 1)
            host = peer[0].strip("[]")
            if host.startswith(("127.", "::1")):
                continue
            pm = re.search(r'\("([^"]+)"', line)
            conns.append({"LocalPort": local[-1], "RemoteAddress": host, "RemotePort": peer[-1],
                          "Process": pm.group(1) if pm else "system"})
    return {"rx": rx, "tx": tx, "rxp": rxp, "txp": txp, "conns": conns[:40], "wl": wl, "rssi": rssi}


def tcp_latency(host, src=None, ports=(80, 443, 53, 22, 8080), timeout=0.8):
    for port in ports:
        t0 = time.perf_counter()
        sock = socket.socket()
        sock.settimeout(timeout)
        try:
            if src:
                sock.bind((src, 0))
            sock.connect((host, port))
            return max(1, round((time.perf_counter() - t0) * 1000))
        except ConnectionRefusedError:
            return max(1, round((time.perf_counter() - t0) * 1000))  # host answered with RST
        except Exception:
            continue
        finally:
            sock.close()
    return None


def ping_ms(host, src=None):
    if not host:
        return None
    if IS_WIN:
        cmd = ["ping", "-n", "2", "-w", "700"] + (["-S", src] if src else []) + [host]
        out = run(cmd, 6)
        times = [float(x) for x in re.findall(r"[=<]\s*(\d+)\s*\w+\s+TTL=", out, re.I)]
    else:
        out = run(["ping", "-c", "2", "-W", "1", host], 6)
        times = [float(x) for x in re.findall(r"time[=<]([\d.]+)", out)]
    if times:
        return max(1, round(min(times)))
    return tcp_latency(host, src)

def estimate_distance(rssi, band_5ghz):
    ref = -47 if band_5ghz else -40
    d = math.pow(10, (ref - rssi) / (10 * 3.0))
    return round(max(0.5, min(60.0, d)), 1)


METRICS = {"data": None}
_last = {"t": None, "rx": 0, "tx": 0}
_prox_hist = collections.deque(maxlen=30)
_ping_cache = {"t": 0.0, "val": None}


def link_speed_to_signal(rx_mbps, tx_mbps):
    """Smooth continuous logarithmic mapping from live PHY link speed to signal % and RSSI dBm."""
    eff = max(1.0, (rx_mbps * 0.6 + tx_mbps * 0.4) if (rx_mbps and tx_mbps) else max(rx_mbps, tx_mbps, 1))
    # 802.11n/ac practical range ~6 Mbps (-88 dBm) up to 433+ Mbps (-40 dBm)
    ratio = max(0.0, min(1.0, (math.log10(eff) - math.log10(6.0)) / (math.log10(433.0) - math.log10(6.0))))
    pct = round(12 + ratio * 86)
    rssi = round(-88 + ratio * 48)
    return pct, rssi


def sample_metrics():
    info = get_net_info()
    raw = _raw_windows(info) if IS_WIN else _raw_linux(info)
    wl = raw["wl"]
    now = time.time()
    rx_rate = tx_rate = 0.0
    if _last["t"] and now > _last["t"] and raw["rx"] >= _last["rx"]:
        dt = now - _last["t"]
        rx_rate = (raw["rx"] - _last["rx"]) / dt
        tx_rate = max(0.0, (raw["tx"] - _last["tx"]) / dt)
    _last.update({"t": now, "rx": raw["rx"], "tx": raw["tx"]})

    link_rx = wl["rxRate"] or round((info.get("rxSpeed") or 0) / 1e6)
    link_tx = wl["txRate"] or round((info.get("txSpeed") or 0) / 1e6)
    band = wl.get("band") or ""
    channel = wl.get("channel")
    is5 = ("5" in band and "2.4" not in band) or (channel or 0) > 14

    rssi = raw["rssi"]
    source = "os"
    if wl["signalPct"] >= 0:
        pct = wl["signalPct"]
        if rssi is None:
            rssi = round(pct / 2 - 100)
    elif rssi is not None:
        pct = max(0, min(100, 2 * (rssi + 100)))
    else:
        source = "estimated"
        pct, rssi = link_speed_to_signal(link_rx, link_tx)

    dist = estimate_distance(rssi, is5)
    _prox_hist.append((now, rssi, dist, pct))

    # Compute live movement trend (compare last 3s avg vs previous 3-8s avg)
    trend = "steady"
    delta_m = 0.0
    delta_rssi = 0.0
    if len(_prox_hist) >= 4:
        recent = [x for x in _prox_hist if now - x[0] <= 3.0]
        older = [x for x in _prox_hist if 3.0 < now - x[0] <= 10.0]
        if recent and older:
            avg_d_new = sum(x[2] for x in recent) / len(recent)
            avg_d_old = sum(x[2] for x in older) / len(older)
            avg_r_new = sum(x[1] for x in recent) / len(recent)
            avg_r_old = sum(x[1] for x in older) / len(older)
            delta_m = round(avg_d_new - avg_d_old, 1)
            delta_rssi = round(avg_r_new - avg_r_old, 1)
            if delta_m <= -0.3 or delta_rssi >= 1.5:
                trend = "closer"
            elif delta_m >= 0.3 or delta_rssi <= -1.5:
                trend = "away"

    # Ping router every 2.5s so 0.9s metric ticks stay instant
    if now - _ping_cache["t"] >= 2.5:
        _ping_cache.update({"t": now, "val": ping_ms(info.get("gateway"), info.get("ip"))})

    METRICS["data"] = {
        "ts": int(now * 1000), "os": platform.system(), "python": platform.python_version(),
        "adapter": info.get("desc") or info.get("name") or "", "iface": info.get("name") or "",
        "status": info.get("status") or "Unknown", "isWifi": bool(info.get("wifi")),
        "ip": info.get("ip") or "", "gateway": info.get("gateway") or "", "mac": info.get("mac") or "",
        "ssid": wl["ssid"] or "", "bssid": wl["bssid"] or "", "band": band, "channel": channel,
        "radio": wl["radio"] or "", "signalPct": pct, "rssi": rssi, "signalSource": source,
        "locationBlocked": bool(wl["blocked"]), "distance": dist, "is5Ghz": is5,
        "linkRx": link_rx, "linkTx": link_tx, "ping": _ping_cache["val"],
        "vpn": info.get("vpn") or "",
        "proximity": {
            "trend": trend,
            "deltaM": delta_m,
            "deltaRssi": delta_rssi,
            "series": [x[2] for x in _prox_hist],
        },
        "traffic": {"rxBytes": raw["rx"], "txBytes": raw["tx"], "rxRate": rx_rate, "txRate": tx_rate,
                    "rxPackets": raw["rxp"], "txPackets": raw["txp"]},
        "connections": raw["conns"],
    }


def metrics_loop():
    while True:
        try:
            sample_metrics()
        except Exception:
            pass
        time.sleep(0.9)


# --------------------------------------------------------------------------- device discovery
PROBE_PORTS = [21, 22, 23, 80, 139, 443, 445, 548, 554, 631, 1400, 3000, 3001, 3389, 5000, 5001, 5555,
               5900, 7000, 8001, 8002, 8008, 8009, 8060, 9100, 9295, 62078]
SCAN_LOCK = threading.Lock()
LAST_DEVICES = {"list": []}
POOL = ThreadPoolExecutor(max_workers=96)


def win_send_arp(ip_str):
    """Send a real Layer-2 ARP request via iphlpapi.SendARP to find firewalled phones/TVs."""
    try:
        iphlp = ctypes.windll.iphlpapi
        dest = struct.unpack("<I", socket.inet_aton(ip_str))[0]
        mac = (ctypes.c_ubyte * 6)()
        mlen = ctypes.c_ulong(6)
        if iphlp.SendARP(dest, 0, ctypes.byref(mac), ctypes.byref(mlen)) == 0 and mlen.value == 6:
            return ip_str, ":".join("%02X" % b for b in mac)
    except Exception:
        pass
    return None


def read_arp(base):
    found = {}
    if IS_WIN:
        out = run(["arp", "-a"])
        pattern = r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+(\w+)"
        for m in re.finditer(pattern, out, re.M | re.I):
            ip, mac, kind = m.group(1), m.group(2), m.group(3)
            if kind.lower() == "dynamic" and ip.startswith(base + "."):
                found[ip] = mac.replace("-", ":").upper()
    else:
        try:
            with open("/proc/net/arp") as fh:
                for line in fh.read().splitlines()[1:]:
                    c = line.split()
                    if len(c) >= 4 and c[2] == "0x2" and c[0].startswith(base + "."):
                        found[c[0]] = c[3].upper()
        except Exception:
            pass
    return {ip: mac for ip, mac in found.items() if int(ip.split(".")[-1]) not in (0, 255)}


def ssdp_discover(local_ip, timeout=2.2):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n').encode()
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            sock.bind((local_ip, 0))
        sock.settimeout(0.3)
        sock.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "replace")
            h = {k.strip().lower(): v.strip() for k, v in
                 (l.split(":", 1) for l in text.splitlines() if ":" in l)}
            entry = found.setdefault(addr[0], {"server": "", "location": "", "st": set()})
            entry["server"] = entry["server"] or h.get("server", "")
            entry["location"] = entry["location"] or h.get("location", "")
            if h.get("st"):
                entry["st"].add(h["st"])
    except Exception:
        pass
    finally:
        sock.close()

    def describe(ip, entry):
        info = {"server": entry["server"], "types": " ".join(sorted(entry["st"]))}
        loc = entry["location"]
        try:
            if loc.startswith("http") and urlparse(loc).hostname == ip:
                with urllib.request.urlopen(loc, timeout=1.6) as resp:
                    xml = resp.read(60000).decode("utf-8", "replace")
                for tag in ("friendlyName", "manufacturer", "modelName", "deviceType"):
                    m = re.search(r"<%s>(.*?)</%s>" % (tag, tag), xml, re.S)
                    info[tag] = m.group(1).strip() if m else ""
        except Exception:
            pass
        return info

    futures = {ip: POOL.submit(describe, ip, e) for ip, e in found.items()}
    return {ip: f.result() for ip, f in futures.items()}


def nbns_name(ip):
    query = (b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" +
             b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00\x00\x21\x00\x01")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.7)
    try:
        s.sendto(query, (ip, 137))
        data, _ = s.recvfrom(1024)
        if len(data) > 57 and data[56] > 0:
            return data[57:72].decode("ascii", "ignore").strip()
    except Exception:
        pass
    finally:
        s.close()
    return ""


def safe_result(future, timeout, default):
    try:
        return future.result(timeout=timeout)
    except Exception:
        return default


def reverse_dns(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return name.split(".")[0] if name and name != ip else ""
    except Exception:
        return ""


def probe_port(ip, port):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect((ip, port))
        return port
    except Exception:
        return None
    finally:
        s.close()


def scan_devices():
    with SCAN_LOCK, busy():
        started = time.time()
        info = get_net_info(True)
        ip, gw = info.get("ip", ""), info.get("gateway", "")
        if not ip:
            return {"devices": [], "error": "no_ip", "seconds": 0, "oui": OUI_INFO}
        base = ip.rsplit(".", 1)[0]

        ssdp_future = POOL.submit(ssdp_discover, ip)
        arp = read_arp(base)
        if IS_WIN:
            arp_futures = [POOL.submit(win_send_arp, "%s.%d" % (base, i)) for i in range(1, 255)]
            for f in arp_futures:
                res = safe_result(f, 12.0, None)
                if res:
                    arp[res[0]] = res[1]
        else:
            poke = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                poke.bind((ip, 0))
                for i in range(1, 255):
                    for port in (9, 137):
                        try:
                            poke.sendto(b"\x00", ("%s.%d" % (base, i), port))
                        except Exception:
                            pass
                time.sleep(1.2)
            finally:
                poke.close()
            arp.update(read_arp(base))
        ssdp = ssdp_future.result()

        hosts = set(arp) | {h for h in ssdp if h.startswith(base + ".")} | {ip}
        if gw:
            hosts.add(gw)

        names = {h: POOL.submit(reverse_dns, h) for h in hosts if h != ip}
        nbns = {h: POOL.submit(nbns_name, h) for h in hosts if h != ip}
        probes = {h: [POOL.submit(probe_port, h, p) for p in PROBE_PORTS] for h in hosts if h != ip}

        devices = []
        for h in sorted(hosts, key=lambda x: [int(p) for p in x.split(".")]):
            mac = info["mac"] if h == ip else arp.get(h, "")
            role = "self" if h == ip else "router" if h == gw else "device"
            dev = {
                "ip": h, "mac": mac, "role": role,
                "vendor": vendor_of(mac) if mac else "",
                "private": is_private_mac(mac) if mac else False,
                "hostname": socket.gethostname() if h == ip else safe_result(names[h], 1.5, ""),
                "nbname": "" if h == ip else safe_result(nbns[h], 1.5, ""),
                "ports": [] if h == ip else sorted(p for p in (safe_result(f, 2.5, None) for f in probes[h]) if p),
                "ssdp": ssdp.get(h, {}),
            }
            kind, sub, conf, ev = extras.classify(dev)
            dev.update({"kind": kind, "sub": sub, "confidence": conf, "evidence": ev})
            dev["name"] = (dev["ssdp"].get("friendlyName") or dev["hostname"] or dev["nbname"]
                           or dev["vendor"] or "")
            dev.pop("ssdp", None)
            devices.append(dev)
        # when the LAN is filtered (VPN kill-switch, firewall) port probes fail: remember earlier results
        blocked = bool(gw) and not any(d["ports"] for d in devices if d["role"] == "router")
        memory = extras.load_memory(ROOT)
        for d in devices:
            if d["role"] != "device" or not d["mac"]:
                continue
            known = memory.get(d["mac"])
            if not blocked and d["confidence"] != "low":
                memory[d["mac"]] = {"kind": d["kind"], "sub": d["sub"], "name": d["name"]}
            elif known and d["confidence"] == "low":
                d.update({"kind": known["kind"], "sub": known["sub"], "confidence": "medium",
                          "evidence": ["remembered"]})
                d["name"] = d["name"] or known.get("name", "")
        if not blocked:
            extras.save_memory(ROOT, memory)
        LAST_DEVICES["list"] = devices
        return {"devices": devices, "seconds": round(time.time() - started, 1),
                "lanBlocked": blocked, "vpn": info.get("vpn", ""),
                "subnet": base + ".0/24", "oui": OUI_INFO,
                "security": extras.security_findings(devices)}


# --------------------------------------------------------------------------- speed test
DOWNLOAD_SOURCES = [
    ("Cloudflare", "https://speed.cloudflare.com/__down?bytes=30000000"),
    ("Hetzner", "https://fsn1-speed.hetzner.com/100MB.bin"),
    ("OVH", "https://proof.ovh.net/files/100Mb.dat"),
    ("Tele2", "http://speedtest.tele2.net/100MB.zip"),
    ("ThinkBroadband", "http://ipv4.download.thinkbroadband.com/50MB.zip"),
]
UPLOAD_TARGETS = [
    ("Cloudflare", "https://speed.cloudflare.com/__up"),
    ("Tele2", "http://speedtest.tele2.net/upload.php"),
]
LATENCY_TARGETS = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
UA = {"User-Agent": "Mozilla/5.0 WiFi-Monitor/3.0"}


def short_error(exc):
    text = str(getattr(exc, "reason", None) or exc)
    return text[:90]


def timed_download(url, max_seconds=4.0, max_bytes=40_000_000):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=7) as resp:
        resp.read(32768)  # connection + first bytes are not counted
        start, total = time.perf_counter(), 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if time.perf_counter() - start >= max_seconds or total >= max_bytes:
                break
    elapsed = max(0.05, time.perf_counter() - start)
    if total < 200_000:
        raise ValueError("server returned too little data")
    return round(total * 8 / elapsed / 1e6, 1)


def dns_ok():
    try:
        socket.gethostbyname("example.com")
        return True
    except Exception:
        return False


def diagnose():
    info = get_net_info(True)
    gw = info.get("gateway", "")
    return {
        "adapter": info.get("status") == "Up" and bool(info.get("ip")),
        "vpn": info.get("vpn", ""),
        "gateway": ping_ms(gw, info.get("ip")) is not None if gw else False,
        "dns": dns_ok(),
        "tcp": any(extras_tcp(h, p) for h, p in LATENCY_TARGETS),
    }


def extras_tcp(host, port):
    return extras.tcp_ok(host, port, 2.0)


def detect_isp():
    """Auto-detect the user's actual public IP, ISP / ASN, and city dynamically."""
    for url in ("https://ipwho.is/", "https://ipinfo.io/json"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=4) as r:
                d = json.loads(r.read(8192).decode("utf-8", "replace"))
            ip = d.get("ip", "")
            isp = (d.get("connection") or {}).get("isp") or d.get("org") or ""
            city = d.get("city", "")
            country = d.get("country_code") or d.get("country") or ""
            if ip or isp:
                return {"ip": ip, "isp": isp, "loc": ", ".join(x for x in (city, country) if x)}
        except Exception:
            continue
    return {"ip": "", "isp": "", "loc": ""}


def speed_test():
    sources, speeds = [], []
    for name, url in DOWNLOAD_SOURCES:
        try:
            mbps = timed_download(url)
            sources.append({"name": name, "ok": True, "mbps": mbps})
            speeds.append(mbps)
        except Exception as exc:
            sources.append({"name": name, "ok": False, "error": short_error(exc)})
        if len(speeds) >= 3:
            break

    latencies = []
    for host, port in LATENCY_TARGETS:
        ms = tcp_latency(host, None, (port,), 2.0)
        if ms is not None:
            latencies.append(ms)

    if not speeds:
        return {"ok": False, "sources": sources, "latency": min(latencies) if latencies else None,
                "diag": diagnose()}

    speeds.sort()
    down = speeds[len(speeds) // 2] if len(speeds) % 2 else max(speeds)
    up, up_server = None, ""
    payload = os.urandom(2_500_000)
    for name, url in UPLOAD_TARGETS:
        try:
            t0 = time.perf_counter()
            req = urllib.request.Request(url, data=payload, headers=dict(
                UA, **{"Content-Type": "application/octet-stream"}))
            urllib.request.urlopen(req, timeout=15).read(256)
            up = round(len(payload) * 8 / max(0.05, time.perf_counter() - t0) / 1e6, 1)
            up_server = name
            break
        except Exception:
            continue
    latencies.sort()
    return {"ok": True, "down": down, "up": up, "isp": detect_isp(),
            "latency": latencies[len(latencies) // 2] if latencies else None, "sources": sources}

PAGE_ROUTES = {
    "/": "index.html",
    "/doctor": "doctor.html",
    "/isp-report": "isp-report.html",
    "/heatmap": "heatmap.html",
    "/wifi-qr": "wifi-qr.html",
    "/gaming": "gaming.html",
    "/dns": "dns.html",
    "/cameras": "cameras.html",
}

PRIVATE_FILES = {
    "server.py", "extras.py", "features.py", "qrcode_gen.py",
    "oui.csv", "history.json", "events.json", "devices_known.json",
    "doctor_history.json", "isp_profile.json", "speed_history.json", "heatmap.json",
}


# --------------------------------------------------------------------------- http server
class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body_json(self, max_bytes=3_000_000):
        length = min(int(self.headers.get("Content-Length") or 0), max_bytes)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw or b"{}")

    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("localhost", "127.0.0.1", "::1")

    def do_POST(self):
        path = self.path.split("?")[0]
        if not self._host_ok() or self.headers.get("X-Requested-With") != "wifi-monitor":
            return self._json({"ok": False, "error": "forbidden"}, 403)
        if path == "/api/wol":
            try:
                mac = self._read_body_json(512).get("mac", "")
                extras.send_wol(mac, get_net_info().get("ip", ""))
                return self._json({"ok": True})
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)
        if path == "/api/open-location" and IS_WIN:
            try:
                os.startfile("ms-settings:privacy-location")
                return self._json({"ok": True})
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 500)
        if path == "/api/isp-report/profile":
            try:
                payload = self._read_body_json(8192)
                features.save_isp_profile(ROOT, payload)
                return self._json(features.build_isp_report(ROOT, RECORDER, METRICS["data"]))
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)
        if path == "/api/isp-report/verify":
            try:
                with busy():
                    if not METRICS["data"]:
                        sample_metrics()
                    m = METRICS["data"] or {}
                    gw_stats = features.probe_gateway_series(m.get("gateway", ""), run, IS_WIN, 4)
                    ext_stats = features.probe_host_series("1.1.1.1", 443, 5, 1.1, 0.04)
                    sp = speed_test()
                    features.record_speed_run(ROOT, sp)
                    live_probe = {"gateway": gw_stats, "internet": ext_stats, "speed": sp}
                    return self._json(features.build_isp_report(ROOT, RECORDER, m, live_probe=live_probe))
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 500)
        if path == "/api/heatmap":
            try:
                payload = self._read_body_json(3_000_000)
                return self._json(features.save_heatmap(ROOT, payload))
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)
        if path == "/api/wifi-qr":
            try:
                payload = self._read_body_json(4096)
                res = features.generate_wifi_qr(
                    payload.get("ssid", ""),
                    payload.get("password", ""),
                    payload.get("auth", "WPA"),
                    payload.get("hidden", False),
                )
                return self._json(res)
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)
        self._json({"ok": False}, 404)

    def do_GET(self):
        if not self._host_ok():
            self.send_response(403)
            self.end_headers()
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        if path == "/api/history":
            hours = {"1h": 1, "6h": 6, "24h": 24}.get((query.get("range") or ["1h"])[0], 1)
            return self._json({"points": RECORDER.series(hours), "hours": hours})
        if path == "/api/history.csv":
            body = RECORDER.csv_text().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="wifi-history.csv"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/events":
            return self._json({"events": RECORDER.recent_events()})
        if path == "/api/security":
            return self._json(extras.run_security_audit(
                run, run_ps, IS_WIN, get_net_info(), LAST_DEVICES["list"]))
        if path == "/api/channels":
            if not METRICS["data"]:
                sample_metrics()
            m = METRICS["data"] or {}
            data = extras.scan_wifi_networks(
                run, IS_WIN, m.get("ssid", ""), m.get("bssid", ""), m.get("channel"))
            data["ours"] = {"channel": m.get("channel"), "ssid": m.get("ssid"),
                            "signal": m.get("signalPct"), "band": "5" if (m.get("channel") or 0) > 14 else "2.4"}
            return self._json(data)
        if path == "/api/metrics":
            return self._json(METRICS["data"] or {"booting": True})
        if path == "/api/devices":
            return self._json(scan_devices())
        if path == "/api/speedtest":
            with busy():
                res = speed_test()
                features.record_speed_run(ROOT, res)
                return self._json(res)
        if path == "/api/info":
            return self._json({"os": platform.system(), "python": platform.python_version(),
                               "oui": OUI_INFO})
        if path == "/api/doctor":
            with busy():
                if not METRICS["data"]:
                    sample_metrics()
                return self._json(features.run_doctor(ROOT, METRICS["data"], run, run_ps, IS_WIN))
        if path == "/api/doctor/history":
            return self._json({"history": features.get_doctor_history(ROOT)})
        if path == "/api/isp-report":
            if not METRICS["data"]:
                sample_metrics()
            return self._json(features.build_isp_report(ROOT, RECORDER, METRICS["data"]))
        if path == "/api/heatmap":
            return self._json(features.load_heatmap(ROOT))
        if path == "/api/wifi-credentials":
            m = METRICS["data"] or {}
            return self._json(features.get_wifi_credentials(run, IS_WIN, m.get("ssid", "")))
        if path == "/api/gaming/live":
            m = METRICS["data"] or {}
            return self._json(features.probe_live_jitter(m.get("gateway", ""), run, IS_WIN))
        if path == "/api/gaming/regions":
            return self._json(features.probe_gaming_regions())
        if path == "/api/gaming/bufferbloat":
            with busy():
                return self._json(features.run_bufferbloat_test(DOWNLOAD_SOURCES, UPLOAD_TARGETS))
        if path == "/api/dns/benchmark":
            custom = (query.get("custom") or [""])[0]
            m = METRICS["data"] or {}
            return self._json(features.run_dns_benchmark(run, run_ps, IS_WIN, m.get("iface", ""), custom))
        if path == "/api/cameras/scan":
            with busy():
                return self._json(features.scan_hidden_cameras(
                    scan_devices, get_net_info(True), run, run_ps, IS_WIN, METRICS["data"], vendor_of))
        if path == "/api/cameras/track":
            bssid = (query.get("bssid") or [""])[0]
            m = METRICS["data"] or {}
            return self._json(features.track_wifi_bssid(
                run, IS_WIN, bssid, m.get("ssid", ""), m.get("bssid", ""), m.get("channel")))

        rel = PAGE_ROUTES.get(path) or path.lstrip("/")
        full = os.path.abspath(os.path.join(ROOT, rel))
        if (not full.startswith(ROOT) or not os.path.isfile(full)
                or rel in PRIVATE_FILES or rel.startswith((".", "tests", "__pycache__"))):
            self.send_response(404)
            self.end_headers()
            return
        mime = mimetypes.guess_type(full)[0] or "application/octet-stream"
        with open(full, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


RECORDER = extras.Recorder(ROOT, lambda: METRICS["data"], is_busy)


if __name__ == "__main__":
    RECORDER.start()
    threading.Thread(target=netinfo_loop, daemon=True).start()
    threading.Thread(target=metrics_loop, daemon=True).start()
    threading.Thread(target=load_oui, daemon=True).start()
    print("Wi-Fi Monitor (%s, Python %s) -> http://localhost:%d" %
          (platform.system(), platform.python_version(), PORT))
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        RECORDER.save()
        sys.exit(0)
