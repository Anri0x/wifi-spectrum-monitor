"""Extra backend features for Wi-Fi Monitor (standard library only).

classification of devices, security findings, history + outage recorder,
nearby Wi-Fi channel analysis and Wake-on-LAN.
"""
import collections
import ctypes
import csv
import io
import json
import os
import re
import socket
import threading
import time

# --------------------------------------------------------------------------- classification
TV_BRANDS = ("lg elec", "sony", "tcl", "hisense", "vizio", "roku", "philips", "panasonic", "sharp",
             "toshiba", "skyworth", "tpv", "funai", "amazon")
PHONE_BRANDS = ("oppo", "vivo", "oneplus", "realme", "honor", "motorola", "nothing", "zte")
AMBIGUOUS_BRANDS = ("samsung", "xiaomi", "huawei", "google")  # make phones AND TVs / appliances
PC_BRANDS = ("dell", "hewlett", "hp inc", "lenovo", "asustek", "micro-star", "gigabyte", "acer",
             "intel", "realtek", "microsoft", "msi")
IOT_BRANDS = ("espressif", "tuya", "shelly", "sonoff", "ewelink", "hangzhou", "yeelight")
CAMERA_BRANDS = ("hikvision", "dahua", "reolink", "ezviz", "foscam", "amcrest", "wyze")
PRINTER_BRANDS = ("epson", "canon", "brother", "xerox", "kyocera", "lexmark", "ricoh")
SPEAKER_BRANDS = ("sonos", "bose", "harman")
NAS_BRANDS = ("synology", "qnap", "western digital", "buffalo", "asustor")


def classify(d):
    """Return (kind, subtype, confidence, evidence_codes) for a discovered device."""
    ssdp = d.get("ssdp") or {}
    text = " ".join([d.get("hostname", ""), d.get("nbname", ""), d.get("vendor", ""),
                     ssdp.get("friendlyName", ""), ssdp.get("modelName", ""),
                     ssdp.get("manufacturer", ""), ssdp.get("server", ""),
                     ssdp.get("deviceType", ""), ssdp.get("types", "")]).lower()
    vendor = d.get("vendor", "").lower()
    ports = set(d.get("ports", []))

    def has(*words):
        return any(w in text for w in words)

    def vend(*brands):
        return any(b in vendor for b in brands)

    if d["role"] == "self":
        return "pc", "laptop", "high", ["self"]
    if d["role"] == "router":
        return "router", "router", "high", ["gateway"]
    if 62078 in ports:
        return "phone", ("tablet" if has("ipad") else "iphone"), "high", ["port_ios"]
    if has("xbox", "playstation", "ps4", "ps5", "nintendo") or 9295 in ports \
            or vend("sony interactive", "nintendo"):
        return "console", "console", "high" if ports & {9295} or has("xbox", "playstation", "nintendo") else "medium", ["port_console"]
    if ports & {8001, 8002}:
        return "tv", "tv", "high", ["port_samsung_tv"]
    if ports & {3000, 3001} and has("lg", "webos"):
        return "tv", "tv", "high", ["port_lg_tv"]
    if 8060 in ports:
        return "tv", "streamer" if not has(" tv") else "tv", "high", ["port_roku"]
    if has("mediarenderer", "dial-multiscreen") and not has("iphone", "android", "galaxy"):
        return "tv", "tv", "high" if has("tv", "bravia", "webos", "tizen") else "medium", ["ssdp_tv"]
    if has(" tv", "tv-", "bravia", "webos", "tizen", "androidtv", "smarttv"):
        return "tv", "tv", "high", ["kw_tv"]
    if has("roku", "firetv", "fire tv", "chromecast", "shield"):
        return "tv", "streamer", "high", ["kw_tv"]
    if vend(*TV_BRANDS):
        return "tv", "tv", "medium", ["vendor_tv"]
    if ports & {8008, 8009}:
        return "tv", "streamer", "medium", ["port_cast"]
    if ports & {9100, 631} or has("printer", "laserjet", "deskjet", "officejet") or vend(*PRINTER_BRANDS):
        return "printer", "printer", "high" if ports & {9100, 631} else "medium", ["port_printer"]
    if 554 in ports or vend(*CAMERA_BRANDS) or has("camera", "ipcam"):
        return "camera", "camera", "medium", ["port_camera"]
    if 1400 in ports or vend(*SPEAKER_BRANDS) or has("echo", "alexa", "homepod", "nest mini"):
        return "speaker", "speaker", "medium", ["kw_speaker"]
    if ports & {5000, 5001} or vend(*NAS_BRANDS):
        return "nas", "nas", "medium", ["nas"]
    if "raspberry" in vendor:
        return "pc", "pi", "high", ["pi"]
    if has("ipad", "tablet", "galaxy tab", "sm-t"):
        return "phone", "tablet", "high", ["kw_tablet"]
    if has("iphone"):
        return "phone", "iphone", "high", ["kw_phone"]
    if has("galaxy", "android", "pixel", "redmi", "poco", "huawei", "oppo", "oneplus", "realme"):
        return "phone", "android", "high", ["kw_phone"]
    if has("macbook", "imac", "mac-mini", "macmini"):
        return "pc", "mac", "high", ["kw_mac"]
    if ports & {445, 139, 3389} or has("desktop-", "laptop-", "-pc", "windows"):
        return "pc", ("desktop" if has("desktop") else "laptop"), "medium", ["smb"]
    if "apple" in vendor:
        if ports & {548, 22}:
            return "pc", "mac", "low", ["vendor_apple"]
        return "phone", "iphone", "low", ["vendor_apple"]
    if has("bulb", "light", "lamp", "yeelight", "hue") and vend(*IOT_BRANDS, "philips"):
        return "iot", "bulb", "medium", ["vendor_iot"]
    if vend(*IOT_BRANDS):
        return "iot", "plug" if vend("tuya", "shelly", "sonoff", "ewelink") else "iot", "medium", ["vendor_iot"]
    if vend(*PC_BRANDS):
        return "pc", "laptop", "low", ["vendor_pc"]
    if vend(*PHONE_BRANDS):
        return "phone", "android", "low", ["vendor_phone"]
    if vend(*AMBIGUOUS_BRANDS) and not d.get("private"):
        return "unknown", "unknown", "low", ["vendor_ambiguous"]
    if d.get("private"):
        return "phone", "phone", "low", ["private_mac"]
    return "unknown", "unknown", "low", ["nothing_open"]


# --------------------------------------------------------------------------- device memory
def load_memory(root):
    try:
        with open(os.path.join(root, "devices_known.json"), "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except Exception:
        return {}


def save_memory(root, memory):
    try:
        path = os.path.join(root, "devices_known.json")
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(memory, fh)
        os.replace(path + ".tmp", path)
    except Exception:
        pass


# --------------------------------------------------------------------------- security findings
RISK_PORTS = {23: ("telnet", "high"), 5555: ("adb", "high"), 21: ("ftp", "medium"),
              3389: ("rdp", "medium"), 5900: ("vnc", "medium")}


def security_findings(devices):
    findings = []
    for d in devices:
        label = d.get("name") or d.get("vendor") or d["ip"]
        for port, (code, sev) in RISK_PORTS.items():
            if port in d["ports"]:
                findings.append({"ip": d["ip"], "name": label, "code": code, "severity": sev, "port": port})
        if d["role"] == "router" and 80 in d["ports"] and 443 not in d["ports"]:
            findings.append({"ip": d["ip"], "name": label, "code": "router_http", "severity": "low", "port": 80})
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    return findings


# --------------------------------------------------------------------------- history + outages
def tcp_ok(host, port, timeout=1.5):
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except Exception:
        return False


def downsample(points, n):
    if len(points) <= n:
        return points
    size = len(points) / float(n)
    out = []
    for i in range(n):
        chunk = points[int(i * size):int((i + 1) * size)]
        if not chunk:
            continue
        pings = [c[2] for c in chunk if c[2] >= 0]
        out.append([chunk[-1][0],
                    round(sum(c[1] for c in chunk) / len(chunk)),
                    round(sum(pings) / len(pings)) if pings else -1,
                    round(sum(c[3] for c in chunk) / len(chunk)),
                    round(sum(c[4] for c in chunk) / len(chunk)),
                    min(c[5] for c in chunk)])
    return out


class Recorder:
    """Samples metrics every 5 s, keeps 24 h of history and logs outages."""

    def __init__(self, root, get_metrics, is_busy=lambda: False):
        self.hist_file = os.path.join(root, "history.json")
        self.events_file = os.path.join(root, "events.json")
        self.get_metrics = get_metrics
        self.is_busy = is_busy
        self.history = collections.deque(maxlen=17280)
        self.events = []
        self.lock = threading.Lock()
        self._load()

    def _load(self):
        try:
            with open(self.hist_file, "r", encoding="utf-8") as fh:
                self.history.extend(json.load(fh))
        except Exception:
            pass
        try:
            with open(self.events_file, "r", encoding="utf-8") as fh:
                self.events = json.load(fh)
        except Exception:
            self.events = []
        last = self.history[-1][0] if self.history else int(time.time() * 1000)
        for e in self.events:
            if e.get("end") is None:
                e["end"] = last

    def save(self):
        with self.lock:
            snapshot = (list(self.history), list(self.events))
        for path, data in ((self.hist_file, snapshot[0]), (self.events_file, snapshot[1])):
            try:
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                os.replace(tmp, path)
            except Exception:
                pass

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        state = {"cand": None, "n": 0, "ok_n": 0}
        last_save = time.time()
        while True:
            time.sleep(5)
            m = self.get_metrics()
            if not m or m.get("booting"):
                continue
            now = int(time.time() * 1000)
            gw_ok = m.get("ping") is not None
            net_ok = tcp_ok("1.1.1.1", 443) or tcp_ok("8.8.8.8", 443) or tcp_ok("9.9.9.9", 443)
            changed = False
            busy = self.is_busy()
            with self.lock:
                # kinds: gateway = router + internet both down, internet = router fine but no internet,
                # lan = router unreachable while internet works (typically a VPN / firewall blocking the LAN)
                kind = None if (gw_ok and net_ok) else ("lan" if net_ok else ("internet" if gw_ok else "gateway"))
                open_ev = next((e for e in reversed(self.events) if e["end"] is None), None)
                if busy:
                    state.update({"cand": None, "n": 0})  # heavy work in progress: do not judge
                elif kind is None:
                    state.update({"cand": None, "n": 0, "ok_n": state["ok_n"] + 1})
                    if open_ev and state["ok_n"] >= 2:
                        open_ev["end"] = now
                        changed = True
                else:
                    state["ok_n"] = 0
                    state["n"] = state["n"] + 1 if kind == state["cand"] else 1
                    state["cand"] = kind
                    if state["n"] >= 4:
                        if open_ev and open_ev["kind"] != kind:
                            open_ev["end"] = now
                            open_ev = None
                            changed = True
                        if not open_ev:
                            self.events.append({"kind": kind, "start": now - state["n"] * 5000, "end": None})
                            changed = True
                self.events = self.events[-200:]
                tr = m.get("traffic", {})
                self.history.append([now, m.get("signalPct", 0), m["ping"] if gw_ok else -1,
                                     round(tr.get("rxRate", 0)), round(tr.get("txRate", 0)),
                                     1 if net_ok else 0])
            if changed or time.time() - last_save > 120:
                self.save()
                last_save = time.time()
    def series(self, hours):
        cutoff = int(time.time() * 1000) - int(hours * 3600 * 1000)
        with self.lock:
            pts = [p for p in self.history if p[0] >= cutoff]
        return downsample(pts, 240)

    def csv_text(self):
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["time", "signal_pct", "router_ping_ms", "download_bytes_per_s",
                    "upload_bytes_per_s", "internet_ok"])
        with self.lock:
            rows = list(self.history)
        for p in rows:
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p[0] / 1000)),
                        p[1], "" if p[2] < 0 else p[2], p[3], p[4], p[5]])
        return out.getvalue()

    def recent_events(self):
        with self.lock:
            return list(reversed(self.events[-50:]))


# --------------------------------------------------------------------------- nearby Wi-Fi channels
def trigger_win_wlan_scan():
    """Trigger a real hardware Wi-Fi radio scan via wlanapi.WlanScan so Windows refreshes nearby APs."""
    try:
        wlan = ctypes.windll.wlanapi
        neg = ctypes.c_uint32()
        h = ctypes.c_void_p()
        if wlan.WlanOpenHandle(2, None, ctypes.byref(neg), ctypes.byref(h)) != 0:
            return
        try:
            lst = ctypes.c_void_p()
            if wlan.WlanEnumInterfaces(h, None, ctypes.byref(lst)) == 0:
                try:
                    cnt = ctypes.c_uint32.from_address(lst.value).value
                    if cnt > 0:
                        guid = (ctypes.c_ubyte * 16).from_address(lst.value + 8)
                        if wlan.WlanScan(h, guid, None, None, None) == 0:
                            time.sleep(2.2)
                finally:
                    wlan.WlanFreeMemory(lst)
        finally:
            wlan.WlanCloseHandle(h, None)
    except Exception:
        pass


def scan_wifi_networks(run, is_win, our_ssid="", our_bssid="", our_channel=None):
    nets = []
    blocked = False
    if is_win:
        trigger_win_wlan_scan()
        out = run(["netsh", "wlan", "show", "networks", "mode=bssid"], 12)
        cur, ssid, auth = None, "", ""
        for line in out.splitlines():
            m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
            if m:
                ssid = m.group(1).strip()
                auth = ""
                continue
            m = re.match(r"^\s*Authentication\s*:\s*(.+)$", line, re.I)
            if m:
                auth = m.group(1).strip()
                continue
            m = re.match(r"^\s*BSSID\s+\d+\s*:\s*([0-9a-f:]{17})", line, re.I)
            if m:
                cur = {"ssid": ssid, "auth": auth, "bssid": m.group(1).upper(), "signal": 0, "channel": 0}
                nets.append(cur)
                continue
            if cur is not None:
                m = re.match(r"^\s*Signal\s*:\s*(\d+)%", line)
                if m:
                    cur["signal"] = int(m.group(1))
                m = re.match(r"^\s*Channel\s*:\s*(\d+)", line)
                if m:
                    cur["channel"] = int(m.group(1))
        if not nets and ("location" in out.lower() or "error 5" in out.lower() or "elevation" in out.lower()):
            blocked = True
    else:
        out = run(["nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL", "dev", "wifi", "list", "--rescan", "auto"], 20)
        for line in out.splitlines():
            parts = re.split(r"(?<!\\):", line)
            if len(parts) >= 4 and parts[2].isdigit():
                nets.append({
                    "bssid": parts[0].replace("\\:", ":").upper(),
                    "ssid": parts[1].replace("\\:", ":"),
                    "channel": int(parts[2]),
                    "signal": int(parts[3]) if parts[3].isdigit() else 0,
                })

    our_bssid_u = (our_bssid or "").upper()
    our_ssid_l = (our_ssid or "").strip().lower()
    cleaned = []
    for n in nets:
        if n["channel"] <= 0:
            continue
        is_ours = (our_bssid_u and n.get("bssid", "").upper() == our_bssid_u) or (
            our_ssid_l and n.get("ssid", "").strip().lower() == our_ssid_l and (
                our_channel is None or n["channel"] == our_channel
            )
        )
        band = "5" if n["channel"] > 14 else "2.4"
        overlaps_us = False
        if not is_ours and our_channel:
            if band == "2.4" and our_channel <= 14:
                overlaps_us = abs(n["channel"] - our_channel) <= 3
            elif band == "5" and our_channel > 14:
                overlaps_us = n["channel"] == our_channel
        net_auth = n.get("auth", "")
        is_open = bool(net_auth and net_auth.lower() in ("open", "none", "--"))
        cleaned.append({
            "ssid": n["ssid"],
            "bssid": n.get("bssid", ""),
            "auth": net_auth,
            "isOpen": is_open,
            "signal": n["signal"],
            "channel": n["channel"],
            "band": band,
            "isOurs": bool(is_ours),
            "overlapsUs": bool(overlaps_us),
        })

    cleaned.sort(key=lambda x: (not x["isOurs"], -x["signal"]))
    neighbors = [n for n in cleaned if not n["isOurs"]]

    scores24 = {c: 0.0 for c in range(1, 14)}
    counts24 = {c: 0 for c in range(1, 14)}
    counts5 = {c: 0 for c in (36, 40, 44, 48, 149, 153, 157, 161)}
    for n in neighbors:
        ch = n["channel"]
        if ch <= 14:
            if ch in counts24:
                counts24[ch] += 1
            for c in scores24:
                scores24[c] += n["signal"] * max(0.0, 1.0 - abs(c - ch) / 4.5)
        elif ch in counts5:
            counts5[ch] += 1

    # Prefer keeping our current channel if it has zero neighbor interference
    if our_channel and our_channel <= 14 and scores24.get(our_channel, 1) == 0:
        rec24 = our_channel
    else:
        rec24 = min((1, 6, 11), key=lambda c: scores24[c])

    if our_channel and our_channel in counts5 and counts5[our_channel] == 0:
        rec5 = our_channel
    else:
        rec5 = min(counts5, key=lambda c: counts5[c])

    overlapping_count = sum(1 for n in neighbors if n["overlapsUs"])
    open_nets = [n for n in cleaned if n["isOpen"] and not n["isOurs"]]
    free5 = [c for c, cnt in counts5.items() if cnt == 0]
    free24 = sorted([c for c, cnt in counts24.items() if cnt == 0], key=lambda c: scores24[c])
    return {
        "blocked": blocked,
        "networks": cleaned,
        "neighborCount": len(neighbors),
        "overlappingCount": overlapping_count,
        "openCount": len(open_nets),
        "bestOpen": open_nets[0] if open_nets else None,
        "free24": free24[:4],
        "free5": free5,
        "scores24": {str(k): round(v) for k, v in scores24.items()},
        "counts24": {str(k): v for k, v in counts24.items()},
        "counts5": {str(k): v for k, v in counts5.items()},
        "rec24": rec24,
        "rec5": rec5,
    }


# --------------------------------------------------------------------------- Wake-on-LAN
def send_wol(mac, local_ip):
    raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", mac))
    if len(raw) != 6:
        raise ValueError("bad mac")
    packet = b"\xff" * 6 + raw * 16
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if local_ip:
            sock.bind((local_ip, 0))
        targets = ["255.255.255.255"]
        if local_ip:
            targets.append(local_ip.rsplit(".", 1)[0] + ".255")
        for addr in targets:
            for port in (9, 7):
                sock.sendto(packet, (addr, port))
    finally:
        sock.close()


# --------------------------------------------------------------------------- live security audit
def run_security_audit(run, run_ps, is_win, net_info, devices):
    checks = []

    # 1. Wi-Fi encryption (Auth + Cipher)
    if is_win:
        wlan = run(["netsh", "wlan", "show", "interfaces"], 5)
        auth_m = re.search(r"^\s*Authentication\s*:\s*(.+)$", wlan, re.M | re.I)
        ciph_m = re.search(r"^\s*Cipher\s*:\s*(.+)$", wlan, re.M | re.I)
        auth = auth_m.group(1).strip() if auth_m else ""
        ciph = ciph_m.group(1).strip() if ciph_m else ""
        if auth:
            strong = any(k in auth.upper() for k in ("WPA2", "WPA3")) and "TKIP" not in ciph.upper()
            checks.append({
                "id": "wifi_enc",
                "status": "ok" if strong else "bad",
                "detail": f"{auth} · {ciph}" if ciph else auth,
            })
        else:
            checks.append({"id": "wifi_enc", "status": "warn", "detail": "Location off / unknown"})
    else:
        checks.append({"id": "wifi_enc", "status": "ok", "detail": "Linux WLAN"})

    # 2. Firewall + Proxy + DNS (Windows)
    if is_win:
        ps = r"""
$ErrorActionPreference='SilentlyContinue'
$fw = Get-NetFirewallProfile | Select-Object Name,Enabled
$pr = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL
$dns = (Get-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4).ServerAddresses
[pscustomobject]@{
  fwOff = @($fw | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name)
  proxy = [bool]($pr.ProxyEnable -eq 1 -or $pr.AutoConfigURL)
  proxyVal = if ($pr.ProxyServer) { $pr.ProxyServer } elseif ($pr.AutoConfigURL) { $pr.AutoConfigURL } else { '' }
  dns = @($dns)
} | ConvertTo-Json -Compress
"""
        try:
            d = json.loads(run_ps(ps, 8) or "{}")
        except Exception:
            d = {}
        fw_off = d.get("fwOff") or []
        if isinstance(fw_off, str):
            fw_off = [fw_off]
        checks.append({
            "id": "firewall",
            "status": "bad" if fw_off else "ok",
            "detail": ", ".join(fw_off) if fw_off else "Domain · Private · Public",
        })
        checks.append({
            "id": "proxy",
            "status": "warn" if d.get("proxy") else "ok",
            "detail": d.get("proxyVal") or "Direct",
        })
        dns_list = d.get("dns") or []
        if isinstance(dns_list, str):
            dns_list = [dns_list]
        dns_str = ", ".join(dns_list) if dns_list else "Auto"
        private_dns = any(x.startswith(("192.168.", "10.", "172.")) for x in dns_list)
        checks.append({
            "id": "dns",
            "status": "warn" if private_dns else "ok",
            "detail": dns_str,
        })
    else:
        checks.append({"id": "firewall", "status": "ok", "detail": "Linux"})

    # 3. ARP Spoofing check (duplicate gateway MAC)
    gw = (net_info or {}).get("gateway", "")
    gw_mac = ""
    dup_ips = []
    for dev in (devices or []):
        if dev.get("ip") == gw and dev.get("mac"):
            gw_mac = dev["mac"]
    if gw_mac:
        dup_ips = [dev["ip"] for dev in (devices or []) if dev.get("mac") == gw_mac and dev.get("ip") != gw]
    checks.append({
        "id": "arp",
        "status": "bad" if dup_ips else "ok",
        "detail": ", ".join(dup_ips) if dup_ips else (gw_mac or gw or "OK"),
    })

    # 4. Risky open ports on scanned devices
    findings = security_findings(devices or [])
    high_or_med = [f for f in findings if f["severity"] in ("high", "medium")]
    checks.append({
        "id": "ports",
        "status": "bad" if high_or_med else "ok",
        "detail": ", ".join(f'{f["ip"]}:{f["port"]} ({f["code"]})' for f in high_or_med) if high_or_med else "0",
    })

    return {"checks": checks, "findings": findings, "ts": int(time.time() * 1000)}
