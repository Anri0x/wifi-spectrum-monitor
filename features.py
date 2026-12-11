"""Feature engines for Wi-Fi Monitor multi-page suite (standard library only).

Includes:
  1. Smart Network Doctor (root-cause classifier & multi-layer live diagnostics)
  2. ISP Evidence Report (contract audit, outage proof & SLA verification)
  3. Interactive Floorplan Heatmap (RF wall attenuation & optimal router/repeater advisor)
  4. Guest Wi-Fi QR Studio (local Wi-Fi credential reader & ISO QR generator)
  5. Gaming & Video-Call Stability Center (live jitter, regional game ping & bufferbloat A+..F)
  6. DNS Speed Benchmark (raw RFC 1035 UDP wire-protocol DNS benchmark)
"""
import json
import math
import os
import random
import re
import socket
import statistics
import struct
import threading
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

import extras
import qrcode_gen

_FILE_LOCK = threading.Lock()
_UA = {"User-Agent": "Mozilla/5.0 WiFi-Monitor/4.0"}


# --------------------------------------------------------------------------- JSON atomic persistence
def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def _write_json(path, data):
    with _FILE_LOCK:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, path)


# --------------------------------------------------------------------------- Multi-sample latency & jitter
def tcp_probe_ms(host, port=443, timeout=1.2):
    """Measure single TCP handshake RTT in ms (counts SYN->SYN-ACK or SYN->RST)."""
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return round((time.perf_counter() - t0) * 1000.0, 1)
    except ConnectionRefusedError:
        return round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception:
        return None
    finally:
        sock.close()


def calc_latency_stats(samples_ms, total_sent):
    """Compute min, avg, max, p95, RFC-style jitter, and packet loss % from valid RTT samples."""
    valid = [float(x) for x in samples_ms if x is not None and x >= 0]
    sent = max(1, int(total_sent))
    loss_pct = round((sent - len(valid)) * 100.0 / sent, 1)
    if not valid:
        return {
            "sent": sent, "received": 0, "lossPct": 100.0,
            "minMs": None, "avgMs": None, "maxMs": None, "jitterMs": None,
            "samples": [],
        }
    diffs = [abs(valid[i] - valid[i - 1]) for i in range(1, len(valid))]
    jitter = round(sum(diffs) / len(diffs), 1) if diffs else 0.0
    return {
        "sent": sent,
        "received": len(valid),
        "lossPct": loss_pct,
        "minMs": round(min(valid), 1),
        "avgMs": round(sum(valid) / len(valid), 1),
        "maxMs": round(max(valid), 1),
        "jitterMs": jitter,
        "samples": [round(v, 1) for v in valid],
    }


def probe_host_series(host, port=443, count=5, timeout=1.1, pause=0.05):
    """Run `count` sequential TCP RTT measurements to `host:port`."""
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return calc_latency_stats([], count)
    samples = []
    for i in range(count):
        ms = tcp_probe_ms(ip, port=port, timeout=timeout)
        samples.append(ms)
        if i + 1 < count and pause > 0:
            time.sleep(pause)
    res = calc_latency_stats(samples, count)
    res["resolvedIp"] = ip
    return res


def probe_gateway_series(gateway, run_fn, is_win, count=5):
    """Measure multi-sample RTT, jitter & loss to the local router."""
    if not gateway:
        return calc_latency_stats([], count)
    samples = []
    if is_win:
        out = run_fn(["ping", "-n", str(count), "-w", "750", gateway], timeout=max(5, count + 2))
        for m in re.finditer(r"[=<]\s*(\d+)\s*ms", out, re.I):
            samples.append(float(m.group(1)))
    else:
        out = run_fn(["ping", "-c", str(count), "-i", "0.2", "-W", "1", gateway], timeout=max(5, count + 2))
        for m in re.finditer(r"time[=<]([\d.]+)", out):
            samples.append(float(m.group(1)))
    if not samples:
        # Fallback to rapid TCP probes on common router ports (80, 443, 53)
        for _ in range(count):
            ms = None
            for p in (80, 443, 53):
                ms = tcp_probe_ms(gateway, port=p, timeout=0.6)
                if ms is not None:
                    break
            samples.append(ms)
    return calc_latency_stats(samples, count)


# --------------------------------------------------------------------------- 6. DNS Wire Protocol & Benchmark
PUBLIC_DNS_SERVERS = [
    {"id": "cloudflare", "name": "Cloudflare", "ip": "1.1.1.1", "secondary": "1.0.0.1", "tag": "fast_privacy"},
    {"id": "cloudflare_alt", "name": "Cloudflare Secondary", "ip": "1.0.0.1", "secondary": "1.1.1.1", "tag": "fast_privacy"},
    {"id": "google", "name": "Google Public DNS", "ip": "8.8.8.8", "secondary": "8.8.4.4", "tag": "global"},
    {"id": "quad9", "name": "Quad9 Security", "ip": "9.9.9.9", "secondary": "149.112.112.112", "tag": "malware_block"},
    {"id": "adguard", "name": "AdGuard DNS", "ip": "94.140.14.14", "secondary": "94.140.15.15", "tag": "ad_block"},
    {"id": "opendns", "name": "Cisco OpenDNS", "ip": "208.67.222.222", "secondary": "208.67.220.220", "tag": "reliable"},
    {"id": "cleanbrowsing", "name": "CleanBrowsing", "ip": "185.228.168.9", "secondary": "185.228.169.9", "tag": "family_safe"},
]

DNS_TEST_DOMAINS = [
    "cloudflare.com",
    "google.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "apple.com",
]


def build_dns_query(domain, txid=None):
    """Construct an RFC 1035 UDP DNS A-record query packet."""
    if txid is None:
        txid = random.randint(1, 0xFFFF)
    # Header: ID, Flags (0x0100 = standard query + recursion desired), QDCOUNT=1, AN=0, NS=0, AR=0
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in domain.strip(".").split("."):
        enc = label.encode("idna")
        if not enc or len(enc) > 63:
            raise ValueError("Invalid DNS label")
        qname.append(len(enc))
        qname.extend(enc)
    qname.append(0)
    question = bytes(qname) + struct.pack("!HH", 1, 1)  # QTYPE=A (1), QCLASS=IN (1)
    return txid, header + question


def parse_dns_response(packet, expected_txid):
    """Validate and decode basic header fields from an RFC 1035 DNS reply."""
    if not packet or len(packet) < 12:
        return {"ok": False, "error": "short_packet"}
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != (expected_txid & 0xFFFF):
        return {"ok": False, "error": "txid_mismatch"}
    is_resp = bool(flags & 0x8000)
    rcode = flags & 0x000F
    if not is_resp:
        return {"ok": False, "error": "not_response"}
    return {
        "ok": rcode in (0, 3),  # NOERROR (0) or NXDOMAIN (3) both prove valid DNS resolution
        "rcode": rcode,
        "answers": ancount,
        "questions": qdcount,
    }


def dns_udp_probe(server_ip, domain="cloudflare.com", timeout=1.3):
    """Send a single UDP port-53 DNS query and return RTT in ms (or None on timeout)."""
    txid, pkt = build_dns_query(domain)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(pkt, (server_ip, 53))
        data, _ = sock.recvfrom(1024)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        parsed = parse_dns_response(data, txid)
        return elapsed if parsed.get("ok") else None
    except Exception:
        return None
    finally:
        sock.close()


def detect_system_dns(run_fn, run_ps_fn, is_win, iface_name=""):
    """Detect currently configured IPv4 DNS server(s) on Windows or Linux."""
    found = []
    if is_win:
        alias = (iface_name or "Wi-Fi").replace("'", "''")
        ps = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$d=(Get-DnsClientServerAddress -InterfaceAlias '{alias}' -AddressFamily IPv4).ServerAddresses;"
            "if(-not $d){$d=(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses}).ServerAddresses};"
            "$d | Select-Object -Unique | ConvertTo-Json -Compress"
        )
        raw = run_ps_fn(ps, 6) if run_ps_fn else ""
        try:
            parsed = json.loads(raw) if raw else []
            if isinstance(parsed, str):
                parsed = [parsed]
            for ip in parsed:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", str(ip)):
                    found.append(str(ip))
        except Exception:
            pass
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = re.match(r"^\s*nameserver\s+(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        found.append(m.group(1))
        except Exception:
            pass
        if (not found or found == ["127.0.0.53"]) and run_fn:
            out = run_fn(["resolvectl", "status"], 4)
            for m in re.finditer(r"DNS Servers:\s*(\d+\.\d+\.\d+\.\d+)", out):
                if m.group(1) not in found:
                    found.append(m.group(1))
    # Deduplicate preserving order
    dedup = []
    for ip in found:
        if ip not in dedup:
            dedup.append(ip)
    return dedup[:3]


def run_dns_benchmark(run_fn, run_ps_fn, is_win, iface_name="", custom_dns=""):
    """Benchmark current system DNS + major public DNS resolvers over UDP port 53."""
    sys_dns = detect_system_dns(run_fn, run_ps_fn, is_win, iface_name)
    candidates = []
    seen_ips = set()

    for idx, ip in enumerate(sys_dns[:2]):
        seen_ips.add(ip)
        candidates.append({
            "id": f"system_{idx + 1}",
            "name": "Current System / ISP DNS" if idx == 0 else "System Secondary DNS",
            "ip": ip,
            "secondary": sys_dns[1] if idx == 0 and len(sys_dns) > 1 else "",
            "tag": "current",
            "isCurrent": True,
        })

    if custom_dns and re.match(r"^\d+\.\d+\.\d+\.\d+$", custom_dns.strip()):
        cip = custom_dns.strip()
        if cip not in seen_ips:
            seen_ips.add(cip)
            candidates.append({
                "id": "custom",
                "name": f"Custom DNS ({cip})",
                "ip": cip,
                "secondary": "",
                "tag": "custom",
                "isCurrent": cip in sys_dns,
            })

    for srv in PUBLIC_DNS_SERVERS:
        entry = dict(srv)
        entry["isCurrent"] = srv["ip"] in sys_dns
        if srv["ip"] in seen_ips:
            # Merge metadata if system DNS already uses this public resolver
            for c in candidates:
                if c["ip"] == srv["ip"]:
                    c["name"] = f'{srv["name"]} (Current)'
                    c["secondary"] = srv["secondary"]
                    c["tag"] = srv["tag"]
            continue
        seen_ips.add(srv["ip"])
        candidates.append(entry)

    # Include an uncached query round alongside cached popular domains
    uncached = f"bench-{int(time.time() * 1000) % 1000000}.cloudflare.com"
    domains = list(DNS_TEST_DOMAINS) + [uncached]

    def bench_one(srv):
        samples = []
        for dom in domains:
            ms = dns_udp_probe(srv["ip"], dom, timeout=1.2)
            samples.append(ms)
        valid = sorted(x for x in samples if x is not None)
        ok_pct = round(len(valid) * 100.0 / len(domains), 1)
        if not valid:
            return dict(srv, ok=False, avgMs=None, medianMs=None, minMs=None, maxMs=None,
                        p95Ms=None, successPct=0.0, samples=[])
        p95_idx = min(len(valid) - 1, max(0, math.ceil(len(valid) * 0.95) - 1))
        return dict(
            srv,
            ok=True,
            avgMs=round(sum(valid) / len(valid), 1),
            medianMs=round(statistics.median(valid), 1),
            minMs=round(valid[0], 1),
            maxMs=round(valid[-1], 1),
            p95Ms=round(valid[p95_idx], 1),
            successPct=ok_pct,
            samples=valid,
        )

    with ThreadPoolExecutor(max_workers=min(10, max(1, len(candidates)))) as pool:
        results = list(pool.map(bench_one, candidates))

    # Sort reachable servers by (avgMs, medianMs), unreachable at bottom
    results.sort(key=lambda r: (not r["ok"], r["avgMs"] if r["avgMs"] is not None else 99999.0))
    for rank, r in enumerate(results, 1):
        r["rank"] = rank if r["ok"] else None

    winner = next((r for r in results if r["ok"]), None)
    current_res = next((r for r in results if r.get("isCurrent") and r["ok"]), None)

    speedup_ms = 0.0
    speedup_pct = 0.0
    if winner and current_res and current_res["avgMs"] and winner["ip"] != current_res["ip"]:
        speedup_ms = round(max(0.0, current_res["avgMs"] - winner["avgMs"]), 1)
        if current_res["avgMs"] > 0:
            speedup_pct = round(speedup_ms * 100.0 / current_res["avgMs"], 1)

    iface_disp = iface_name or "Wi-Fi"
    commands = {}
    if winner:
        sec = f",'{winner['secondary']}'" if winner.get("secondary") else ""
        commands = {
            "windows": f"Set-DnsClientServerAddress -InterfaceAlias '{iface_disp}' -ServerAddresses ('{winner['ip']}'{sec})",
            "windowsReset": f"Set-DnsClientServerAddress -InterfaceAlias '{iface_disp}' -ResetServerAddresses",
            "linux": f"nmcli connection modify '{iface_disp}' ipv4.dns '{winner['ip']} {winner.get('secondary', '')}'.strip() && nmcli connection up '{iface_disp}'",
        }

    return {
        "ts": int(time.time() * 1000),
        "iface": iface_disp,
        "systemDns": sys_dns,
        "domainsTested": len(domains),
        "winner": winner,
        "current": current_res,
        "speedupMs": speedup_ms,
        "speedupPct": speedup_pct,
        "commands": commands,
        "results": results,
    }


# --------------------------------------------------------------------------- 1. Smart Network Doctor
def classify_doctor(snap):
    """Pure root-cause diagnostic engine from collected multi-layer network telemetry."""
    layers = []
    actions = []
    penalties = 0

    connected = snap.get("status") == "Up" and bool(snap.get("ip"))
    is_wifi = bool(snap.get("isWifi"))
    sig_pct = snap.get("signalPct", -1)
    rssi = snap.get("rssi", -70)
    band = snap.get("band") or ""
    channel = snap.get("channel")
    link_rx = snap.get("linkRx") or 0
    vpn = snap.get("vpn") or ""

    gw = snap.get("gatewayStats") or {}
    isp = snap.get("internetStats") or {}
    dns = snap.get("dnsStats") or {}
    ch = snap.get("channelStats") or {}
    apps = snap.get("appStats") or {}

    if not connected:
        layers.append({"id": "wifi", "status": "bad", "code": "disconnected", "metric": "Offline"})
        actions.append({"code": "reconnect_wifi", "priority": "high", "params": {}})
        return {
            "healthScore": 0,
            "severity": "bad",
            "verdictCode": "no_connection",
            "verdictParams": {},
            "layers": layers,
            "actions": actions,
        }

    # Layer 1: Wi-Fi Signal & Link
    if is_wifi:
        if sig_pct < 42 or (rssi is not None and rssi <= -76):
            layers.append({
                "id": "wifi", "status": "bad", "code": "weak_signal",
                "metric": f"{sig_pct}% ({rssi} dBm)",
            })
            penalties += 35
            actions.append({"code": "move_closer_router", "priority": "high", "params": {"rssi": rssi, "pct": sig_pct}})
        elif sig_pct < 62 or (rssi is not None and rssi <= -68):
            layers.append({
                "id": "wifi", "status": "warn", "code": "fair_signal",
                "metric": f"{sig_pct}% ({rssi} dBm)",
            })
            penalties += 14
            actions.append({"code": "check_walls_5ghz", "priority": "medium", "params": {"rssi": rssi, "band": band}})
        else:
            layers.append({
                "id": "wifi", "status": "ok", "code": "strong_signal",
                "metric": f"{sig_pct}% ({rssi} dBm · {link_rx} Mbps)",
            })
    else:
        layers.append({"id": "wifi", "status": "ok", "code": "wired_link", "metric": f"Ethernet ({link_rx} Mbps)"})

    # Layer 2: Local Router / Gateway
    gw_loss = gw.get("lossPct", 100.0)
    gw_avg = gw.get("avgMs")
    gw_jit = gw.get("jitterMs") or 0.0
    if gw_avg is None or gw_loss >= 50.0:
        if vpn and (isp.get("avgMs") is not None):
            layers.append({"id": "router", "status": "warn", "code": "vpn_blocks_lan", "metric": f"VPN ({vpn})"})
            penalties += 10
            actions.append({"code": "enable_vpn_lan", "priority": "medium", "params": {"vpn": vpn}})
        else:
            layers.append({"id": "router", "status": "bad", "code": "router_unreachable", "metric": f"{gw_loss}% loss"})
            penalties += 45
            actions.append({"code": "reboot_router", "priority": "high", "params": {}})
    elif gw_avg > 35 or gw_jit > 20 or gw_loss > 0:
        layers.append({
            "id": "router", "status": "warn", "code": "router_jitter",
            "metric": f"{gw_avg} ms (jitter {gw_jit} ms · loss {gw_loss}%)",
        })
        penalties += 20
        actions.append({"code": "stabilize_local_wifi", "priority": "high", "params": {"ms": gw_avg, "jitter": gw_jit}})
    else:
        layers.append({
            "id": "router", "status": "ok", "code": "router_fast",
            "metric": f"{gw_avg} ms (jitter {gw_jit} ms)",
        })

    # Layer 3: Wi-Fi Channel Interference
    overlaps = ch.get("overlappingCount", 0)
    rec_ch = ch.get("rec5") if (channel and channel > 14) else ch.get("rec24")
    if is_wifi and overlaps >= 4 and rec_ch and rec_ch != channel:
        layers.append({
            "id": "channel", "status": "warn", "code": "crowded_channel",
            "metric": f"Ch {channel} · {overlaps} overlapping",
        })
        penalties += 15
        actions.append({
            "code": "switch_wifi_channel",
            "priority": "medium",
            "params": {"current": channel, "recommended": rec_ch, "overlaps": overlaps},
        })
    elif is_wifi and channel and channel <= 14 and ch.get("free5"):
        layers.append({
            "id": "channel", "status": "ok", "code": "on_24ghz_5ghz_free",
            "metric": f"2.4 GHz Ch {channel} ({overlaps} overlap)",
        })
        if sig_pct >= 65:
            actions.append({"code": "use_5ghz_band", "priority": "low", "params": {"rec5": ch.get("rec5", 36)}})
    else:
        layers.append({
            "id": "channel", "status": "ok", "code": "clean_channel",
            "metric": f"Ch {channel or 'Auto'} ({overlaps} overlap)",
        })

    # Layer 4: ISP & Internet Backbone
    isp_loss = isp.get("lossPct", 100.0)
    isp_avg = isp.get("avgMs")
    isp_jit = isp.get("jitterMs") or 0.0
    if isp_avg is None or isp_loss >= 40.0:
        layers.append({"id": "isp", "status": "bad", "code": "isp_down", "metric": f"{isp_loss}% loss"})
        penalties += 50
        actions.append({"code": "contact_isp_outage", "priority": "high", "params": {"loss": isp_loss}})
    elif isp_loss >= 5.0:
        layers.append({
            "id": "isp", "status": "bad", "code": "isp_packet_loss",
            "metric": f"{isp_avg} ms · {isp_loss}% loss",
        })
        penalties += 35
        actions.append({"code": "contact_isp_loss", "priority": "high", "params": {"loss": isp_loss, "ms": isp_avg}})
    elif isp_avg > 115 or isp_jit > 35:
        layers.append({
            "id": "isp", "status": "warn", "code": "isp_high_latency",
            "metric": f"{isp_avg} ms (jitter {isp_jit} ms)",
        })
        penalties += 22
        actions.append({"code": "isp_latency_report", "priority": "medium", "params": {"ms": isp_avg, "jitter": isp_jit}})
    else:
        layers.append({
            "id": "isp", "status": "ok", "code": "isp_healthy",
            "metric": f"{isp_avg} ms (0% loss)",
        })

    # Layer 5: DNS Resolution
    sys_dns_ms = dns.get("sysDnsMs")
    fast_dns_ms = dns.get("fastDnsMs")
    if not dns.get("dnsOk"):
        layers.append({"id": "dns", "status": "bad", "code": "dns_failed", "metric": "Timeout"})
        penalties += 35
        actions.append({"code": "switch_to_fast_dns", "priority": "high", "params": {"ip": "1.1.1.1"}})
    elif sys_dns_ms and sys_dns_ms > 110:
        layers.append({"id": "dns", "status": "warn", "code": "dns_slow", "metric": f"{sys_dns_ms} ms"})
        penalties += 14
        actions.append({
            "code": "switch_to_fast_dns",
            "priority": "medium",
            "params": {"ip": dns.get("fastDnsIp", "1.1.1.1"), "currentMs": sys_dns_ms, "fastMs": fast_dns_ms or 18},
        })
    else:
        ms_disp = f"{sys_dns_ms} ms" if sys_dns_ms is not None else "OK"
        layers.append({"id": "dns", "status": "ok", "code": "dns_fast", "metric": ms_disp})

    # Layer 6: Local Bandwidth / Active Processes
    rx_mbps = round((apps.get("rxBytesPerSec") or 0) * 8 / 1e6, 1)
    tx_mbps = round((apps.get("txBytesPerSec") or 0) * 8 / 1e6, 1)
    top_app = apps.get("topProcess") or ""
    top_conns = apps.get("topCount") or 0
    if rx_mbps + tx_mbps > 35.0 or top_conns >= 28:
        layers.append({
            "id": "apps", "status": "warn", "code": "heavy_local_traffic",
            "metric": f"{rx_mbps}↓ / {tx_mbps}↑ Mbps ({top_app or 'Apps'})",
        })
        penalties += 12
        actions.append({
            "code": "pause_background_downloads",
            "priority": "medium",
            "params": {"app": top_app or "system", "mbps": round(rx_mbps + tx_mbps, 1)},
        })
    else:
        layers.append({
            "id": "apps", "status": "ok", "code": "apps_normal",
            "metric": f"{rx_mbps}↓ / {tx_mbps}↑ Mbps",
        })

    # Determine primary root-cause verdict in strict causal order
    gw_healthy = gw_avg is not None and gw_avg <= 25 and gw_loss == 0
    if gw_avg is None and not vpn and isp_avg is None:
        verdict = ("router_unreachable", {})
    elif (isp_avg is None or isp_loss >= 40.0) and (gw_healthy or vpn):
        verdict = ("isp_outage", {"gwMs": gw_avg or 2})
    elif not dns.get("dnsOk") and isp_avg is not None:
        verdict = ("dns_broken", {})
    elif is_wifi and (sig_pct < 42 or (rssi is not None and rssi <= -76)):
        verdict = ("weak_wifi_signal", {"pct": sig_pct, "rssi": rssi})
    elif isp_loss >= 5.0 and gw_healthy:
        verdict = ("isp_packet_loss", {"loss": isp_loss, "gwMs": gw_avg})
    elif not gw_healthy and not vpn and (gw_avg and gw_avg > 35 or gw_loss > 0):
        verdict = ("local_wifi_instability", {"gwMs": gw_avg, "loss": gw_loss})
    elif isp_avg and isp_avg > 115 and gw_healthy:
        verdict = ("isp_high_latency", {"ispMs": isp_avg, "gwMs": gw_avg})
    elif rx_mbps + tx_mbps > 35.0:
        verdict = ("local_bandwidth_hog", {"app": top_app or "App", "mbps": round(rx_mbps + tx_mbps, 1)})
    elif is_wifi and overlaps >= 4 and rec_ch and rec_ch != channel:
        verdict = ("channel_congestion", {"channel": channel, "rec": rec_ch, "overlaps": overlaps})
    elif sys_dns_ms and sys_dns_ms > 110:
        verdict = ("dns_slow", {"ms": sys_dns_ms})
    else:
        verdict = ("healthy", {"gwMs": gw_avg or 1, "ispMs": isp_avg or 15})

    score = max(5, min(100, 100 - penalties))
    if verdict[0] == "healthy":
        score = max(score, 88)
    severity = "good" if score >= 80 else ("warn" if score >= 50 else "bad")

    return {
        "healthScore": score,
        "severity": severity,
        "verdictCode": verdict[0],
        "verdictParams": verdict[1],
        "layers": layers,
        "actions": actions,
    }


def run_doctor(root, metrics, run_fn, run_ps_fn, is_win):
    """Execute live 6-layer network diagnosis and persist result to doctor_history.json."""
    m = metrics or {}
    gw_ip = m.get("gateway") or ""
    iface = m.get("iface") or "Wi-Fi"

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_gw = pool.submit(probe_gateway_series, gw_ip, run_fn, is_win, 4)
        f_cf = pool.submit(probe_host_series, "1.1.1.1", 443, 3, 1.0, 0.03)
        f_gg = pool.submit(probe_host_series, "8.8.8.8", 443, 3, 1.0, 0.03)
        f_dns_cf = pool.submit(dns_udp_probe, "1.1.1.1", "cloudflare.com", 1.2)
        f_ch = pool.submit(
            extras.scan_wifi_networks, run_fn, is_win,
            m.get("ssid", ""), m.get("bssid", ""), m.get("channel")
        )

        sys_dns_ips = detect_system_dns(run_fn, run_ps_fn, is_win, iface)
        sys_dns_ms = dns_udp_probe(sys_dns_ips[0], "google.com", 1.3) if sys_dns_ips else None
        dns_ok = sys_dns_ms is not None
        if not dns_ok:
            try:
                t0 = time.perf_counter()
                socket.gethostbyname("cloudflare.com")
                sys_dns_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                dns_ok = True
            except Exception:
                dns_ok = False

        gw_stats = f_gw.result()
        cf_stats = f_cf.result()
        gg_stats = f_gg.result()
        cf_dns_ms = f_dns_cf.result()
        ch_stats = f_ch.result()

    ext_samples = (cf_stats.get("samples") or []) + (gg_stats.get("samples") or [])
    ext_sent = cf_stats.get("sent", 3) + gg_stats.get("sent", 3)
    isp_stats = calc_latency_stats(ext_samples, ext_sent)

    # Summarise active apps
    conns = m.get("connections") or []
    counts = {}
    for c in conns:
        p = c.get("Process") or "system"
        counts[p] = counts.get(p, 0) + 1
    top_proc, top_cnt = ("", 0)
    if counts:
        top_proc, top_cnt = max(counts.items(), key=lambda kv: kv[1])

    tr = m.get("traffic") or {}
    snap = {
        "status": m.get("status", "Down"),
        "isWifi": m.get("isWifi", False),
        "ip": m.get("ip", ""),
        "gateway": gw_ip,
        "ssid": m.get("ssid", ""),
        "band": m.get("band", ""),
        "channel": m.get("channel"),
        "signalPct": m.get("signalPct", -1),
        "rssi": m.get("rssi"),
        "linkRx": m.get("linkRx", 0),
        "vpn": m.get("vpn", ""),
        "gatewayStats": gw_stats,
        "internetStats": isp_stats,
        "dnsStats": {
            "dnsOk": dns_ok,
            "systemDns": sys_dns_ips,
            "sysDnsMs": sys_dns_ms,
            "fastDnsIp": "1.1.1.1",
            "fastDnsMs": cf_dns_ms,
        },
        "channelStats": {
            "neighborCount": ch_stats.get("neighborCount", 0),
            "overlappingCount": ch_stats.get("overlappingCount", 0),
            "rec24": ch_stats.get("rec24"),
            "rec5": ch_stats.get("rec5"),
            "free5": ch_stats.get("free5", []),
        },
        "appStats": {
            "rxBytesPerSec": tr.get("rxRate", 0),
            "txBytesPerSec": tr.get("txRate", 0),
            "topProcess": top_proc,
            "topCount": top_cnt,
            "totalConnections": len(conns),
        },
    }

    diagnosis = classify_doctor(snap)
    result = dict(diagnosis, ts=int(time.time() * 1000), telemetry=snap)

    hist_path = os.path.join(root, "doctor_history.json")
    hist = _read_json(hist_path, [])
    hist.insert(0, {
        "ts": result["ts"],
        "healthScore": result["healthScore"],
        "severity": result["severity"],
        "verdictCode": result["verdictCode"],
        "verdictParams": result["verdictParams"],
        "gwMs": gw_stats.get("avgMs"),
        "ispMs": isp_stats.get("avgMs"),
        "ispLoss": isp_stats.get("lossPct"),
    })
    _write_json(hist_path, hist[:25])
    result["history"] = hist[:10]
    return result


def get_doctor_history(root):
    return _read_json(os.path.join(root, "doctor_history.json"), [])


# --------------------------------------------------------------------------- 2. ISP Evidence Report
DEFAULT_ISP_PROFILE = {
    "ispName": "",
    "planDown": 100,
    "planUp": 50,
    "customerId": "",
    "notes": "",
}


def load_isp_profile(root):
    prof = dict(DEFAULT_ISP_PROFILE)
    prof.update(_read_json(os.path.join(root, "isp_profile.json"), {}))
    return prof


def save_isp_profile(root, payload):
    prof = load_isp_profile(root)
    if "ispName" in payload:
        prof["ispName"] = str(payload["ispName"] or "").strip()[:80]
    if "planDown" in payload:
        try:
            prof["planDown"] = max(1, min(10000, int(float(payload["planDown"]))))
        except Exception:
            pass
    if "planUp" in payload:
        try:
            prof["planUp"] = max(1, min(10000, int(float(payload["planUp"]))))
        except Exception:
            pass
    if "customerId" in payload:
        prof["customerId"] = str(payload["customerId"] or "").strip()[:60]
    if "notes" in payload:
        prof["notes"] = str(payload["notes"] or "").strip()[:400]
    _write_json(os.path.join(root, "isp_profile.json"), prof)
    return prof


def record_speed_run(root, speed_res):
    """Persist completed speed test runs so ISP Evidence Reports have historical proof."""
    if not speed_res or not speed_res.get("ok"):
        return
    path = os.path.join(root, "speed_history.json")
    runs = _read_json(path, [])
    isp_info = speed_res.get("isp") or {}
    runs.insert(0, {
        "ts": int(time.time() * 1000),
        "down": speed_res.get("down"),
        "up": speed_res.get("up"),
        "latency": speed_res.get("latency"),
        "isp": isp_info.get("isp", ""),
        "publicIp": isp_info.get("ip", ""),
    })
    _write_json(path, runs[:100])


def build_isp_report(root, recorder, metrics, live_probe=None):
    """Aggregate 24h history, outage events, speed test history & contract SLA compliance."""
    profile = load_isp_profile(root)
    speed_runs = _read_json(os.path.join(root, "speed_history.json"), [])
    now_ms = int(time.time() * 1000)
    cutoff_24h = now_ms - 24 * 3600 * 1000

    pts = recorder.series(24) if recorder else []
    events = recorder.recent_events() if recorder else []
    events_24h = [e for e in events if (e.get("end") or now_ms) >= cutoff_24h]

    # 24h availability & router ping statistics
    total_pts = len(pts)
    net_ok_pts = sum(1 for p in pts if len(p) >= 6 and p[5] == 1)
    uptime_pct = round(net_ok_pts * 100.0 / total_pts, 2) if total_pts else 100.0

    gw_pings = sorted(p[2] for p in pts if len(p) >= 3 and p[2] >= 0)
    avg_gw_ping = round(sum(gw_pings) / len(gw_pings), 1) if gw_pings else (metrics or {}).get("ping")
    p95_gw_ping = gw_pings[min(len(gw_pings) - 1, int(len(gw_pings) * 0.95))] if gw_pings else avg_gw_ping

    isp_outages = []
    gw_outages = []
    isp_down_sec = 0
    total_down_sec = 0
    for ev in events_24h:
        st = max(cutoff_24h, ev.get("start") or now_ms)
        en = ev.get("end") or now_ms
        dur = max(0, round((en - st) / 1000))
        item = {"kind": ev.get("kind"), "start": ev.get("start"), "end": ev.get("end"), "durationSec": dur}
        total_down_sec += dur
        if ev.get("kind") == "internet":
            isp_outages.append(item)
            isp_down_sec += dur
        elif ev.get("kind") == "gateway":
            gw_outages.append(item)

    # Speed delivery vs promised plan
    downs = [r["down"] for r in speed_runs if isinstance(r.get("down"), (int, float))]
    ups = [r["up"] for r in speed_runs if isinstance(r.get("up"), (int, float))]
    plan_down = max(1, profile["planDown"])
    plan_up = max(1, profile["planUp"])

    median_down = round(statistics.median(downs), 1) if downs else None
    avg_down = round(sum(downs) / len(downs), 1) if downs else None
    min_down = round(min(downs), 1) if downs else None
    median_up = round(statistics.median(ups), 1) if ups else None

    down_pct = round(median_down * 100.0 / plan_down, 1) if median_down is not None else None
    up_pct = round(median_up * 100.0 / plan_up, 1) if median_up is not None else None

    detected_isp = next((r.get("isp") for r in speed_runs if r.get("isp")), "")
    public_ip = next((r.get("publicIp") for r in speed_runs if r.get("publicIp")), "")
    if not profile["ispName"] and detected_isp:
        profile["ispName"] = detected_isp

    # SLA & Fault Isolation Verdict
    local_healthy = (avg_gw_ping is not None and avg_gw_ping <= 18) and len(gw_outages) == 0
    live_ext_loss = ((live_probe or {}).get("internet") or {}).get("lossPct", 0.0)

    if (down_pct is not None and down_pct < 55) or len(isp_outages) >= 2 or live_ext_loss >= 5.0:
        sla_status = "breach"
    elif (down_pct is not None and down_pct < 80) or len(isp_outages) == 1 or uptime_pct < 99.0:
        sla_status = "degraded"
    else:
        sla_status = "compliant"

    m = metrics or {}
    return {
        "ts": now_ms,
        "reportId": f"ISP-{time.strftime('%Y%m%d-%H%M', time.localtime())}",
        "profile": profile,
        "detectedIsp": detected_isp,
        "publicIp": public_ip,
        "localNetwork": {
            "ssid": m.get("ssid", ""),
            "band": m.get("band", ""),
            "signalPct": m.get("signalPct"),
            "rssi": m.get("rssi"),
            "linkRxMbps": m.get("linkRx"),
            "gatewayIp": m.get("gateway", ""),
            "avgRouterPingMs": avg_gw_ping,
            "p95RouterPingMs": p95_gw_ping,
            "localHealthy": local_healthy,
        },
        "availability24h": {
            "samples": total_pts,
            "uptimePct": uptime_pct,
            "ispOutageCount": len(isp_outages),
            "gatewayOutageCount": len(gw_outages),
            "ispDowntimeSec": isp_down_sec,
            "totalDowntimeSec": total_down_sec,
            "ispOutages": isp_outages[:15],
            "allEvents": events_24h[:20],
        },
        "speedAudit": {
            "runCount": len(speed_runs),
            "medianDown": median_down,
            "avgDown": avg_down,
            "minDown": min_down,
            "medianUp": median_up,
            "planDown": plan_down,
            "planUp": plan_up,
            "downDeliveryPct": down_pct,
            "upDeliveryPct": up_pct,
            "runs": speed_runs[:15],
        },
        "liveProbe": live_probe,
        "slaStatus": sla_status,
    }


# --------------------------------------------------------------------------- 3. Interactive Floorplan Heatmap
WALL_LOSS_DB = {
    "glass": 2.0,
    "drywall": 3.5,
    "brick": 8.0,
    "concrete": 13.0,
}

DEFAULT_HEATMAP = {
    "width": 900,
    "height": 520,
    "rooms": [
        {"id": "r1", "name": "Living Room", "x": 60, "y": 60, "w": 380, "h": 240},
        {"id": "r2", "name": "Bedroom", "x": 440, "y": 60, "w": 360, "h": 240},
        {"id": "r3", "name": "Kitchen / Study", "x": 60, "y": 300, "w": 380, "h": 170},
        {"id": "r4", "name": "Balcony / Bath", "x": 440, "y": 300, "w": 360, "h": 170},
    ],
    "walls": [
        {"id": "w1", "x1": 440, "y1": 60, "x2": 440, "y2": 470, "material": "brick"},
        {"id": "w2", "x1": 60, "y1": 300, "x2": 800, "y2": 300, "material": "drywall"},
    ],
    "router": {"x": 220, "y": 170},
    "points": [],
    "bgImage": "",
}


def _ccw(ax, ay, bx, by, cx, cy):
    return (cy - ay) * (bx - ax) > (by - ay) * (cx - ax)


def segments_intersect(ax, ay, bx, by, cx, cy, dx, dy):
    """Return True if segment AB intersects segment CD."""
    if max(ax, bx) < min(cx, dx) or max(cx, dx) < min(ax, bx):
        return False
    if max(ay, by) < min(cy, dy) or max(cy, dy) < min(ay, by):
        return False
    return (_ccw(ax, ay, cx, cy, dx, dy) != _ccw(bx, by, cx, cy, dx, dy)) and (
        _ccw(ax, ay, bx, by, cx, cy) != _ccw(ax, ay, bx, by, dx, dy)
    )


def wall_attenuation_between(ax, ay, bx, by, walls):
    """Sum RF attenuation (dB) of all walls crossed between point A and point B."""
    loss = 0.0
    for w in walls or []:
        if segments_intersect(ax, ay, bx, by, w["x1"], w["y1"], w["x2"], w["y2"]):
            loss += WALL_LOSS_DB.get(w.get("material", "drywall"), 4.0)
    return loss


def predict_rssi_from_source(sx, sy, tx, ty, walls, px_per_meter=48.0, tx_ref_dbm=-36.0):
    """Log-distance path-loss + wall-crossing RF propagation model."""
    dist_px = math.hypot(tx - sx, ty - sy)
    dist_m = max(0.6, dist_px / px_per_meter)
    free_loss = 20.0 * math.log10(dist_m) * 1.35
    w_loss = wall_attenuation_between(sx, sy, tx, ty, walls)
    return round(max(-95.0, min(-30.0, tx_ref_dbm - free_loss - w_loss)), 1)


def estimate_field_rssi(x, y, points, router, walls):
    """Combine real measured points (wall-aware IDW) with router propagation model."""
    if not points and not router:
        return -65.0
    if not points and router:
        return predict_rssi_from_source(router["x"], router["y"], x, y, walls)

    num = 0.0
    den = 0.0
    for p in points:
        d = math.hypot(x - p["x"], y - p["y"])
        if d < 6.0:
            return float(p["rssi"])
        cross_loss = wall_attenuation_between(p["x"], p["y"], x, y, walls)
        eff_d = d + cross_loss * 18.0
        w = 1.0 / ((eff_d / 55.0) ** 2.1)
        adj_rssi = float(p["rssi"]) - cross_loss * 0.45
        num += w * adj_rssi
        den += w

    if router:
        model_rssi = predict_rssi_from_source(router["x"], router["y"], x, y, walls)
        rw = 0.18
        num += rw * model_rssi
        den += rw

    return round(max(-95.0, min(-30.0, num / den)), 1)


def analyze_heatmap(state):
    """Compute coverage breakdown, dead zones, and optimal router & repeater positions."""
    w = max(300, int(state.get("width") or 900))
    h = max(240, int(state.get("height") or 520))
    rooms = state.get("rooms") or []
    walls = state.get("walls") or []
    points = state.get("points") or []
    router = state.get("router")

    # Determine interior bounding area from rooms or measured points
    if rooms:
        min_x = max(20, min(int(r["x"]) for r in rooms))
        min_y = max(20, min(int(r["y"]) for r in rooms))
        max_x = min(w - 20, max(int(r["x"] + r["w"]) for r in rooms))
        max_y = min(h - 20, max(int(r["y"] + r["h"]) for r in rooms))
    elif points:
        min_x = max(30, min(int(p["x"]) for p in points) - 60)
        min_y = max(30, min(int(p["y"]) for p in points) - 60)
        max_x = min(w - 30, max(int(p["x"]) for p in points) + 60)
        max_y = min(h - 30, max(int(p["y"]) for p in points) + 60)
    else:
        min_x, min_y, max_x, max_y = 60, 60, w - 60, h - 60

    if max_x <= min_x + 40:
        min_x, max_x = 50, w - 50
    if max_y <= min_y + 40:
        min_y, max_y = 50, h - 50

    cols, rows = 16, 10
    step_x = (max_x - min_x) / float(cols)
    step_y = (max_y - min_y) / float(rows)

    sample_cells = []
    for gy in range(rows):
        cy = round(min_y + (gy + 0.5) * step_y)
        for gx in range(cols):
            cx = round(min_x + (gx + 0.5) * step_x)
            if rooms:
                inside = any(r["x"] <= cx <= r["x"] + r["w"] and r["y"] <= cy <= r["y"] + r["h"] for r in rooms)
                if not inside:
                    continue
            val = estimate_field_rssi(cx, cy, points, router, walls)
            sample_cells.append((cx, cy, val))

    if not sample_cells:
        sample_cells = [(w // 2, h // 2, -60.0)]

    rssis = [c[2] for c in sample_cells]
    total = len(rssis)
    good = sum(1 for v in rssis if v >= -67.0)
    fair = sum(1 for v in rssis if -75.0 <= v < -67.0)
    dead = sum(1 for v in rssis if v < -75.0)
    dead_pct = round(dead * 100.0 / total, 1)

    weakest_pt = min(points, key=lambda p: p.get("rssi", 0)) if points else None

    # Optimal Router Placement search over interior candidates
    cand_coords = [(c[0], c[1]) for c in sample_cells[::2]] or [(w // 2, h // 2)]
    eval_targets = [(c[0], c[1]) for c in sample_cells]
    best_router = None
    best_router_score = -1e9
    for rx, ry in cand_coords:
        sim = [predict_rssi_from_source(rx, ry, tx, ty, walls) for tx, ty in eval_targets]
        sim_avg = sum(sim) / len(sim)
        sim_min = min(sim)
        sim_dead = sum(1 for v in sim if v < -75.0)
        # Reward high minimum floor & low dead zones as well as mean signal
        score = sim_avg + sim_min * 0.55 - sim_dead * 1.5
        if score > best_router_score:
            best_router_score = score
            best_router = {
                "x": rx,
                "y": ry,
                "expectedAvgRssi": round(sim_avg, 1),
                "expectedDeadZonePct": round(sim_dead * 100.0 / len(sim), 1),
            }

    # Optimal Mesh / Repeater Advisor if dead zones exist
    opt_repeater = None
    active_router = router or best_router
    dead_cells = [(cx, cy, val) for cx, cy, val in sample_cells if val < -73.0]
    if active_router and (dead_cells or (weakest_pt and weakest_pt.get("rssi", 0) < -72)):
        best_rep_score = -1e9
        for mx, my in cand_coords:
            backhaul = predict_rssi_from_source(active_router["x"], active_router["y"], mx, my, walls)
            if backhaul < -69.0 or math.hypot(mx - active_router["x"], my - active_router["y"]) < 75:
                continue
            combined = [
                max(
                    estimate_field_rssi(tx, ty, points, active_router, walls),
                    predict_rssi_from_source(mx, my, tx, ty, walls, tx_ref_dbm=-39.0),
                )
                for tx, ty in eval_targets
            ]
            new_dead = sum(1 for v in combined if v < -75.0)
            score = (sum(combined) / len(combined)) - new_dead * 2.0 + (backhaul + 70) * 0.25
            if score > best_rep_score:
                best_rep_score = score
                opt_repeater = {
                    "x": mx,
                    "y": my,
                    "backhaulRssi": backhaul,
                    "newDeadZonePct": round(new_dead * 100.0 / len(combined), 1),
                }

    return {
        "stats": {
            "pointCount": len(points),
            "avgRssi": round(sum(rssis) / total, 1),
            "minRssi": round(min(rssis), 1),
            "maxRssi": round(max(rssis), 1),
            "goodCoveragePct": round(good * 100.0 / total, 1),
            "fairCoveragePct": round(fair * 100.0 / total, 1),
            "deadZonePct": dead_pct,
            "weakestPoint": weakest_pt,
        },
        "optimalRouter": best_router,
        "optimalRepeater": opt_repeater,
    }


def load_heatmap(root):
    data = _read_json(os.path.join(root, "heatmap.json"), None)
    if not data or not isinstance(data, dict):
        data = json.loads(json.dumps(DEFAULT_HEATMAP))
    analysis = analyze_heatmap(data)
    return {"heatmap": data, "analysis": analysis}


def save_heatmap(root, payload):
    cur = _read_json(os.path.join(root, "heatmap.json"), json.loads(json.dumps(DEFAULT_HEATMAP)))
    if not isinstance(payload, dict):
        raise ValueError("invalid heatmap payload")

    for dim in ("width", "height"):
        if dim in payload:
            cur[dim] = max(240, min(2000, int(payload[dim])))

    if "rooms" in payload and isinstance(payload["rooms"], list):
        clean_rooms = []
        for idx, r in enumerate(payload["rooms"][:30]):
            clean_rooms.append({
                "id": str(r.get("id") or f"r{idx + 1}")[:24],
                "name": str(r.get("name") or f"Room {idx + 1}")[:40],
                "x": round(float(r.get("x", 0)), 1),
                "y": round(float(r.get("y", 0)), 1),
                "w": max(20.0, round(float(r.get("w", 100)), 1)),
                "h": max(20.0, round(float(r.get("h", 100)), 1)),
            })
        cur["rooms"] = clean_rooms

    if "walls" in payload and isinstance(payload["walls"], list):
        clean_walls = []
        for idx, w in enumerate(payload["walls"][:80]):
            mat = w.get("material", "drywall")
            if mat not in WALL_LOSS_DB:
                mat = "drywall"
            clean_walls.append({
                "id": str(w.get("id") or f"w{idx + 1}")[:24],
                "x1": round(float(w.get("x1", 0)), 1),
                "y1": round(float(w.get("y1", 0)), 1),
                "x2": round(float(w.get("x2", 0)), 1),
                "y2": round(float(w.get("y2", 0)), 1),
                "material": mat,
            })
        cur["walls"] = clean_walls

    if "router" in payload:
        rt = payload["router"]
        if isinstance(rt, dict) and "x" in rt and "y" in rt:
            cur["router"] = {"x": round(float(rt["x"]), 1), "y": round(float(rt["y"]), 1)}
        elif rt is None:
            cur["router"] = None

    if "points" in payload and isinstance(payload["points"], list):
        clean_pts = []
        for idx, p in enumerate(payload["points"][:150]):
            clean_pts.append({
                "id": str(p.get("id") or f"p{idx + 1}")[:28],
                "x": round(float(p.get("x", 0)), 1),
                "y": round(float(p.get("y", 0)), 1),
                "label": str(p.get("label") or "")[:36],
                "rssi": int(round(float(p.get("rssi", -65)))),
                "signalPct": int(round(float(p.get("signalPct", 70)))),
                "ping": p.get("ping"),
                "linkMbps": p.get("linkMbps", 0),
                "ts": int(p.get("ts") or int(time.time() * 1000)),
            })
        cur["points"] = clean_pts

    if "bgImage" in payload:
        bg = str(payload.get("bgImage") or "")
        if len(bg) <= 2_600_000 and (not bg or bg.startswith("data:image/")):
            cur["bgImage"] = bg

    _write_json(os.path.join(root, "heatmap.json"), cur)
    return {"ok": True, "heatmap": cur, "analysis": analyze_heatmap(cur)}


# --------------------------------------------------------------------------- 4. Guest Wi-Fi QR Studio
def get_wifi_credentials(run_fn, is_win, current_ssid=""):
    """Read current Wi-Fi SSID, auth type, and saved password locally from OS profile."""
    ssid = (current_ssid or "").strip()
    auth = "WPA"
    password = ""

    if is_win:
        if not ssid:
            iface_out = run_fn(["netsh", "wlan", "show", "interfaces"], 5)
            m = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", iface_out, re.M)
            if m:
                ssid = m.group(1).strip()
        if not ssid:
            return {"ok": False, "error": "no_ssid", "ssid": "", "auth": "WPA", "password": ""}

        prof_out = run_fn(["netsh", "wlan", "show", "profile", f"name={ssid}", "key=clear"], 6)
        am = re.search(r"^\s*Authentication\s*:\s*(.+?)\s*$", prof_out, re.M | re.I)
        if am:
            raw_auth = am.group(1).strip().upper()
            if "OPEN" in raw_auth:
                auth = "nopass"
            elif "WEP" in raw_auth:
                auth = "WEP"
            else:
                auth = "WPA"
        km = re.search(
            r"^\s*(?:Key Content|Contenu de la cl\S+|Schl\S+sselinhalt|Contenido de la clave|Содержимое ключа)\s*:\s*(.+?)\s*$",
            prof_out, re.M | re.I,
        )
        if km:
            password = km.group(1).strip()
    else:
        if not ssid:
            ssid = (run_fn(["iwgetid", "-r"], 4) or "").strip()
        if not ssid:
            return {"ok": False, "error": "no_ssid", "ssid": "", "auth": "WPA", "password": ""}
        out = run_fn(
            ["nmcli", "-s", "-g", "802-11-wireless-security.key-mgmt,802-11-wireless-security.psk",
             "connection", "show", ssid], 5,
        )
        lines = [l.strip() for l in out.splitlines()]
        if lines:
            mgmt = lines[0].lower()
            if mgmt in ("", "none"):
                auth = "nopass"
            elif "wep" in mgmt:
                auth = "WEP"
            else:
                auth = "WPA"
        if len(lines) >= 2:
            password = lines[1]

    return {
        "ok": True,
        "ssid": ssid,
        "auth": auth,
        "password": password,
        "hasPassword": bool(password),
    }


def generate_wifi_qr(ssid, password="", auth="WPA", hidden=False):
    """Build standard Wi-Fi QR matrix and SVG."""
    ssid_clean = str(ssid or "").strip()
    if not ssid_clean:
        raise ValueError("SSID is required")
    if len(ssid_clean) > 64 or len(str(password or "")) > 128:
        raise ValueError("SSID or password exceeds maximum length")
    payload = qrcode_gen.wifi_qr_payload(ssid_clean, password, auth=auth, hidden=bool(hidden))
    matrix = qrcode_gen.encode_qr_matrix(payload)
    svg = qrcode_gen.matrix_to_svg(matrix, border=4)
    return {
        "ok": True,
        "ssid": ssid_clean,
        "auth": "nopass" if (auth or "").lower() in ("nopass", "open", "none") else ("WEP" if (auth or "").upper() == "WEP" else "WPA"),
        "hidden": bool(hidden),
        "payload": payload,
        "size": len(matrix),
        "matrix": matrix,
        "svg": svg,
    }


# --------------------------------------------------------------------------- 5. Gaming & Video-Call Stability
GAMING_TARGETS = [
    {"id": "eu_frankfurt", "name": "EU Central (Frankfurt)", "games": "CS2 · Valorant · AWS", "host": "dynamodb.eu-central-1.amazonaws.com", "port": 443},
    {"id": "eu_warsaw", "name": "EU Central-2 (Zurich / East)", "games": "EA FC · Cloud EU", "host": "dynamodb.eu-central-2.amazonaws.com", "port": 443},
    {"id": "eu_stockholm", "name": "EU North (Stockholm)", "games": "CS2 · Dota 2 · Valve", "host": "dynamodb.eu-north-1.amazonaws.com", "port": 443},
    {"id": "eu_london", "name": "EU West (London)", "games": "LoL · Apex · Warzone", "host": "dynamodb.eu-west-2.amazonaws.com", "port": 443},
    {"id": "eu_paris", "name": "EU West (Paris)", "games": "Ubisoft · Fortnite EU", "host": "dynamodb.eu-west-3.amazonaws.com", "port": 443},
    {"id": "cloudflare_edge", "name": "Cloudflare Edge", "games": "GeForce NOW · Anti-DDoS", "host": "1.1.1.1", "port": 443},
    {"id": "google_meet", "name": "Google Meet / YouTube", "games": "Meet · Workspace · Cloud", "host": "8.8.8.8", "port": 443},
    {"id": "discord_voice", "name": "Discord / Voice Edge", "games": "Discord Voice & Stream", "host": "discord.com", "port": 443},
]


def evaluate_readiness(avg_ms, jitter_ms, loss_pct):
    """Rate connection suitability for Competitive FPS, MOBA, Cloud Gaming, and 4K Video Calls."""
    if avg_ms is None or loss_pct >= 50.0:
        return {
            k: {"status": "poor", "score": 0}
            for k in ("fps", "moba", "cloud", "calls")
        }

    def grade_profile(max_opt_ms, max_good_ms, max_opt_jit, max_good_jit, max_good_loss):
        if avg_ms <= max_opt_ms and jitter_ms <= max_opt_jit and loss_pct == 0:
            return {"status": "optimal", "score": 96}
        if avg_ms <= max_good_ms and jitter_ms <= max_good_jit and loss_pct <= max_good_loss:
            return {"status": "good", "score": 80}
        if avg_ms <= max_good_ms * 1.55 and jitter_ms <= max_good_jit * 1.8 and loss_pct <= max(2.5, max_good_loss * 2):
            return {"status": "playable", "score": 56}
        return {"status": "poor", "score": 25}

    return {
        "fps": grade_profile(45, 72, 8, 15, 0.0),
        "moba": grade_profile(65, 95, 12, 22, 1.0),
        "cloud": grade_profile(40, 68, 8, 14, 0.5),
        "calls": grade_profile(90, 145, 20, 35, 2.0),
    }


def probe_live_jitter(gateway, run_fn, is_win):
    """Fast burst measurement of Internet RTT, jitter, packet loss & router ping for live gaming chart."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_ext = pool.submit(probe_host_series, "1.1.1.1", 443, 5, 0.9, 0.03)
        f_gw = pool.submit(probe_gateway_series, gateway, run_fn, is_win, 2)
        ext = f_ext.result()
        gw = f_gw.result()

    if ext["received"] == 0:
        ext = probe_host_series("8.8.8.8", 443, 4, 0.9, 0.03)

    avg_ms = ext.get("avgMs")
    jit_ms = ext.get("jitterMs") or 0.0
    loss_pct = ext.get("lossPct", 100.0)
    spikes = sum(1 for s in (ext.get("samples") or []) if s > 100.0)

    return {
        "ts": int(time.time() * 1000),
        "internet": ext,
        "routerMs": gw.get("avgMs"),
        "spikes": spikes,
        "readiness": evaluate_readiness(avg_ms, jit_ms, loss_pct),
    }


def probe_gaming_regions():
    """Measure multi-sample latency & jitter across all game/call server regions in parallel."""
    def check_one(t):
        st = probe_host_series(t["host"], t["port"], count=4, timeout=1.2, pause=0.02)
        tier = "poor"
        if st["avgMs"] is not None:
            if st["avgMs"] <= 50 and (st["jitterMs"] or 0) <= 10:
                tier = "optimal"
            elif st["avgMs"] <= 85:
                tier = "good"
            elif st["avgMs"] <= 135:
                tier = "playable"
        return dict(t, **st, tier=tier)

    with ThreadPoolExecutor(max_workers=len(GAMING_TARGETS)) as pool:
        rows = list(pool.map(check_one, GAMING_TARGETS))

    rows.sort(key=lambda r: (r["avgMs"] is None, r["avgMs"] if r["avgMs"] is not None else 99999.0))
    best = next((r for r in rows if r["avgMs"] is not None), None)
    return {"ts": int(time.time() * 1000), "best": best, "regions": rows}


def grade_bufferbloat(idle_ms, down_loaded_ms, up_loaded_ms):
    """Assign industry-standard Bufferbloat Grade (A+ to F) from latency inflation under load."""
    if idle_ms is None:
        return {"grade": "F", "deltaDownMs": None, "deltaUpMs": None, "maxDeltaMs": None}
    d_down = round(max(0.0, (down_loaded_ms or idle_ms) - idle_ms), 1)
    d_up = round(max(0.0, (up_loaded_ms or idle_ms) - idle_ms), 1)
    peak = max(d_down, d_up)
    if peak <= 5.0:
        grade = "A+"
    elif peak <= 15.0:
        grade = "A"
    elif peak <= 30.0:
        grade = "B"
    elif peak <= 60.0:
        grade = "C"
    elif peak <= 150.0:
        grade = "D"
    else:
        grade = "F"
    return {
        "grade": grade,
        "deltaDownMs": d_down,
        "deltaUpMs": d_up,
        "maxDeltaMs": peak,
    }


def run_bufferbloat_test(download_sources, upload_targets):
    """Measure Unloaded Ping, Download-Loaded Ping, and Upload-Loaded Ping to grade Bufferbloat."""
    # Phase 1: Unloaded baseline
    idle_stats = probe_host_series("1.1.1.1", 443, count=6, timeout=1.0, pause=0.05)
    if idle_stats["avgMs"] is None:
        idle_stats = probe_host_series("8.8.8.8", 443, count=6, timeout=1.0, pause=0.05)
    idle_ms = idle_stats["avgMs"]
    if idle_ms is None:
        return {"ok": False, "error": "offline"}

    # Phase 2: Download saturation + simultaneous latency probes
    stop_dl = threading.Event()
    dl_bytes = [0]
    dl_t0 = [time.perf_counter()]

    def dl_worker(url):
        try:
            req = urllib.request.Request(url, headers=_UA)
            with urllib.request.urlopen(req, timeout=6) as resp:
                while not stop_dl.is_set():
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    dl_bytes[0] += len(chunk)
        except Exception:
            pass

    dl_urls = [u for _, u in (download_sources or [])[:2]]
    dl_threads = [threading.Thread(target=dl_worker, args=(u,), daemon=True) for u in dl_urls]
    dl_t0[0] = time.perf_counter()
    for th in dl_threads:
        th.start()
    time.sleep(0.45)  # let TCP congestion window ramp up
    down_ping = probe_host_series("1.1.1.1", 443, count=7, timeout=1.2, pause=0.12)
    stop_dl.set()
    dl_elapsed = max(0.1, time.perf_counter() - dl_t0[0])
    for th in dl_threads:
        th.join(timeout=1.0)
    down_mbps = round(dl_bytes[0] * 8 / dl_elapsed / 1e6, 1) if dl_bytes[0] > 50_000 else None

    # Phase 3: Upload saturation + simultaneous latency probes
    stop_ul = threading.Event()
    ul_bytes = [0]
    payload = os.urandom(1_800_000)

    def ul_worker(url):
        while not stop_ul.is_set():
            try:
                req = urllib.request.Request(
                    url, data=payload,
                    headers=dict(_UA, **{"Content-Type": "application/octet-stream"}),
                )
                urllib.request.urlopen(req, timeout=6).read(128)
                ul_bytes[0] += len(payload)
            except Exception:
                break

    ul_url = upload_targets[0][1] if upload_targets else ""
    ul_t0 = time.perf_counter()
    ul_thread = None
    if ul_url:
        ul_thread = threading.Thread(target=ul_worker, args=(ul_url,), daemon=True)
        ul_thread.start()
        time.sleep(0.35)
    up_ping = probe_host_series("1.1.1.1", 443, count=6, timeout=1.2, pause=0.12)
    stop_ul.set()
    ul_elapsed = max(0.1, time.perf_counter() - ul_t0)
    if ul_thread:
        ul_thread.join(timeout=1.0)
    up_mbps = round(ul_bytes[0] * 8 / ul_elapsed / 1e6, 1) if ul_bytes[0] > 50_000 else None

    down_loaded_ms = down_ping.get("avgMs") or idle_ms
    up_loaded_ms = up_ping.get("avgMs") or idle_ms
    grading = grade_bufferbloat(idle_ms, down_loaded_ms, up_loaded_ms)

    return {
        "ok": True,
        "ts": int(time.time() * 1000),
        "idleMs": idle_ms,
        "idleJitterMs": idle_stats.get("jitterMs", 0.0),
        "downLoadedMs": down_loaded_ms,
        "downJitterMs": down_ping.get("jitterMs", 0.0),
        "upLoadedMs": up_loaded_ms,
        "upJitterMs": up_ping.get("jitterMs", 0.0),
        "downMbps": down_mbps,
        "upMbps": up_mbps,
        **grading,
    }


# --------------------------------------------------------------------------- 7. Hidden Camera & Spy Device Hunter
CAMERA_PORTS = {
    554: "RTSP Video Stream",
    8554: "RTSP Alt Stream",
    37777: "Dahua DVR / IPCam",
    37778: "Dahua Media Stream",
    34567: "XMeye / Generic IPCam",
    8000: "Hikvision SDK",
    8899: "ONVIF Camera Control",
    1935: "RTMP Live Stream",
    8080: "HTTP Camera / MJPEG",
    8081: "HTTP Camera Alt",
    81: "WebCam Admin UI",
}

HIGH_CONF_CAMERA_PORTS = {554, 8554, 37777, 37778, 34567, 8000, 8899, 1935}

DEDICATED_CAM_VENDORS = (
    "hikvision", "dahua", "reolink", "ezviz", "foscam", "amcrest", "wyze",
    "axis", "vivotek", "hanwha", "uniview", "arlo", "ring", "eufy", "blink",
    "lorex", "swann", "annke", "imou", "yi technology", "ants", "vstarcam",
)

IOT_SUSPECT_VENDORS = (
    "espressif", "tuya", "hangzhou", "shenzhen", "shelly", "sonoff", "ewelink",
    "beken", "realtek semiconductor", "broadlink", "tp-link",
)

CAMERA_KEYWORDS = (
    "ipcam", "ip-cam", "camera", "webcam", "netcam", "hikvision", "dahua",
    "reolink", "ezviz", "foscam", "amcrest", "wyze", "tapo", "onvif", "rtsp",
    "nvr", "dvr", "mjpg", "mjpeg", "baby monitor", "doorbell", "spy", "arlo",
)

SPY_AP_PREFIXES = (
    "v380", "lookcam", "hdwificam", "ipc-", "ipcam", "ycc365", "bhc-",
    "dg-", "mv-", "hi3518", "wifi-cam", "minicam", "fhd-", "ezviz", "tapo_cam",
)

BLE_SUSPECT_KEYWORDS = (
    "cam", "v380", "lookcam", "ipc", "hikvision", "dahua", "ezviz", "wyze",
    "reolink", "airtag", "smarttag", "tile", "espressif", "tuya", "spy",
    "recorder", "mic", "arlo", "eufy", "ring", "tapo",
)


def probe_rtsp_options(ip, port=554, timeout=0.9):
    """Send an RTSP OPTIONS handshake to verify a live video streaming server."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        req = f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: WiFi-Monitor\r\n\r\n".encode("ascii")
        sock.sendall(req)
        resp = sock.recv(512).decode("utf-8", "replace")
        return parse_rtsp_banner(resp)
    except Exception:
        return {"isRtsp": False, "status": ""}
    finally:
        sock.close()


def parse_rtsp_banner(text):
    """Parse an RTSP server reply banner."""
    if not text:
        return {"isRtsp": False, "status": ""}
    first = text.splitlines()[0].strip() if text.splitlines() else ""
    if first.upper().startswith("RTSP/1."):
        return {"isRtsp": True, "status": first[:60]}
    return {"isRtsp": False, "status": ""}


def probe_http_camera_banner(ip, port, timeout=0.9):
    """Fetch HTTP headers + HTML <title> to check for IP camera web interfaces."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        req = f"GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode("ascii")
        sock.sendall(req)
        chunks = []
        total = 0
        while total < 4096:
            data = sock.recv(1024)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        return parse_http_cam_banner(b"".join(chunks).decode("utf-8", "replace"))
    except Exception:
        return {"matched": False, "title": "", "server": ""}
    finally:
        sock.close()


def parse_http_cam_banner(raw):
    """Inspect HTTP response text for camera titles, Server headers, or auth realms."""
    if not raw:
        return {"matched": False, "title": "", "server": ""}
    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:80] if title_m else ""
    srv_m = re.search(r"^Server:\s*(.+)$", raw, re.M | re.I)
    srv = srv_m.group(1).strip()[:60] if srv_m else ""
    auth_m = re.search(r"^WWW-Authenticate:\s*(.+)$", raw, re.M | re.I)
    auth = auth_m.group(1).strip()[:80] if auth_m else ""
    combined = f"{title} {srv} {auth}".lower()
    matched = any(kw in combined for kw in CAMERA_KEYWORDS)
    return {"matched": matched, "title": title, "server": srv}


def onvif_ws_discover(local_ip="", timeout=1.6):
    """Send ONVIF WS-Discovery multicast probe (239.255.255.250:3702) for IP cameras."""
    msg_id = str(uuid.uuid4())
    probe_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        f'<e:Header><w:MessageID>uuid:{msg_id}</w:MessageID>'
        '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        '</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>'
    ).encode("utf-8")

    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
                sock.bind((local_ip, 0))
            except Exception:
                pass
        sock.settimeout(0.3)
        sock.sendto(probe_xml, ("239.255.255.250", 3702))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "replace")
            if "onvif" in text.lower() or "networkvideotransmitter" in text.lower() or "xaddrs" in text.lower():
                x_m = re.search(r"<[^:>]*:?XAddrs>(.*?)</[^:>]*:?XAddrs>", text, re.I | re.S)
                found[addr[0]] = {"onvif": True, "xaddrs": (x_m.group(1).strip()[:120] if x_m else "")}
    except Exception:
        pass
    finally:
        sock.close()
    return found


def classify_camera_candidate(dev, extra_ports=None, rtsp_info=None, http_banner=None, onvif_info=None):
    """Evaluate whether a LAN device is a confirmed/likely camera or suspicious smart IoT."""
    ports = sorted(set(dev.get("ports") or []) | set(extra_ports or []))
    vendor = (dev.get("vendor") or "").lower()
    name = (dev.get("name") or "").lower()
    kind = (dev.get("kind") or "").lower()
    rtsp_ok = bool((rtsp_info or {}).get("isRtsp"))
    banner_ok = bool((http_banner or {}).get("matched"))
    onvif_ok = bool((onvif_info or {}).get("onvif"))

    evidence = []
    score = 0

    if rtsp_ok:
        score += 65
        evidence.append("rtsp_confirmed")
    if onvif_ok:
        score += 55
        evidence.append("onvif_discovery")
    if banner_ok:
        score += 45
        evidence.append("http_cam_banner")

    high_ports = [p for p in ports if p in HIGH_CONF_CAMERA_PORTS]
    if high_ports:
        score += 45
        evidence.append("cam_stream_port")

    if any(v in vendor for v in DEDICATED_CAM_VENDORS):
        score += 40
        evidence.append("cam_vendor")

    if kind == "camera" or any(kw in name for kw in CAMERA_KEYWORDS):
        score += 30
        evidence.append("cam_name_or_kind")

    is_iot_chip = any(v in vendor for v in IOT_SUSPECT_VENDORS)
    if is_iot_chip and not evidence:
        score += 18
        evidence.append("iot_pinhole_chip")

    if score <= 0:
        return None

    if score >= 55 or rtsp_ok or onvif_ok or banner_ok or bool(high_ports):
        risk = "high"
    elif score >= 30:
        risk = "medium"
    else:
        risk = "low"

    admin_port = next((p for p in (80, 8080, 8081, 81, 443) if p in ports), None)
    return {
        "ip": dev.get("ip", ""),
        "mac": dev.get("mac", ""),
        "name": dev.get("name") or dev.get("vendor") or dev.get("ip", ""),
        "vendor": dev.get("vendor", ""),
        "kind": dev.get("kind", "unknown"),
        "risk": risk,
        "score": min(100, score),
        "ports": ports,
        "cameraPorts": [p for p in ports if p in CAMERA_PORTS],
        "evidence": evidence,
        "rtspStatus": (rtsp_info or {}).get("status", ""),
        "httpTitle": (http_banner or {}).get("title", ""),
        "onvif": onvif_ok,
        "adminUrl": f"http://{dev['ip']}:{admin_port}" if admin_port and dev.get("ip") else "",
    }


def classify_radio_camera(net, vendor=""):
    """Classify an off-network nearby Wi-Fi AP/hotspot for spy-camera or hidden close-range signs."""
    if net.get("isOurs"):
        return None
    ssid = (net.get("ssid") or "").strip()
    ssid_l = ssid.lower()
    bssid = (net.get("bssid") or "").upper()
    vend_l = (vendor or "").lower()
    sig = int(net.get("signal") or 0)
    rssi = round(sig / 2.0 - 100.0) if sig > 0 else -90

    evidence = []
    score = 0

    if ssid_l and any(ssid_l.startswith(p) or p in ssid_l for p in SPY_AP_PREFIXES):
        score += 65
        evidence.append("spy_ap_ssid")
    if vend_l and any(v in vend_l for v in DEDICATED_CAM_VENDORS):
        score += 50
        evidence.append("cam_vendor")
    elif vend_l and any(v in vend_l for v in IOT_SUSPECT_VENDORS) and sig >= 60:
        score += 24
        evidence.append("iot_pinhole_chip")

    if not ssid and sig >= 72:
        score += 36
        evidence.append("hidden_close_ap")

    if score <= 0:
        return None

    if sig >= 82:
        proximity = "in_room"
        score += 15
    elif sig >= 68:
        proximity = "very_close"
        score += 8
    else:
        proximity = "nearby"

    risk = "high" if score >= 55 else ("medium" if score >= 32 else "low")
    return {
        "ssid": ssid,
        "bssid": bssid,
        "vendor": vendor,
        "signal": sig,
        "rssi": rssi,
        "channel": net.get("channel") or 0,
        "proximity": proximity,
        "risk": risk,
        "score": min(100, score),
        "evidence": evidence,
    }


def track_wifi_bssid(run_fn, is_win, target_bssid, our_ssid="", our_bssid="", our_channel=None):
    """Measure live signal %, RSSI dBm, distance estimate, and Hot/Warm/Cold zone for one BSSID."""
    tb = (target_bssid or "").strip().upper()
    if not tb:
        return {"ok": False, "found": False, "error": "missing_bssid"}

    res = extras.scan_wifi_networks(run_fn, is_win, our_ssid, our_bssid, our_channel)
    match = next((n for n in (res.get("networks") or []) if (n.get("bssid") or "").upper() == tb), None)
    if not match:
        return {"ok": True, "found": False, "bssid": tb, "ts": int(time.time() * 1000)}

    sig = int(match.get("signal") or 0)
    rssi = round(sig / 2.0 - 100.0)
    is5 = (match.get("channel") or 0) > 14
    ref = -47 if is5 else -40
    dist_m = round(max(0.4, min(40.0, math.pow(10, (ref - rssi) / 30.0))), 1)
    zone = "hot" if sig >= 78 else ("warm" if sig >= 55 else "cold")
    return {
        "ok": True,
        "found": True,
        "ts": int(time.time() * 1000),
        "bssid": tb,
        "ssid": match.get("ssid") or "",
        "channel": match.get("channel"),
        "signalPct": sig,
        "rssi": rssi,
        "distanceM": dist_m,
        "zone": zone,
    }


def classify_ble_device(dev, vendor=""):
    """Classify a Bluetooth / BLE beacon for spy-camera, tracker, or close-range IoT signs."""
    name = (dev.get("name") or "").strip()
    name_l = name.lower()
    vend_l = (vendor or "").lower()
    rssi = dev.get("rssi")

    evidence = []
    risk = "safe"

    if any(kw in name_l for kw in BLE_SUSPECT_KEYWORDS) or any(v in vend_l for v in DEDICATED_CAM_VENDORS):
        risk = "high" if any(k in name_l for k in ("cam", "v380", "lookcam", "ipc", "hikvision", "dahua", "spy", "airtag", "tile", "smarttag")) else "medium"
        evidence.append("ble_cam_or_tracker")
    elif vend_l and any(v in vend_l for v in IOT_SUSPECT_VENDORS):
        risk = "low"
        evidence.append("iot_pinhole_chip")
    elif rssi is not None and rssi >= -54:
        risk = "low"
        evidence.append("ble_very_close")

    return {
        "mac": (dev.get("mac") or "").upper(),
        "name": name,
        "vendor": vendor,
        "rssi": rssi,
        "risk": risk,
        "evidence": evidence,
    }


def scan_ble_beacons(run_fn, run_ps_fn, is_win, vendor_fn=None):
    """Scan nearby Bluetooth Low Energy (BLE) advertisements & Bluetooth devices (0-dependency)."""
    raw_list = []
    if is_win and run_ps_fn:
        ps = """
$ErrorActionPreference='SilentlyContinue'
$out = @()
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
  [Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher, Windows.Devices.Bluetooth, ContentType=WindowsRuntime] | Out-Null
  $w = [Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher]::new()
  $seen = @{}
  $h = [Windows.Foundation.TypedEventHandler[Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher, Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementReceivedEventArgs]] {
    param($s, $e)
    $hex = ('{0:X12}' -f $e.BluetoothAddress)
    $name = $e.Advertisement.LocalName
    $r = [int]$e.RawSignalStrengthInDBm
    if (-not $seen.ContainsKey($hex)) {
      $seen[$hex] = @{ mac = $hex; name = $name; rssi = $r }
    } else {
      if ($name -and -not $seen[$hex].name) { $seen[$hex].name = $name }
      if ($r -gt $seen[$hex].rssi) { $seen[$hex].rssi = $r }
    }
  }
  $w.add_Received($h)
  $w.Start()
  Start-Sleep -Milliseconds 2000
  $w.Stop()
  $out = @($seen.Values)
} catch {}
if ($out.Count -eq 0) {
  $pnp = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match 'DEV_([0-9A-F]{12})' }
  foreach ($d in $pnp) {
    if ($d.InstanceId -match 'DEV_([0-9A-F]{12})') {
      $out += @{ mac = $Matches[1]; name = $d.FriendlyName; rssi = $null }
    }
  }
}
$out | ConvertTo-Json -Compress
"""
        raw = run_ps_fn(ps, 9)
        try:
            parsed = json.loads(raw) if raw else []
            if isinstance(parsed, dict):
                parsed = [parsed]
            for item in parsed:
                hex_mac = re.sub(r"[^0-9A-Fa-f]", "", str(item.get("mac") or ""))
                if len(hex_mac) == 12:
                    mac = ":".join(hex_mac[i:i + 2].upper() for i in range(0, 12, 2))
                    raw_list.append({
                        "mac": mac,
                        "name": str(item.get("name") or "").strip(),
                        "rssi": item.get("rssi"),
                    })
        except Exception:
            pass
    elif not is_win and run_fn:
        out = run_fn(["bluetoothctl", "devices"], 4)
        for line in out.splitlines():
            m = re.match(r"^Device\s+([0-9A-F:]{17})\s*(.*)$", line.strip(), re.I)
            if m:
                raw_list.append({"mac": m.group(1).upper(), "name": m.group(2).strip(), "rssi": None})

    devices = []
    for item in raw_list:
        vend = vendor_fn(item["mac"]) if vendor_fn and item["mac"] else ""
        devices.append(classify_ble_device(item, vend))

    order = {"high": 0, "medium": 1, "low": 2, "safe": 3}
    devices.sort(key=lambda d: (
        order.get(d["risk"], 4),
        -(d["rssi"] if d["rssi"] is not None else -999),
        not bool(d["name"]),
    ))
    suspicious = [d for d in devices if d["risk"] in ("high", "medium", "low")]
    return {
        "ok": True,
        "devices": devices[:40],
        "totalCount": len(devices),
        "suspiciousCount": len(suspicious),
    }


def scan_hidden_cameras(scan_devices_fn, net_info, run_fn=None, run_ps_fn=None, is_win=True, metrics=None, vendor_fn=None):
    """Deep-scan LAN + Off-Network Wi-Fi Radio + BLE Beacons for hidden cameras & trackers."""
    started = time.time()
    local_ip = (net_info or {}).get("ip", "")
    if not local_ip:
        return {"ok": False, "error": "no_ip", "candidates": [], "safeDevices": [], "radioCandidates": [], "ble": {"devices": []}}

    m = metrics or {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_devs = pool.submit(scan_devices_fn)
        f_onvif = pool.submit(onvif_ws_discover, local_ip, 1.8)
        f_radio = (
            pool.submit(
                extras.scan_wifi_networks, run_fn, is_win,
                m.get("ssid", ""), m.get("bssid", ""), m.get("channel"),
            )
            if run_fn else None
        )
        f_ble = pool.submit(scan_ble_beacons, run_fn, run_ps_fn, is_win, vendor_fn)
        dev_res = f_devs.result()
        onvif_map = f_onvif.result()
        radio_res = f_radio.result() if f_radio else {"networks": []}
        ble_res = f_ble.result()

    devices = dev_res.get("devices") or []
    targets = [d for d in devices if d.get("role") not in ("self", "router") and d.get("ip")]

    def inspect_device(d):
        ip = d["ip"]
        existing = set(d.get("ports") or [])
        extra_ports = []
        check_ports = [p for p in CAMERA_PORTS if p not in existing]
        with ThreadPoolExecutor(max_workers=min(10, max(1, len(check_ports)))) as p_pool:
            futs = {p: p_pool.submit(tcp_probe_ms, ip, p, 0.55) for p in check_ports}
            for p, f in futs.items():
                if f.result() is not None:
                    extra_ports.append(p)

        all_ports = existing | set(extra_ports)
        rtsp_info = None
        if 554 in all_ports:
            rtsp_info = probe_rtsp_options(ip, 554)
        elif 8554 in all_ports:
            rtsp_info = probe_rtsp_options(ip, 8554)

        http_banner = None
        for hp in (80, 8080, 8081, 81):
            if hp in all_ports:
                http_banner = probe_http_camera_banner(ip, hp)
                if http_banner.get("matched") or http_banner.get("title"):
                    break

        return classify_camera_candidate(
            d,
            extra_ports=extra_ports,
            rtsp_info=rtsp_info,
            http_banner=http_banner,
            onvif_info=onvif_map.get(ip),
        )

    candidates = []
    safe_devices = []
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(targets)))) as pool:
        results = list(pool.map(inspect_device, targets))

    for d, cand in zip(targets, results):
        if cand:
            candidates.append(cand)
        else:
            safe_devices.append({
                "ip": d.get("ip", ""),
                "mac": d.get("mac", ""),
                "name": d.get("name") or d.get("vendor") or d.get("ip", ""),
                "vendor": d.get("vendor", ""),
                "kind": d.get("kind", "unknown"),
            })

    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda c: (order.get(c["risk"], 3), -c["score"]))

    # Off-network radio-spectrum camera candidates
    radio_candidates = []
    trackable_aps = []
    for net in (radio_res.get("networks") or []):
        bssid = (net.get("bssid") or "").upper()
        vend = vendor_fn(bssid) if vendor_fn and bssid else ""
        if not net.get("isOurs") and bssid:
            trackable_aps.append({
                "ssid": net.get("ssid") or "",
                "bssid": bssid,
                "signal": net.get("signal") or 0,
                "channel": net.get("channel") or 0,
                "vendor": vend,
            })
        rc = classify_radio_camera(net, vend)
        if rc:
            radio_candidates.append(rc)
    radio_candidates.sort(key=lambda c: (order.get(c["risk"], 3), -c["score"]))

    high_cnt = sum(1 for c in candidates if c["risk"] == "high") + sum(1 for c in radio_candidates if c["risk"] == "high")
    med_cnt = (
        sum(1 for c in candidates if c["risk"] == "medium")
        + sum(1 for c in radio_candidates if c["risk"] == "medium")
        + sum(1 for b in (ble_res.get("devices") or []) if b.get("risk") in ("high", "medium"))
    )
    low_cnt = (
        sum(1 for c in candidates if c["risk"] == "low")
        + sum(1 for c in radio_candidates if c["risk"] == "low")
        + sum(1 for b in (ble_res.get("devices") or []) if b.get("risk") == "low")
    )

    if high_cnt > 0 or med_cnt > 0:
        risk_level = "alert"
    elif low_cnt > 0:
        risk_level = "caution"
    else:
        risk_level = "clear"

    return {
        "ok": True,
        "ts": int(time.time() * 1000),
        "seconds": round(time.time() - started, 1),
        "subnet": dev_res.get("subnet", ""),
        "riskLevel": risk_level,
        "highCount": high_cnt,
        "mediumCount": med_cnt,
        "lowCount": low_cnt,
        "onvifCount": len(onvif_map),
        "totalScanned": len(devices),
        "candidates": candidates,
        "safeDevices": safe_devices,
        "radioCandidates": radio_candidates,
        "radioScannedCount": len(radio_res.get("networks") or []),
        "trackableAps": trackable_aps[:20],
        "ble": ble_res,
    }

