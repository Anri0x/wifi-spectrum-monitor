import socket
import struct
import tempfile
import threading
import time
import unittest

import features


class FakeRecorder:
    def __init__(self, points, events):
        self._points = points
        self._events = events

    def series(self, hours):
        return self._points

    def recent_events(self):
        return self._events


class TestFeatureEngines(unittest.TestCase):
    # ---- 1. DNS Wire Protocol ----
    def test_dns_packet_build_and_parse(self):
        txid, pkt = features.build_dns_query("example.com", txid=0x1A2B)
        self.assertEqual(txid, 0x1A2B)
        self.assertGreater(len(pkt), 24)

        # Build valid NOERROR response header matching txid
        resp = struct.pack("!HHHHHH", 0x1A2B, 0x8180, 1, 2, 0, 0) + b"\x00" * 16
        parsed = features.parse_dns_response(resp, 0x1A2B)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["answers"], 2)

        # Mismatched TXID rejected
        bad = features.parse_dns_response(resp, 0x9999)
        self.assertFalse(bad["ok"])

        # SERVFAIL (rcode 2) rejected
        servfail = struct.pack("!HHHHHH", 0x1A2B, 0x8182, 1, 0, 0, 0)
        self.assertFalse(features.parse_dns_response(servfail, 0x1A2B)["ok"])

    def test_dns_udp_probe_against_local_mock_server(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def responder():
            try:
                srv.settimeout(2.0)
                data, addr = srv.recvfrom(512)
                req_id = struct.unpack("!H", data[:2])[0]
                reply = struct.pack("!HHHHHH", req_id, 0x8180, 1, 1, 0, 0)
                srv.sendto(reply, addr)
            finally:
                srv.close()

        t = threading.Thread(target=responder, daemon=True)
        t.start()

        # Verify wire handshake directly against ephemeral port
        txid, pkt = features.build_dns_query("cloudflare.com")
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(2.0)
        try:
            cli.sendto(pkt, ("127.0.0.1", port))
            raw, _ = cli.recvfrom(512)
            parsed = features.parse_dns_response(raw, txid)
            self.assertTrue(parsed["ok"])
        finally:
            cli.close()
        t.join(timeout=1.0)

    # ---- 2. Smart Network Doctor Classifier ----
    def _base_snap(self):
        return {
            "status": "Up",
            "isWifi": True,
            "ip": "192.168.1.25",
            "gateway": "192.168.1.1",
            "ssid": "Home5G",
            "band": "5 GHz",
            "channel": 36,
            "signalPct": 88,
            "rssi": -52,
            "linkRx": 866,
            "vpn": "",
            "gatewayStats": {"avgMs": 2.0, "jitterMs": 0.5, "lossPct": 0.0},
            "internetStats": {"avgMs": 18.0, "jitterMs": 2.1, "lossPct": 0.0},
            "dnsStats": {"dnsOk": True, "sysDnsMs": 19.0, "fastDnsIp": "1.1.1.1", "fastDnsMs": 14.0},
            "channelStats": {"neighborCount": 3, "overlappingCount": 0, "rec24": 1, "rec5": 36, "free5": [36, 40]},
            "appStats": {"rxBytesPerSec": 40_000, "txBytesPerSec": 10_000, "topProcess": "chrome", "topCount": 5},
        }

    def test_doctor_classifications(self):
        # Healthy
        res = features.classify_doctor(self._base_snap())
        self.assertEqual(res["verdictCode"], "healthy")
        self.assertGreaterEqual(res["healthScore"], 88)

        # Disconnected
        s = self._base_snap()
        s["status"] = "Down"
        s["ip"] = ""
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "no_connection")
        self.assertEqual(res["healthScore"], 0)

        # ISP Outage while router works
        s = self._base_snap()
        s["internetStats"] = {"avgMs": None, "jitterMs": None, "lossPct": 100.0}
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "isp_outage")

        # ISP Packet Loss while router is clean
        s = self._base_snap()
        s["internetStats"] = {"avgMs": 29.0, "jitterMs": 6.0, "lossPct": 15.0}
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "isp_packet_loss")

        # Weak Wi-Fi signal
        s = self._base_snap()
        s["signalPct"] = 28
        s["rssi"] = -82
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "weak_wifi_signal")

        # Channel congestion
        s = self._base_snap()
        s["channel"] = 6
        s["band"] = "2.4 GHz"
        s["channelStats"] = {"neighborCount": 9, "overlappingCount": 6, "rec24": 11, "rec5": 36, "free5": []}
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "channel_congestion")

        # Slow DNS
        s = self._base_snap()
        s["dnsStats"] = {"dnsOk": True, "sysDnsMs": 185.0, "fastDnsIp": "1.1.1.1", "fastDnsMs": 15.0}
        res = features.classify_doctor(s)
        self.assertEqual(res["verdictCode"], "dns_slow")

    # ---- 3. ISP Evidence Report ----
    def test_isp_evidence_report_sla_and_fault_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            features.save_isp_profile(tmp, {"ispName": "TestFiber", "planDown": 100, "planUp": 50, "customerId": "AB-99"})
            features.record_speed_run(tmp, {"ok": True, "down": 42.0, "up": 45.0, "latency": 22, "isp": {"isp": "TestFiber", "ip": "203.0.113.5"}})

            now = int(time.time() * 1000)
            pts = [[now - 60000, 86, 2, 1000, 500, 1], [now - 30000, 85, 3, 1000, 500, 0]]
            evs = [{"kind": "internet", "start": now - 120000, "end": now - 60000}]
            rec = FakeRecorder(pts, evs)

            rep = features.build_isp_report(tmp, rec, {"ssid": "Home", "gateway": "192.168.1.1", "signalPct": 86, "rssi": -54})
            self.assertEqual(rep["profile"]["ispName"], "TestFiber")
            self.assertTrue(rep["localNetwork"]["localHealthy"])
            self.assertEqual(rep["availability24h"]["ispOutageCount"], 1)
            self.assertEqual(rep["speedAudit"]["downDeliveryPct"], 42.0)
            self.assertEqual(rep["slaStatus"], "breach")

    # ---- 4. Heatmap RF Engine & Placement Advisor ----
    def test_heatmap_wall_attenuation_and_advisor(self):
        brick_wall = [{"id": "w1", "x1": 300, "y1": 0, "x2": 300, "y2": 500, "material": "concrete"}]
        r_no_wall = features.predict_rssi_from_source(150, 200, 450, 200, [])
        r_with_wall = features.predict_rssi_from_source(150, 200, 450, 200, brick_wall)
        self.assertLess(r_with_wall, r_no_wall - 10.0)

        with tempfile.TemporaryDirectory() as tmp:
            saved = features.save_heatmap(tmp, {
                "width": 900, "height": 520,
                "rooms": [
                    {"id": "r1", "name": "Room A", "x": 50, "y": 50, "w": 350, "h": 400},
                    {"id": "r2", "name": "Room B", "x": 400, "y": 50, "w": 400, "h": 400},
                ],
                "walls": [{"id": "w1", "x1": 400, "y1": 50, "x2": 400, "y2": 450, "material": "concrete"}],
                "router": {"x": 80, "y": 80},
                "points": [
                    {"id": "p1", "x": 120, "y": 150, "label": "Near", "rssi": -46, "signalPct": 95},
                    {"id": "p2", "x": 740, "y": 390, "label": "Far Corner", "rssi": -83, "signalPct": 24},
                ],
            })
            self.assertTrue(saved["ok"])
            an = saved["analysis"]
            self.assertEqual(an["stats"]["pointCount"], 2)
            self.assertIsNotNone(an["optimalRouter"])
            self.assertIn("x", an["optimalRouter"])

    # ---- 5. Gaming Readiness & Bufferbloat Grading ----
    def test_gaming_and_bufferbloat_grades(self):
        self.assertEqual(features.grade_bufferbloat(18.0, 21.0, 22.0)["grade"], "A+")
        self.assertEqual(features.grade_bufferbloat(18.0, 30.0, 25.0)["grade"], "A")
        self.assertEqual(features.grade_bufferbloat(18.0, 44.0, 28.0)["grade"], "B")
        self.assertEqual(features.grade_bufferbloat(18.0, 70.0, 30.0)["grade"], "C")
        self.assertEqual(features.grade_bufferbloat(18.0, 130.0, 30.0)["grade"], "D")
        self.assertEqual(features.grade_bufferbloat(18.0, 240.0, 30.0)["grade"], "F")

        rd = features.evaluate_readiness(22.0, 2.5, 0.0)
        self.assertEqual(rd["fps"]["status"], "optimal")
        self.assertEqual(rd["calls"]["status"], "optimal")

        rd_bad = features.evaluate_readiness(190.0, 55.0, 12.0)
        self.assertEqual(rd_bad["fps"]["status"], "poor")

    # ---- 6. Wi-Fi Credential Parser ----
    def test_wifi_credentials_parser_win_and_linux(self):
        def fake_win_run(cmd, timeout=5):
            if "profile" in cmd:
                return "    Authentication         : WPA2-Personal\n    Key Content            : MyGuestPass99\n"
            return "    SSID                   : TbilisiFiber\n"

        cred_w = features.get_wifi_credentials(fake_win_run, True, "")
        self.assertTrue(cred_w["ok"])
        self.assertEqual(cred_w["ssid"], "TbilisiFiber")
        self.assertEqual(cred_w["password"], "MyGuestPass99")

        def fake_lin_run(cmd, timeout=5):
            if cmd[0] == "iwgetid":
                return "LinuxHome\n"
            return "wpa-psk\nLinSecret42\n"

        cred_l = features.get_wifi_credentials(fake_lin_run, False, "")
        self.assertTrue(cred_l["ok"])
        self.assertEqual(cred_l["ssid"], "LinuxHome")
        self.assertEqual(cred_l["password"], "LinSecret42")

    # ---- 7. Hidden Camera & Spy Device Hunter ----
    def test_camera_banners_and_candidate_classification(self):
        self.assertTrue(features.parse_rtsp_banner("RTSP/1.0 200 OK\r\nCSeq: 1\r\n")["isRtsp"])
        self.assertTrue(features.parse_rtsp_banner("RTSP/1.0 401 Unauthorized\r\n")["isRtsp"])
        self.assertFalse(features.parse_rtsp_banner("HTTP/1.1 200 OK\r\n")["isRtsp"])

        b_cam = features.parse_http_cam_banner("HTTP/1.1 200 OK\r\nServer: Hikvision-Webs\r\n\r\n<title>IPC Web</title>")
        self.assertTrue(b_cam["matched"])
        b_norm = features.parse_http_cam_banner("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<title>Router Home</title>")
        self.assertFalse(b_norm["matched"])

        # Confirmed RTSP camera
        c_high = features.classify_camera_candidate(
            {"ip": "192.168.1.77", "mac": "AA:BB:CC:11:22:33", "vendor": "Hangzhou Hikvision", "ports": [80]},
            extra_ports=[554],
            rtsp_info={"isRtsp": True, "status": "RTSP/1.0 200 OK"},
        )
        self.assertEqual(c_high["risk"], "high")
        self.assertIn("rtsp_confirmed", c_high["evidence"])

        # Dedicated camera vendor with no open ports -> medium
        c_med = features.classify_camera_candidate(
            {"ip": "192.168.1.88", "mac": "AA:BB:CC:44:55:66", "vendor": "Reolink Digital", "ports": []},
        )
        self.assertEqual(c_med["risk"], "medium")

        # Generic Espressif/Tuya IoT -> low
        c_low = features.classify_camera_candidate(
            {"ip": "192.168.1.99", "mac": "AA:BB:CC:77:88:99", "vendor": "Espressif Inc.", "ports": []},
        )
        self.assertEqual(c_low["risk"], "low")

        # Normal Apple phone -> None (safe)
        c_safe = features.classify_camera_candidate(
            {"ip": "192.168.1.20", "mac": "AA:BB:CC:00:11:22", "vendor": "Apple, Inc.", "kind": "phone", "ports": [62078]},
        )
        self.assertIsNone(c_safe)

    def test_off_network_radio_and_ble_classification(self):
        # Spy camera SoftAP on separate Wi-Fi
        rc_ap = features.classify_radio_camera(
            {"ssid": "V380-441920", "bssid": "12:34:56:78:9A:BC", "signal": 90, "channel": 6, "isOurs": False},
            vendor="",
        )
        self.assertIsNotNone(rc_ap)
        self.assertEqual(rc_ap["risk"], "high")
        self.assertEqual(rc_ap["proximity"], "in_room")

        # Hidden SSID in same room
        rc_hid = features.classify_radio_camera(
            {"ssid": "", "bssid": "AA:BB:CC:DD:EE:FF", "signal": 84, "channel": 1, "isOurs": False},
            vendor="",
        )
        self.assertIsNotNone(rc_hid)
        self.assertIn("hidden_close_ap", rc_hid["evidence"])

        # Normal neighbor Wi-Fi -> None
        rc_norm = features.classify_radio_camera(
            {"ssid": "Neighbor_5G", "bssid": "11:22:33:44:55:66", "signal": 45, "channel": 36, "isOurs": False},
            vendor="TP-Link",
        )
        self.assertIsNone(rc_norm)

        # BLE AirTag / Camera -> high, Espressif -> low
        b_tag = features.classify_ble_device({"mac": "11:22:33:44:55:66", "name": "Apple AirTag", "rssi": -58})
        self.assertEqual(b_tag["risk"], "high")
        b_iot = features.classify_ble_device({"mac": "AA:BB:CC:11:22:33", "name": "", "rssi": -65}, vendor="Espressif Inc.")
        self.assertEqual(b_iot["risk"], "low")


if __name__ == "__main__":
    unittest.main()
