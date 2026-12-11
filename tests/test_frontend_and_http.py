import http.client
import json
import os
import re
import shutil
import subprocess
import threading
import unittest
from http.server import ThreadingHTTPServer

import server

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HTML_PAGES = [
    "index.html",
    "doctor.html",
    "isp-report.html",
    "heatmap.html",
    "wifi-qr.html",
    "gaming.html",
    "dns.html",
    "cameras.html",
]

JS_FILES = [
    "i18n.js",
    "app.js",
    "shell.js",
    "doctor.js",
    "isp-report.js",
    "heatmap.js",
    "wifi-qr.js",
    "gaming.js",
    "dns.js",
    "cameras.js",
]


def _extract_i18n_keys():
    """Extract EN and KA key sets from i18n.js (via Node if available, else regex parser)."""
    i18n_path = os.path.join(REPO_ROOT, "i18n.js")
    node = shutil.which("node")
    if node:
        script = (
            "global.window = {};"
            f"require({json.dumps(i18n_path)});"
            "console.log(JSON.stringify({en: Object.keys(window.I18N.en), ka: Object.keys(window.I18N.ka)}));"
        )
        r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            d = json.loads(r.stdout.strip())
            return set(d["en"]), set(d["ka"])

    with open(i18n_path, "r", encoding="utf-8") as fh:
        txt = fh.read()
    en_part, ka_part = txt.split("\n  ka: {", 1)
    pat = re.compile(r"'([a-zA-Z0-9_.+-]+)'\s*:")
    return set(pat.findall(en_part)), set(pat.findall(ka_part))


class TestFrontendAndI18n(unittest.TestCase):
    def test_all_files_exist(self):
        for name in HTML_PAGES + JS_FILES + ["style.css", "pages.css"]:
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, name)), f"Missing {name}")

    def test_js_syntax_valid(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js not installed")
        for js in JS_FILES:
            path = os.path.join(REPO_ROOT, js)
            r = subprocess.run([node, "--check", path], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"JS syntax error in {js}: {r.stderr}")

    def test_i18n_en_ka_parity_and_html_bindings(self):
        en_keys, ka_keys = _extract_i18n_keys()
        self.assertGreater(len(en_keys), 250)
        missing_in_ka = en_keys - ka_keys
        missing_in_en = ka_keys - en_keys
        self.assertEqual(missing_in_ka, set(), f"Keys missing in Georgian (ka): {missing_in_ka}")
        self.assertEqual(missing_in_en, set(), f"Keys missing in English (en): {missing_in_en}")

        # Verify every data-i18n and data-i18n-attr key across all 7 HTML files exists
        for page in HTML_PAGES:
            with open(os.path.join(REPO_ROOT, page), "r", encoding="utf-8") as fh:
                html = fh.read()
            for key in re.findall(r'data-i18n="([^"]+)"', html):
                self.assertIn(key, en_keys, f"{page}: missing i18n key '{key}' in EN")
                self.assertIn(key, ka_keys, f"{page}: missing i18n key '{key}' in KA")
            for spec in re.findall(r'data-i18n-attr="([^"]+)"', html):
                for pair in spec.split(","):
                    _, key = pair.split(":", 1)
                    self.assertIn(key, en_keys, f"{page}: missing attr i18n key '{key}'")
                    self.assertIn(key, ka_keys, f"{page}: missing attr i18n key '{key}'")

        # Verify all literal t('key') lookups across all new JS files exist in EN and KA
        for js in ("shell.js", "doctor.js", "isp-report.js", "heatmap.js", "wifi-qr.js", "gaming.js", "dns.js", "cameras.js"):
            with open(os.path.join(REPO_ROOT, js), "r", encoding="utf-8") as fh:
                code = fh.read()
            for key in re.findall(r"\bt\(\s*'([a-zA-Z0-9_.+-]+)'", code):
                self.assertIn(key, en_keys, f"{js}: missing literal t('{key}') in EN")
                self.assertIn(key, ka_keys, f"{js}: missing literal t('{key}') in KA")


class TestLiveHttpServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._backups = {}
        for fn in ("isp_profile.json", "heatmap.json"):
            p = os.path.join(REPO_ROOT, fn)
            if os.path.isfile(p):
                with open(p, "rb") as fh:
                    cls._backups[p] = fh.read()
            else:
                cls._backups[p] = None

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        for p, data in cls._backups.items():
            if data is None:
                if os.path.isfile(p):
                    os.remove(p)
            else:
                with open(p, "wb") as fh:
                    fh.write(data)

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, resp.getheader("Content-Type") or "", raw
        finally:
            conn.close()

    def test_all_seven_website_pages_and_assets_serve_200(self):
        routes = ["/", "/doctor", "/isp-report", "/heatmap", "/wifi-qr", "/gaming", "/dns", "/cameras"]
        for route in routes:
            st, ctype, raw = self._req("GET", route)
            self.assertEqual(st, 200, f"Route {route} returned {st}")
            self.assertIn("text/html", ctype)
            self.assertIn(b"<!DOCTYPE html>", raw)

        for asset in ["/style.css", "/pages.css", "/i18n.js", "/shell.js", "/app.js"]:
            st, _, raw = self._req("GET", asset)
            self.assertEqual(st, 200, f"Asset {asset} failed")
            self.assertGreater(len(raw), 100)

    def test_security_host_csrf_and_private_files(self):
        # Non-localhost Host header rejected
        st, _, _ = self._req("GET", "/api/info", headers={"Host": "evil.example.com"})
        self.assertEqual(st, 403)

        # POST without X-Requested-With rejected
        st, _, _ = self._req("POST", "/api/wifi-qr", body={"ssid": "Test"})
        self.assertEqual(st, 403)

        # Source & private runtime files hidden
        for priv in ("/server.py", "/features.py", "/qrcode_gen.py", "/history.json", "/heatmap.json"):
            st, _, _ = self._req("GET", priv)
            self.assertEqual(st, 404, f"Private file {priv} must return 404")

    def test_feature_json_apis_end_to_end(self):
        # 1. Info & Metrics
        st, _, raw = self._req("GET", "/api/info")
        self.assertEqual(st, 200)
        self.assertIn("python", json.loads(raw))

        # 2. Wi-Fi QR POST API
        csrf = {"X-Requested-With": "wifi-monitor"}
        st, _, raw = self._req("POST", "/api/wifi-qr",
                               body={"ssid": "GuestNet", "password": "Password123", "auth": "WPA", "hidden": False},
                               headers=csrf)
        self.assertEqual(st, 200)
        qr = json.loads(raw)
        self.assertTrue(qr["ok"])
        self.assertIn("<svg", qr["svg"])
        self.assertGreaterEqual(qr["size"], 25)

        # 3. ISP Report Profile & Read
        st, _, raw = self._req("POST", "/api/isp-report/profile",
                               body={"ispName": "Silknet", "planDown": 150, "planUp": 150, "customerId": "GE-777"},
                               headers=csrf)
        self.assertEqual(st, 200)
        rep = json.loads(raw)
        self.assertEqual(rep["profile"]["ispName"], "Silknet")
        self.assertEqual(rep["profile"]["planDown"], 150)

        # 4. Heatmap GET & POST
        st, _, raw = self._req("GET", "/api/heatmap")
        self.assertEqual(st, 200)
        hm = json.loads(raw)
        self.assertIn("heatmap", hm)
        self.assertIn("analysis", hm)

        hm_state = hm["heatmap"]
        hm_state["points"].append({"id": "pt_test", "x": 200, "y": 200, "label": "Desk", "rssi": -55, "signalPct": 90})
        st, _, raw = self._req("POST", "/api/heatmap", body=hm_state, headers=csrf)
        self.assertEqual(st, 200)
        hm2 = json.loads(raw)
        self.assertEqual(hm2["analysis"]["stats"]["pointCount"], len(hm_state["points"]))


if __name__ == "__main__":
    unittest.main()
