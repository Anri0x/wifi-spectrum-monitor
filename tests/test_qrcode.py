import unittest
import qrcode_gen


class TestQrCodeGenerator(unittest.TestCase):
    def test_bch_format_and_version_vectors(self):
        # ISO/IEC 18004 Table C.1: data 00000 -> 0x5412
        self.assertEqual(qrcode_gen._bch_format_bits(0b00, 0), 0x5412)
        # ISO/IEC 18004 Table D.1: version 7 -> 0x07C94
        self.assertEqual(qrcode_gen._bch_version_bits(7), 0x07C94)

    def test_qr_matrix_structure_and_finders(self):
        payload = qrcode_gen.wifi_qr_payload("MyHomeWiFi", "SuperSecret123!", "WPA", False)
        self.assertEqual(payload, "WIFI:T:WPA;S:MyHomeWiFi;P:SuperSecret123!;;")
        mat = qrcode_gen.encode_qr_matrix(payload)
        n = len(mat)
        self.assertGreaterEqual(n, 25)
        self.assertEqual((n - 17) % 4, 0)
        self.assertTrue(all(len(row) == n for row in mat))

        # Verify 7x7 finder corners (top-left, top-right, bottom-left)
        for top, left in ((0, 0), (0, n - 7), (n - 7, 0)):
            for r in range(7):
                for c in range(7):
                    expected = r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4)
                    self.assertEqual(mat[top + r][left + c], expected)

    def test_wifi_special_character_escaping_and_utf8(self):
        payload = qrcode_gen.wifi_qr_payload('Cafe; "Tbilisi":1', r'p\ass;word,1', "WPA3", True)
        self.assertIn(r'S:Cafe\;\ \"Tbilisi\"\:1;' if False else r'S:Cafe\; \"Tbilisi\"\:1;', payload)
        self.assertIn(r'P:p\\ass\;word\,1;', payload)
        self.assertIn("H:true;", payload)

        # Georgian UTF-8 SSID encoding
        ka_payload = qrcode_gen.wifi_qr_payload("სახლის_WiFi", "პაროლი12345", "WPA")
        mat = qrcode_gen.encode_qr_matrix(ka_payload)
        svg = qrcode_gen.matrix_to_svg(mat)
        self.assertTrue(svg.startswith("<svg "))
        self.assertIn("<path ", svg)


if __name__ == "__main__":
    unittest.main()
