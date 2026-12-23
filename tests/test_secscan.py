from __future__ import annotations

import http.server
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secscan import audit_headers, audit_url, score_headers


class _HardenedHandler(http.server.BaseHTTPRequestHandler):
    server_version = "HardenedApp"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Set-Cookie", "sid=abc; HttpOnly; Secure; SameSite=Strict")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        return


class TestSecScan(unittest.TestCase):
    def test_detects_missing_headers_and_insecure_cookie(self) -> None:
        f = audit_headers({"Server": "nginx/1.24.0", "Access-Control-Allow-Origin": "*", "Set-Cookie": "sid=1"})
        ids = {x.rule_id for x in f}
        self.assertTrue({"SEC001", "SEC002", "SEC003", "SEC004", "SEC006", "SEC007", "SEC008", "SEC009", "SEC010"}.issubset(ids))
        self.assertLess(score_headers(f), 50)

    def test_hardened_loopback_scores_100(self) -> None:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HardenedHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            res = audit_url(f"http://127.0.0.1:{port}/")
            self.assertEqual(res["score"], 100)
            self.assertEqual(res["findings"], [])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
