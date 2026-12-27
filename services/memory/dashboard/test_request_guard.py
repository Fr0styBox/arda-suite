#!/usr/bin/env python3
"""The dashboard has no login: only its own page and local scripts may talk to it."""

import http.client
import importlib.util
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

MCP = json.dumps({"name": "probe", "command": "true"})
EMPTY = {"mcpServers": {}}


class TestRequestGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        # Resolved: macOS temp dirs are symlinks and the delete route compares real paths.
        cls.home = Path(cls.tmp.name).resolve()
        cls.env = patch.dict(os.environ, {"HOME": str(cls.home)})
        cls.env.start()
        # A private copy of the module, so its paths resolve under the temporary HOME
        # even if another test already imported `server`.
        spec = importlib.util.spec_from_file_location("server_under_guard_test", HERE / "server.py")
        cls.server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.server)
        assert cls.server.CLAUDE_JSON.parent == cls.home, "refusing to touch the real HOME"
        cls.server.Handler.log_message = lambda *args: None
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), cls.server.Handler)
        cls.port = cls.httpd.server_port
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.env.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.server.CLAUDE_JSON.write_text(json.dumps(EMPTY), encoding="utf-8")

    def request(self, method, path, body=None, headers=(), host=None):
        """Send exactly these headers; `host` defaults to the server's own address."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        hosts = [f"127.0.0.1:{self.port}"] if host is None else host
        for value in [hosts] if isinstance(hosts, str) else hosts:
            conn.putheader("Host", value)
        headers = list(headers)
        if body is not None:
            if not any(name == "Content-Type" for name, _ in headers):
                headers.append(("Content-Type", "application/json"))
            headers.append(("Content-Length", str(len(body))))
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders(body.encode() if body is not None else None)
        response = conn.getresponse()
        response.read()
        return response.status

    def assert_untouched(self):
        self.assertEqual(json.loads(self.server.CLAUDE_JSON.read_text(encoding="utf-8")), EMPTY)

    def every_method(self, **kwargs):
        return {
            "GET /": self.request("GET", "/", **kwargs),
            "GET /api": self.request("GET", "/api/nope", **kwargs),
            "POST": self.request("POST", "/api/mcp", body=MCP, **kwargs),
            "PATCH": self.request("PATCH", "/api/nope", body="{}", **kwargs),
            "PUT": self.request("PUT", "/api/nope", body="{}", **kwargs),
            "DELETE": self.request("DELETE", "/api/mcp?name=probe", **kwargs),
        }

    def test_foreign_and_null_origins_are_refused_on_every_method(self):
        port = self.port
        for origin in ("https://evil.example", "http://evil.example", "null", "",
                       f"http://localhost.evil.example:{port}", f"http://127.0.0.1.evil.example:{port}",
                       f"https://localhost:{port}", "http://localhost:1", "http://localhost",
                       f"http://user@localhost:{port}", "http://[::1"):
            with self.subTest(origin=origin):
                got = self.every_method(headers=[("Origin", origin)])
                self.assertEqual(got, dict.fromkeys(got, 403))
                self.assert_untouched()

    def test_foreign_rebound_and_malformed_hosts_are_refused_on_every_method(self):
        port = self.port
        own = f"127.0.0.1:{port}"
        for host in ("evil.example", f"evil.example:{port}", f"localhost.evil.example:{port}",
                     f"127.0.0.1.evil.example:{port}", f"0.0.0.0:{port}", f"192.0.2.1:{port}",
                     "localhost", "localhost:1", "localhost:port", f"user@localhost:{port}",
                     f"localhost:{port}/x", "[::1", "", [], [own, "evil.example"]):
            with self.subTest(host=host):
                got = self.every_method(host=host)
                self.assertEqual(got, dict.fromkeys(got, 421))
                self.assert_untouched()

    def test_no_other_page_can_frame_the_dashboard(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "/")
        response = conn.getresponse()
        response.read()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(response.getheader("Content-Security-Policy"), "frame-ancestors 'none'")

    def test_cross_site_requests_are_refused_even_without_origin(self):
        for site in ("cross-site", "same-site"):
            with self.subTest(site=site):
                headers = [("Sec-Fetch-Site", site)]
                self.assertEqual(self.request("POST", "/api/mcp", body=MCP, headers=headers), 403)
                self.assertEqual(self.request("POST", "/nope", body="{}", headers=headers), 403)
                self.assertEqual(self.request("GET", "/api/nope", headers=headers), 403)
                # Following a link to the page itself is harmless and stays allowed.
                self.assertEqual(self.request("GET", "/", headers=headers), 200)
                self.assert_untouched()

    def test_a_second_origin_header_is_refused(self):
        headers = [("Origin", f"http://127.0.0.1:{self.port}"), ("Origin", "https://evil.example")]
        self.assertEqual(self.request("POST", "/api/mcp", body=MCP, headers=headers), 403)
        self.assert_untouched()

    def test_a_non_loopback_peer_is_refused_even_with_a_local_host_header(self):
        accept = self.httpd.get_request

        def from_the_network():
            sock, (_, port) = accept()
            return sock, ("192.0.2.1", port)

        with patch.object(self.httpd, "get_request", from_the_network):
            self.assertEqual(self.request("POST", "/api/mcp", body=MCP), 421)
        self.assert_untouched()

    def test_a_request_without_headers_is_refused(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(b"GET /api/nope\r\n\r\n")
            self.assertIn(b"local clients only", sock.makefile("rb").read())

    def test_a_negative_or_non_numeric_length_is_refused(self):
        for length in ("-1", "+5", "1_0", "abc"):
            with self.subTest(length=length):
                status = self.request("POST", "/api/mcp", headers=[
                    ("Content-Type", "application/json"), ("Content-Length", length)])
                self.assertEqual(status, 400)
                self.assert_untouched()

    def test_mutating_requests_need_a_json_content_type(self):
        for content_type in ("text/plain", "text/plain;charset=UTF-8",
                             "application/x-www-form-urlencoded", "multipart/form-data"):
            for method in ("POST", "PATCH", "PUT"):
                with self.subTest(method=method, content_type=content_type):
                    status = self.request(method, "/api/mcp", body=MCP,
                                          headers=[("Content-Type", content_type)])
                    self.assertEqual(status, 415)
                    self.assert_untouched()

    def test_refusal_comes_before_the_body_is_read(self):
        status = self.request("POST", "/api/mcp", headers=[
            ("Origin", "https://evil.example"), ("Content-Length", "1000")])
        self.assertEqual(status, 403)

    def test_the_bundled_ui_and_local_scripts_still_work(self):
        port = self.port
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"LOCALHOST:{port}", f"[::1]:{port}"):
            for origin in ([], [("Origin", f"http://{host}")]):
                with self.subTest(host=host, origin=origin):
                    headers = origin + [("Sec-Fetch-Site", "same-origin")]
                    self.assertEqual(self.request("GET", "/", host=host, headers=headers), 200)
                    self.assertEqual(self.request("POST", "/api/mcp", body=MCP, host=host, headers=headers), 200)
                    saved = json.loads(self.server.CLAUDE_JSON.read_text(encoding="utf-8"))
                    self.assertIn("probe", saved["mcpServers"])
                    self.assertEqual(self.request("DELETE", "/api/mcp?name=probe", host=host, headers=headers), 200)
                    self.assert_untouched()
                    for method in ("PATCH", "PUT"):
                        self.assertEqual(self.request(method, "/api/nope", body="{}", host=host, headers=headers), 404)

    def test_every_ui_request_with_a_body_declares_json(self):
        write = re.compile(r"""\bmethod['"]?\s*:[^,}]*?['"`](POST|PATCH|PUT)['"`]""", re.I)
        for page in (self.server.PAGE_HTML, self.server.ARCH_PAGE_HTML):
            calls = list(write.finditer(page))
            self.assertTrue(calls, "no write calls found: the pattern no longer matches the UI")
            for call in calls:
                statement = page[call.start():].split(";", 1)[0]
                self.assertIn("application/json", statement)


if __name__ == "__main__":
    unittest.main()
