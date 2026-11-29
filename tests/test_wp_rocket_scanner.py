#!/usr/bin/env python3
"""Tests for wp_rocket_scanner.py.

Covers version parsing and grading (including the 3.15 lower bound,
the bare-version trap and the features-off downgrade), live probing
against a mock WordPress server, local install inspection, planted
PHP hunting, access-log patterns (plain and gzipped), inventory mode
and CLI exit codes.
"""

import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import wp_rocket_scanner as scanner

FIXED = (3, 24, 2)


# ---------------------------------------------------------------------------
# Version parsing and grading
# ---------------------------------------------------------------------------

class TestVersionParsing(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(scanner.parse_version("3.24.1"), ((3, 24, 1), False))

    def test_bare(self):
        self.assertEqual(scanner.parse_version("3.24"), (None, True))

    def test_garbage(self):
        self.assertEqual(scanner.parse_version("garbage"), (None, False))

    def test_none(self):
        self.assertEqual(scanner.parse_version(None), (None, False))

    def test_whitespace(self):
        self.assertEqual(scanner.parse_version("  3.24.2\n"), ((3, 24, 2), False))


class TestGrading(unittest.TestCase):
    def test_vulnerable_band(self):
        for raw in ("3.15.0", "3.20.1", "3.24.1"):
            version, _ = scanner.parse_version(raw)
            verdict, _ = scanner.grade_version(version)
            self.assertEqual(verdict, "VULNERABLE", raw)

    def test_patched(self):
        for raw in ("3.24.2", "3.24.3", "3.25.0"):
            version, _ = scanner.parse_version(raw)
            verdict, _ = scanner.grade_version(version)
            self.assertEqual(verdict, "PATCHED", raw)

    def test_below_3_15_is_unknown_not_clean(self):
        # Vendor says the flaw starts at 3.15; Patchstack/CNA list
        # every version before 3.24.2. The disagreement grades
        # UNKNOWN, never a clean bill.
        for raw in ("3.14.2", "3.10.0", "2.9.9"):
            version, _ = scanner.parse_version(raw)
            verdict, detail = scanner.grade_version(version)
            self.assertEqual(verdict, "UNKNOWN", raw)
            self.assertIn("3.24.2", detail)

    def test_features_off_downgrades(self):
        version, _ = scanner.parse_version("3.24.1")
        verdict, detail = scanner.grade_version(version, features_off=True)
        self.assertEqual(verdict, "NOT-EXPOSED")
        self.assertIn("3.24.2", detail)

    def test_features_off_does_not_change_patched(self):
        version, _ = scanner.parse_version("3.24.2")
        verdict, _ = scanner.grade_version(version, features_off=True)
        self.assertEqual(verdict, "PATCHED")

    def test_no_version(self):
        verdict, _ = scanner.grade_version(None)
        self.assertEqual(verdict, "UNKNOWN")


# ---------------------------------------------------------------------------
# Mock WordPress server
# ---------------------------------------------------------------------------

class MockWPHandler(BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        route = self.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        status, body = route
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


def start_mock_server(routes):
    MockWPHandler.routes = routes
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockWPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


HOMEPAGE_VULN = """<html><head>
<link rel="stylesheet" href="/wp-content/plugins/wp-rocket/assets/css/lazyload.css?ver=3.24.1">
<script src="/wp-content/plugins/wp-rocket/assets/js/lazyload/16.1/lazyload.min.js?ver=3.24.1"></script>
</head><body>
<!-- This website is like a Rocket, isn't it? Performance optimized by WP Rocket. Learn more: https://wp-rocket.me -->
<div data-rocket-lazyload>hello</div>
</body></html>"""

HOMEPAGE_PATCHED_ASSETS = """<html><head>
<script src="/wp-content/plugins/wp-rocket/assets/js/lazyload/16.1/lazyload.min.js?ver=3.24.2"></script>
</head><body>
<!-- This website is like a Rocket, isn't it? Performance optimized by WP Rocket. Learn more: https://wp-rocket.me -->
</body></html>"""

HOMEPAGE_NO_VERSION = """<html><head>
<script src="/wp-content/plugins/wp-rocket/assets/js/lazyload/16.1/lazyload.min.js"></script>
</head><body>
<!-- This website is like a Rocket, isn't it? Performance optimized by WP Rocket. Learn more: https://wp-rocket.me -->
</body></html>"""

HOMEPAGE_CLEAN = "<html><body><p>just a blog</p></body></html>"

README_VULN = """=== WP Rocket ===
Contributors: wp-media
Stable tag: 3.24.1
Requires at least: 5.3
"""

README_PATCHED = """=== WP Rocket ===
Contributors: wp-media
Stable tag: 3.24.2
Requires at least: 5.3
"""


class TestProbeUrl(unittest.TestCase):
    def test_vulnerable_from_readme(self):
        server, base = start_mock_server({
            "/": (200, HOMEPAGE_VULN),
            "/wp-content/plugins/wp-rocket/readme.txt": (200, README_VULN),
            "/wp-admin/admin-ajax.php?action=rocket_beacon": (200, "0"),
        })
        try:
            verdict, _detail, version, notes = scanner.probe_url(base)
            self.assertEqual(verdict, "VULNERABLE")
            self.assertEqual(version, (3, 24, 1))
            self.assertTrue(any("readme.txt" in n for n in notes))
        finally:
            server.shutdown()

    def test_patched_from_assets_when_readme_blocked(self):
        server, base = start_mock_server({
            "/": (200, HOMEPAGE_PATCHED_ASSETS),
            "/wp-content/plugins/wp-rocket/readme.txt": (403, "forbidden"),
            "/wp-admin/admin-ajax.php?action=rocket_beacon": (200, "0"),
        })
        try:
            verdict, _detail, version, notes = scanner.probe_url(base)
            self.assertEqual(verdict, "PATCHED")
            self.assertEqual(version, (3, 24, 2))
            self.assertTrue(any("readme.txt" in n and "403" in n for n in notes))
        finally:
            server.shutdown()

    def test_no_wp_rocket(self):
        server, base = start_mock_server({"/": (200, HOMEPAGE_CLEAN)})
        try:
            verdict, _detail, version, _notes = scanner.probe_url(base)
            self.assertEqual(verdict, "NOT-EXPOSED")
            self.assertIsNone(version)
        finally:
            server.shutdown()

    def test_present_but_no_version(self):
        server, base = start_mock_server({
            "/": (200, HOMEPAGE_NO_VERSION),
            "/wp-content/plugins/wp-rocket/readme.txt": (404, "not found"),
            "/wp-admin/admin-ajax.php?action=rocket_beacon": (200, "0"),
        })
        try:
            verdict, _detail, version, _notes = scanner.probe_url(base)
            self.assertEqual(verdict, "UNKNOWN")
            self.assertIsNone(version)
        finally:
            server.shutdown()

    def test_beacon_note_is_presence_only(self):
        server, base = start_mock_server({
            "/": (200, HOMEPAGE_VULN),
            "/wp-content/plugins/wp-rocket/readme.txt": (200, README_VULN),
            "/wp-admin/admin-ajax.php?action=rocket_beacon": (200, "0"),
        })
        try:
            _verdict, _detail, _version, notes = scanner.probe_url(base)
            self.assertTrue(any("presence only" in n for n in notes))
        finally:
            server.shutdown()

    def test_homepage_down(self):
        server, base = start_mock_server({})
        server.shutdown()
        verdict, _detail, version, _notes = scanner.probe_url(base)
        self.assertEqual(verdict, "UNKNOWN")
        self.assertIsNone(version)


# ---------------------------------------------------------------------------
# Local install inspection
# ---------------------------------------------------------------------------

class TestLocalDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        plugin = self.root / "wp-content" / "plugins" / "wp-rocket"
        plugin.mkdir(parents=True)
        (plugin / "readme.txt").write_text(README_VULN)
        (self.root / "wp-content" / "uploads").mkdir(parents=True)
        (self.root / "wp-content" / "wp-rocket-config").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_version_from_readme(self):
        version, _findings, notes = scanner.read_local_dir(str(self.root))
        self.assertEqual(version, (3, 24, 1))
        self.assertTrue(any("readme.txt" in n for n in notes))

    def test_version_from_plugin_header_fallback(self):
        (self.root / "wp-content" / "plugins" / "wp-rocket" / "readme.txt").unlink()
        plugin_file = self.root / "wp-content" / "plugins" / "wp-rocket" / "wp-rocket.php"
        plugin_file.write_text("<?php\n/*\nPlugin Name: WP Rocket\nVersion: 3.24.0\n*/\n")
        version, _findings, _notes = scanner.read_local_dir(str(self.root))
        self.assertEqual(version, (3, 24, 0))

    def test_planted_php_in_uploads(self):
        (self.root / "wp-content" / "uploads" / "shell.php").write_text("<?php evil();")
        _version, findings, _notes = scanner.read_local_dir(str(self.root))
        planted = [f for f in findings if f["kind"] == "PLANTED-PHP"]
        self.assertEqual(len(planted), 1)
        self.assertIn("uploads", planted[0]["file"])

    def test_stray_php_in_wp_content_root(self):
        (self.root / "wp-content" / "backdoor.php").write_text("<?php evil();")
        _version, findings, _notes = scanner.read_local_dir(str(self.root))
        planted = [f for f in findings if f["kind"] == "PLANTED-PHP"]
        self.assertEqual(len(planted), 1)
        self.assertIn("backdoor.php", planted[0]["file"])

    def test_index_php_in_wp_content_root_is_fine(self):
        (self.root / "wp-content" / "index.php").write_text("<?php // silence")
        _version, findings, _notes = scanner.read_local_dir(str(self.root))
        planted = [f for f in findings if f["kind"] == "PLANTED-PHP"]
        self.assertEqual(planted, [])

    def test_wp_media_php_in_config_flagged(self):
        planted = self.root / "wp-content" / "wp-rocket-config" / "wp-media-abc123.php"
        planted.write_text("<?php evil();")
        # Modified after exploitation began: review first.
        # 1795600000 = 2026-11-25 12:26 UTC.
        os.utime(planted, (1795600000, 1795600000))
        _version, findings, _notes = scanner.read_local_dir(str(self.root))
        review = [f for f in findings if f["kind"] == "REVIEW-CONFIG-PHP"]
        self.assertEqual(len(review), 1)
        self.assertIn("wp-media-*.php", review[0]["reason"])
        self.assertIn("2026-11-25", review[0]["reason"])

    def test_missing_path(self):
        version, findings, notes = scanner.read_local_dir(str(self.root / "nope"))
        self.assertIsNone(version)
        self.assertEqual(findings, [])
        self.assertTrue(any("does not exist" in n for n in notes))


# ---------------------------------------------------------------------------
# Access-log hunting
# ---------------------------------------------------------------------------

LOG_LINES = [
    '10.0.0.1 - - [26/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1234',
    '103.235.74.71 - - [26/Nov/2026:10:01:00 +0000] "POST /wp-admin/admin-ajax.php HTTP/1.1" 200 2 "action=rocket_beacon"',
    '157.245.122.230 - - [26/Nov/2026:10:02:00 +0000] "POST /wp-admin/admin-ajax.php?action=rocket_beacon HTTP/1.1" 200 2',
    '1.2.3.4 - - [26/Nov/2026:10:03:00 +0000] "GET /wp-content/uploads/wp-media-x9.php HTTP/1.1" 200 45',
    '5.6.7.8 - - [26/Nov/2026:10:04:00 +0000] "GET /?x=http://evil.nip.io/payload.txt HTTP/1.1" 200 3',
]


class TestAccessLog(unittest.TestCase):
    def _write_log(self, lines, gz=False):
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".log.gz" if gz else ".log")
        if gz:
            with gzip.open(tmp.name, "wt") as handle:
                handle.write("\n".join(lines) + "\n")
        else:
            Path(tmp.name).write_text("\n".join(lines) + "\n")
        return tmp.name

    def test_hits(self):
        path = self._write_log(LOG_LINES)
        try:
            hits, notes = scanner.scan_access_log(path)
            labels = [h["pattern"] for h in hits]
            self.assertEqual(len(hits), 4)
            self.assertTrue(any("rocket_beacon" in label for label in labels))
            self.assertTrue(any("attacker IP" in label for label in labels))
            self.assertTrue(any("wp-media" in label or "uploads" in label for label in labels))
            self.assertTrue(any("nip.io" in label for label in labels))
            self.assertTrue(any("scanned 5 lines" in n for n in notes))
        finally:
            os.unlink(path)

    def test_gzipped_log(self):
        path = self._write_log(LOG_LINES, gz=True)
        try:
            hits, _notes = scanner.scan_access_log(path)
            self.assertEqual(len(hits), 4)
        finally:
            os.unlink(path)

    def test_clean_log(self):
        path = self._write_log([LOG_LINES[0]])
        try:
            hits, notes = scanner.scan_access_log(path)
            self.assertEqual(hits, [])
            self.assertTrue(any("0 matching" in n for n in notes))
        finally:
            os.unlink(path)

    def test_missing_log(self):
        hits, notes = scanner.scan_access_log("/nonexistent/access.log")
        self.assertEqual(hits, [])
        self.assertTrue(any("does not exist" in n for n in notes))


# ---------------------------------------------------------------------------
# Inventory mode and CLI
# ---------------------------------------------------------------------------

class TestInventory(unittest.TestCase):
    def test_grade_one_version(self):
        result = scanner.grade_one({"host": "a", "version": "3.24.1"})
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["version"], "3.24.1")

    def test_grade_one_patched_with_log_hits_becomes_vulnerable(self):
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
        Path(tmp.name).write_text("\n".join(LOG_LINES) + "\n")
        try:
            result = scanner.grade_one({"host": "b", "version": "3.24.2",
                                        "access_log": tmp.name})
            self.assertEqual(result["verdict"], "VULNERABLE")
            self.assertTrue(any("does not undo a break-in" in n
                                for n in result["notes"]))
        finally:
            os.unlink(tmp.name)

    def test_grade_one_no_input(self):
        result = scanner.grade_one({"host": "c"})
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_grade_one_bare_version(self):
        result = scanner.grade_one({"host": "d", "version": "3.24"})
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_cli_exit_codes(self):
        self.assertEqual(scanner.main(["--version", "3.24.1"]), 1)
        self.assertEqual(scanner.main(["--version", "3.24.2"]), 0)
        self.assertEqual(scanner.main(["--version", "3.14.2"]), 2)
        self.assertEqual(scanner.main(["--list"]), 0)
        self.assertEqual(scanner.main([]), 3)

    def test_cli_json(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = scanner.main(["--version", "3.24.1", "--json"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data[0]["verdict"], "VULNERABLE")


if __name__ == "__main__":
    unittest.main()
