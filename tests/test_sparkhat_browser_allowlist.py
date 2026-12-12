"""Unit tests for the vendored sparkhat_browser allowlist — pure logic, no browser.

Adapted from MUSE CONSULTATION 01 tests/test_allowlist.py (pytest) to
the repo's unittest discovery, with the import path changed to the
vendored location. No behaviour change.
"""
import json
import tempfile
import unittest
from pathlib import Path

from runtime.browser_agent.sparkhat_browser.allowlist import (
    Allowlist,
    AllowlistEntry,
    BlockedUrl,
)


class AllowlistTests(unittest.TestCase):
    def test_exact_host_allowed(self):
        al = Allowlist.from_strings(["example.com"])
        self.assertTrue(al.is_allowed("https://example.com/"))
        self.assertTrue(al.is_allowed("https://example.com:443/path?q=1"))
        self.assertTrue(al.is_allowed("http://example.com/"))
        self.assertFalse(al.is_allowed("https://evil-example.com/"))
        self.assertFalse(al.is_allowed("https://example.com.evil.com/"))
        self.assertFalse(al.is_allowed("https://sub.example.com/"))

    def test_wildcard_subdomains(self):
        al = Allowlist.from_strings(["*.example.com"])
        self.assertTrue(al.is_allowed("https://a.example.com/"))
        self.assertTrue(al.is_allowed("https://deep.a.example.com/"))
        self.assertFalse(al.is_allowed("https://example.com/"))
        self.assertFalse(al.is_allowed("https://example.com.evil.com/"))

    def test_port_pinning(self):
        al = Allowlist.from_strings(["127.0.0.1:8765"])
        self.assertTrue(al.is_allowed("http://127.0.0.1:8765/login"))
        self.assertFalse(al.is_allowed("http://127.0.0.1:9999/login"))
        self.assertFalse(al.is_allowed("http://127.0.0.1/login"))  # default port 80 != 8765

    def test_no_port_means_any_port(self):
        al = Allowlist.from_strings(["127.0.0.1"])
        self.assertTrue(al.is_allowed("http://127.0.0.1:12345/x"))
        self.assertTrue(al.is_allowed("http://127.0.0.1/x"))

    def test_non_http_schemes_blocked(self):
        al = Allowlist.from_strings(["example.com"])
        for url in ["file:///etc/passwd", "chrome://settings", "data:text/html,hi",
                    "javascript:alert(1)", "ftp://example.com/x", ""]:
            with self.subTest(url=url):
                self.assertFalse(al.is_allowed(url))

    def test_case_insensitive_and_trailing_dot(self):
        al = Allowlist.from_strings(["Example.COM"])
        self.assertTrue(al.is_allowed("https://EXAMPLE.com/"))
        self.assertTrue(al.is_allowed("https://example.com./"))

    def test_malformed_urls_blocked(self):
        al = Allowlist.from_strings(["example.com"])
        self.assertFalse(al.is_allowed("https://"))
        self.assertFalse(al.is_allowed("not a url"))
        self.assertFalse(al.is_allowed("https://example.com:99999/"))

    def test_check_raises_blocked_url(self):
        al = Allowlist.from_strings(["example.com"])
        with self.assertRaises(BlockedUrl):
            al.check("https://other.com/")
        al.check("https://example.com/")  # no raise

    def test_load_from_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "allowlist.json"
            path.write_text(json.dumps({"allowed_hosts": ["127.0.0.1:8080", "*.example.com"]}))
            al = Allowlist.from_file(path)
        self.assertTrue(al.is_allowed("http://127.0.0.1:8080/"))
        self.assertTrue(al.is_allowed("https://a.example.com/"))
        self.assertFalse(al.is_allowed("https://example.com/"))

    def test_invalid_entries_rejected(self):
        for bad in ["", "http://example.com", "example.com/path", "example.com:abc",
                    "*.", "example.com:70000"]:
            with self.subTest(entry=bad):
                with self.assertRaises(ValueError):
                    AllowlistEntry.parse(bad)


if __name__ == "__main__":
    unittest.main()
