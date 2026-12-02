"""Regression tests for strict external HTTPS fetch validation."""
import sys
import unittest
from pathlib import Path
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from _safe_http import _ApprovedRedirects, open_https, validate_https_url  # noqa: E402


class SafeScriptHTTPTests(unittest.TestCase):
    def test_accepts_only_explicit_https_host(self):
        self.assertEqual(
            validate_https_url(
                "https://huggingface.co/api/datasets/x",
                {"huggingface.co"},
            ),
            "https://huggingface.co/api/datasets/x",
        )

    def test_rejects_file_http_and_unapproved_hosts(self):
        unsafe_urls = (
            "file:///etc/passwd",
            "http://huggingface.co/api/datasets/x",
            "https://attacker.example/data",
            "https://user:pass@huggingface.co/data",
            "https://huggingface.co:8443/data",
            "https://huggingface.co/data#fragment",
        )
        for url in unsafe_urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_https_url(url, {"huggingface.co"})

    def test_redirect_handler_rejects_downgrade_and_cross_host_redirects(self):
        handler = _ApprovedRedirects({"huggingface.co"})
        request = Request("https://huggingface.co/start")
        unsafe_targets = (
            "http://huggingface.co/redirect",
            "https://attacker.example/redirect",
            "file:///etc/passwd",
        )
        for target in unsafe_targets:
            with self.subTest(target=target), self.assertRaises(ValueError):
                handler.redirect_request(
                    request, None, 302, "Found", {}, target,
                )

    def test_redirect_handler_allows_same_approved_host(self):
        handler = _ApprovedRedirects({"huggingface.co"})
        request = Request("https://huggingface.co/start")
        self.assertIsNotNone(
            handler.redirect_request(
                request, None, 302, "Found", {},
                "https://huggingface.co/next",
            )
        )

    def test_open_rejects_invalid_url_before_network(self):
        with self.assertRaises(ValueError):
            open_https(
                "http://huggingface.co/api/datasets/x",
                allowed_hosts={"huggingface.co"},
            )


if __name__ == "__main__":
    unittest.main()
