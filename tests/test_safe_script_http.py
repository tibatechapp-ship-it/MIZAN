"""Regression tests for strict external HTTPS fetch validation."""
import sys
from pathlib import Path
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from _safe_http import _ApprovedRedirects, validate_https_url


def test_accepts_only_explicit_https_host():
    assert validate_https_url(
        "https://huggingface.co/api/datasets/x",
        {"huggingface.co"},
    ) == "https://huggingface.co/api/datasets/x"


def test_rejects_file_http_and_unapproved_hosts():
    for url in (
        "file:///etc/passwd",
        "http://huggingface.co/api/datasets/x",
        "https://attacker.example/data",
        "https://user:pass@huggingface.co/data",
        "https://huggingface.co:8443/data",
        "https://huggingface.co/data#fragment",
    ):
        try:
            validate_https_url(url, {"huggingface.co"})
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe URL was accepted: {url}")


def test_redirect_handler_rejects_downgrade_and_cross_host_redirects():
    handler = _ApprovedRedirects({"huggingface.co"})
    request = Request("https://huggingface.co/start")
    for target in (
        "http://huggingface.co/redirect",
        "https://attacker.example/redirect",
        "file:///etc/passwd",
    ):
        try:
            handler.redirect_request(
                request, None, 302, "Found", {}, target,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsafe redirect was accepted: {target}")
