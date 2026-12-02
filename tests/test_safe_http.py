from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from _safe_http import _ApprovedRedirects, open_https, validate_https_url


@pytest.mark.parametrize(
    "url",
    [
        "http://api.github.com/repos/example/project",
        "https://evil.example/resource",
        "https://user:pass@api.github.com/repos/example/project",
        "https://api.github.com:8443/repos/example/project",
        "https://api.github.com/repos/example/project#fragment",
        "https://api.github.com.evil.example/repos/example/project",
        "file:///etc/passwd",
    ],
)
def test_rejects_unapproved_or_ambiguous_urls(url):
    with pytest.raises(ValueError):
        validate_https_url(url, {"api.github.com"})


def test_accepts_exact_approved_https_host():
    url = "https://api.github.com/repos/example/project"
    assert validate_https_url(url, {"api.github.com"}) == url


def test_redirect_to_unapproved_host_is_rejected():
    handler = _ApprovedRedirects({"api.github.com"})
    with pytest.raises(ValueError):
        handler.redirect_request(
            None, None, 302, "Found", {}, "https://evil.example/"
        )


def test_redirect_to_approved_host_is_allowed():
    handler = _ApprovedRedirects({"api.github.com"})
    # urllib creates the concrete redirected Request after this validation.
    assert handler.redirect_request(
        None, None, 302, "Found", {}, "https://api.github.com/next"
    ) is not None


def test_open_rejects_before_creating_network_opener(monkeypatch):
    import _safe_http

    def unexpected_opener(*args, **kwargs):
        raise AssertionError("network opener must not be created")

    monkeypatch.setattr(_safe_http, "build_opener", unexpected_opener)
    with pytest.raises(ValueError):
        open_https("http://evil.example/", allowed_hosts={"api.github.com"})
