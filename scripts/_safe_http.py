"""Strict HTTPS fetching for measurement scripts.

Every initial URL and redirect hop must use HTTPS and an explicitly approved
hostname. This prevents urllib file:// reads and unsafe cross-host redirects.
"""
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


def validate_https_url(url, allowed_hosts):
    """Reject non-HTTPS URLs, credentials, nonstandard ports, and unknown hosts."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme.lower() != "https"
        or host not in {item.lower() for item in allowed_hosts}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
        or parsed.fragment
    ):
        raise ValueError("URL is not an approved HTTPS endpoint")
    return url


class _ApprovedRedirects(HTTPRedirectHandler):
    """Validate each redirect target before urllib follows it."""

    def __init__(self, allowed_hosts):
        super().__init__()
        self.allowed_hosts = frozenset(item.lower() for item in allowed_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https_url(newurl, self.allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_https(url, *, allowed_hosts, headers=None, timeout=60):
    """Open an approved HTTPS URL, validating the initial URL and redirects."""
    validate_https_url(url, allowed_hosts)
    request = Request(url, headers=headers or {})
    opener = build_opener(_ApprovedRedirects(allowed_hosts))
    return opener.open(request, timeout=timeout)
