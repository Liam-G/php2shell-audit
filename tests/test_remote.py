import http.client
import json
import ssl
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from unittest.mock import patch

import pytest

from php2shell_audit import __version__
from php2shell_audit.advisory import load_advisory_catalog
from php2shell_audit.models import Confidence, Finding, Status
from php2shell_audit.remote import (
    SameOriginRedirectHandler,
    inspect_target,
    normalize_target,
    scan_remote,
)


class FakeResponse:
    def __init__(
        self,
        powered_by: str | None = None,
        *,
        server: str | None = None,
        status: int = 200,
        final_url: str = "https://example.test/",
    ) -> None:
        self.headers = Message()
        if powered_by:
            self.headers["X-Powered-By"] = powered_by
        if server:
            self.headers["Server"] = server
        self.status = status
        self._final_url = final_url

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def geturl(self) -> str:
        return self._final_url


class FakeOpener:
    def __init__(self, response: FakeResponse | Exception) -> None:
        self.response = response
        self.last_request: urllib.request.Request | None = None

    def open(self, request: urllib.request.Request, timeout: float) -> FakeResponse:
        self.last_request = request
        assert timeout == 2
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def test_target_normalization_and_restrictions() -> None:
    assert normalize_target("example.test", allow_http=False) == "https://example.test/"
    assert (
        normalize_target("https://example.test/app?x=1#frag", allow_http=False)
        == "https://example.test/app?x=1"
    )
    assert normalize_target("http://example.test", allow_http=True) == "http://example.test/"

    with pytest.raises(ValueError, match="HTTPS"):
        normalize_target("http://example.test", allow_http=False)
    with pytest.raises(ValueError, match="HTTPS"):
        normalize_target("ftp://example.test", allow_http=True)
    with pytest.raises(ValueError, match="credentials"):
        normalize_target("https://user:pass@example.test", allow_http=False)
    with pytest.raises(ValueError, match="hostname"):
        normalize_target("https:///only-path", allow_http=False)


def test_same_origin_redirect_handler() -> None:
    handler = SameOriginRedirectHandler()
    req = urllib.request.Request("https://example.test/start", method="HEAD")
    headers = Message()

    allowed = handler.redirect_request(
        req, None, 302, "Found", headers, "https://example.test/next"
    )
    assert allowed is not None
    assert allowed.full_url == "https://example.test/next"

    for cross_origin in (
        "https://other.test/next",
        "http://example.test/next",
        "https://example.test:8443/next",
    ):
        with pytest.raises(urllib.error.HTTPError, match="cross-origin redirect refused"):
            handler.redirect_request(req, None, 302, "Found", headers, cross_origin)


@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_remote_header_fingerprint_and_user_agent(build_opener) -> None:
    opener = FakeOpener(FakeResponse("PHP/8.4.26"))
    build_opener.return_value = opener
    finding = inspect_target("https://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.AFFECTED
    assert finding.confidence is Confidence.LOW
    assert finding.version == "8.4.26"
    assert opener.last_request is not None
    assert opener.last_request.get_method() == "HEAD"
    assert f"php2shell-audit/{__version__}" in opener.last_request.headers["User-agent"]


@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_remote_server_header_and_no_verify_tls(build_opener) -> None:
    build_opener.return_value = FakeOpener(FakeResponse(server="Apache/2.4.62 (Debian) PHP/8.4.27"))
    finding = inspect_target("https://example.test", timeout=2, verify_tls=False, allow_http=False)
    assert finding.status is Status.PATCHED
    assert finding.version == "8.4.27"
    # Verify HTTPSHandler was passed an unverified SSL context when verify_tls=False
    https_handler = build_opener.call_args[0][1]
    assert https_handler._context.verify_mode == ssl.CERT_NONE


@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_remote_http_error_still_reads_php_headers(build_opener) -> None:
    headers = Message()
    headers["X-Powered-By"] = "PHP/8.3.35"
    http_error = urllib.error.HTTPError(
        "https://example.test/", 405, "Method Not Allowed", headers, None
    )
    build_opener.return_value = FakeOpener(http_error)
    finding = inspect_target("https://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.AFFECTED
    assert finding.version == "8.3.35"
    assert finding.metadata["http_status"] == 405


@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_missing_header_is_unknown_and_records_non_php_headers(build_opener) -> None:
    build_opener.return_value = FakeOpener(FakeResponse(server="nginx"))
    finding = inspect_target("https://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.UNKNOWN
    assert finding.evidence[0].kind == "http_header"
    assert finding.evidence[0].value == "nginx"


@patch("php2shell_audit.remote.parse_version", return_value=None)
@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_unrecognized_version_after_header_match(build_opener, _parse) -> None:
    build_opener.return_value = FakeOpener(FakeResponse("PHP/8.4.26"))
    finding = inspect_target("https://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.UNKNOWN
    assert "not recognized" in finding.summary


@pytest.mark.parametrize(
    "exc",
    [
        urllib.error.URLError("offline"),
        TimeoutError("timed out"),
        OSError("connection reset"),
        http.client.BadStatusLine("garbage"),
        http.client.IncompleteRead(b""),
    ],
)
@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_network_and_timeout_errors_are_reported(build_opener, exc: Exception) -> None:
    build_opener.return_value = FakeOpener(exc)
    finding = inspect_target("https://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.ERROR
    assert "HTTP inspection failed" in finding.summary


def test_invalid_target_returns_error_finding() -> None:
    finding = inspect_target("http://example.test", timeout=2, verify_tls=True, allow_http=False)
    assert finding.status is Status.ERROR
    assert finding.summary == "Invalid target"


@patch("php2shell_audit.remote.urllib.request.build_opener")
def test_remote_respects_custom_advisory_catalog(build_opener, tmp_path: Path) -> None:
    cat_file = tmp_path / "cat.json"
    cat_file.write_text(
        json.dumps(
            {
                "advisories": [{"id": "CVE-2026-4242", "title": "Custom"}],
                "fixed_releases": {"8.4": "8.4.99"},
            }
        ),
        encoding="utf-8",
    )
    catalog = load_advisory_catalog(cat_file)
    build_opener.return_value = FakeOpener(FakeResponse("PHP/8.4.27"))
    finding = inspect_target(
        "https://example.test",
        timeout=2,
        verify_tls=True,
        allow_http=False,
        catalog=catalog,
    )
    assert finding.status is Status.AFFECTED
    assert finding.cves == ("CVE-2026-4242",)


@patch("php2shell_audit.remote.inspect_target")
def test_remote_scan_deduplicates_and_collects_errors(inspect) -> None:
    inspect.return_value = Finding(
        "https://example.test/", Status.ERROR, Confidence.LOW, "failed", "offline"
    )
    report = scan_remote(
        ["example.test", "example.test"],
        timeout=2,
        workers=1,
        verify_tls=True,
        allow_http=False,
    )
    assert inspect.call_count == 1
    assert len(report.errors) == 1
