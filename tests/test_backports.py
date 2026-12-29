import io
import json
import ssl
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from php2shell_audit.advisory import CVES
from php2shell_audit.backports import (
    OSV_QUERY_URL,
    BackportStatus,
    PackageInfo,
    compare_apk_versions,
    compare_distro_revisions,
    compare_dpkg_versions,
    compare_rpm_versions,
    ecosystems_match,
    infer_ecosystem,
    load_distro_feed,
    lookup_distro_feed,
    normalize_ecosystem,
    parse_package_revision,
    query_osv_backport,
    verify_backport,
)


class FakeHTTPResponse:
    def __init__(self, payload: Any) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self._buf = io.BytesIO(raw)

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)


def test_dpkg_version_comparisons() -> None:
    assert compare_dpkg_versions("8.2.26-1~deb12u1", "8.2.26-1~deb12u2") == -1
    assert compare_dpkg_versions("8.2.26-1~deb12u2", "8.2.26-1~deb12u2") == 0
    assert compare_dpkg_versions("8.2.26-1~deb12u2", "8.2.26-1") == -1
    assert compare_dpkg_versions("8.2.26-1", "8.2.26-1+deb12u1") == -1
    assert compare_dpkg_versions("1:8.2.26-1", "8.4.27-1") == 1
    assert compare_dpkg_versions("8.3.6-0ubuntu0.24.04.3", "8.3.6-0ubuntu0.24.04.4") == -1
    assert compare_dpkg_versions("8.3.6-0ubuntu0.24.04.10", "8.3.6-0ubuntu0.24.04.4") == 1


def test_rpm_version_comparisons() -> None:
    assert compare_rpm_versions("0:8.2.25-1.el9_5", "0:8.2.25-2.el9_5") == -1
    assert compare_rpm_versions("0:8.2.25-10.el9_5", "0:8.2.25-2.el9_5") == 1
    assert compare_rpm_versions("8.2.25-2.el9_5", "0:8.2.25-2.el9_5") == 0
    assert compare_rpm_versions("1:8.2.25-1.el9", "0:8.4.27-1.el9") == 1
    assert compare_rpm_versions("8.2.25~rc1-1.el9", "8.2.25-1.el9") == -1
    assert compare_rpm_versions("8.2.25-1.el9", "8.2.25^post1-1.el9") == -1
    assert compare_rpm_versions("8.2.25-1a", "8.2.25-1") == 1
    assert compare_rpm_versions("8.2.25-1a.el9", "8.2.25-1.el9") == -1
    assert compare_rpm_versions("8.2.25-a.el9", "8.2.25-1.el9") == -1


def test_apk_version_comparisons() -> None:
    assert compare_apk_versions("8.3.14-r1", "8.3.14-r2") == -1
    assert compare_apk_versions("8.3.14-r10", "8.3.14-r2") == 1
    assert compare_apk_versions("8.3.14-r2", "8.3.14-r2") == 0
    assert compare_apk_versions("8.3.14_rc1-r0", "8.3.14-r0") == -1
    assert compare_apk_versions("8.3.14-r0", "8.3.14_p1-r0") == -1
    assert compare_apk_versions("8.3.14a-r0", "8.3.14b-r0") == -1
    assert compare_apk_versions("8.3.14-r2", "8.3.15-r0") == -1


def test_distro_dispatcher_and_ecosystem_helpers() -> None:
    assert normalize_ecosystem("Debian:12") == "Debian"
    assert normalize_ecosystem("rhel") == "Red Hat"
    assert normalize_ecosystem("apk") == "Alpine"
    assert normalize_ecosystem("sles") == "SUSE"
    assert normalize_ecosystem("rocky") == "Rocky Linux"
    assert normalize_ecosystem("alma") == "AlmaLinux"
    assert normalize_ecosystem("fedora") == "Fedora"
    assert ecosystems_match("RPM", "Red Hat")
    assert ecosystems_match("Red Hat", "RPM")
    assert not ecosystems_match("Debian", "Alpine")
    assert compare_distro_revisions("Alpine", "8.3.14-r1", "8.3.14-r2") == -1
    assert compare_distro_revisions("Red Hat", "0:8.2.25-1.el9", "0:8.2.25-2.el9") == -1
    assert (
        compare_distro_revisions("Ubuntu", "8.3.6-0ubuntu0.24.04.3", "8.3.6-0ubuntu0.24.04.4") == -1
    )


def test_parse_package_revision_variants() -> None:
    deb = parse_package_revision("php8.2-cli 8.2.26-1~deb12u2")
    assert deb == PackageInfo(
        "Debian", "php8.2-cli", "8.2.26-1~deb12u2", "php8.2-cli 8.2.26-1~deb12u2"
    )

    ubu = parse_package_revision("php8.3-cli 8.3.6-0ubuntu0.24.04.4")
    assert ubu is not None and ubu.ecosystem == "Ubuntu"

    rpm = parse_package_revision("php-cli 0:8.2.25-2.el9_5")
    assert rpm is not None and rpm.ecosystem == "Red Hat" and rpm.name == "php-cli"

    fedora = parse_package_revision("php-cli 0:8.3.19-1.fc41")
    assert fedora is not None and fedora.ecosystem == "Fedora"

    suse = parse_package_revision("php8-cli 0:8.2.25-1.sles15")
    assert suse is not None and suse.ecosystem == "SUSE"

    generic_rpm = parse_package_revision("php-cli 0:8.2.25-2")
    assert generic_rpm is not None and generic_rpm.ecosystem == "RPM"

    apk = parse_package_revision("/usr/bin/php83 is owned by php83-8.3.14-r2")
    assert apk == PackageInfo(
        "Alpine", "php83", "8.3.14-r2", "/usr/bin/php83 is owned by php83-8.3.14-r2"
    )

    apk_inline = parse_package_revision("php83-cli-8.3.14-r2")
    assert apk_inline is not None and apk_inline.ecosystem == "Alpine"
    assert apk_inline.name == "php83-cli" and apk_inline.version == "8.3.14-r2"

    assert infer_ecosystem("8.3.6-0ubuntu1", hint="Debian") == "Ubuntu"
    assert infer_ecosystem("0:8.2.25-2.el9", hint="RPM") == "Red Hat"
    assert infer_ecosystem("0:8.2.25-2.fc41", hint="RPM") == "Fedora"
    assert infer_ecosystem("0:8.2.25-2.sles15", hint="RPM") == "SUSE"
    assert parse_package_revision("") is None
    assert parse_package_revision("unparseable") is None
    assert parse_package_revision("/usr/bin/php is owned by malformed") is None


def test_offline_distro_feed_matching(tmp_path: Path) -> None:
    feed_path = tmp_path / "distro-feed.json"
    feed_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "entries": [
                    {
                        "ecosystem": "Debian",
                        "package": "php8.2",
                        "fixed_revision": "8.2.26-1~deb12u2",
                        "cves": list(CVES),
                        "advisory": "DSA-6001-1",
                    },
                    {
                        "ecosystem": "RPM",
                        "package": "php-cli",
                        "fixed_revision": "0:8.2.25-2.el9_5",
                        "advisory": "RHSA-2026:9001",
                    },
                    {
                        "ecosystem": "Alpine",
                        "package": "php83",
                        "fixed_revision": "8.3.14-r2",
                    },
                    {
                        "ecosystem": "Ubuntu",
                        "package": "php8.3-cli",
                        "fixed_revision": "8.3.6-0ubuntu0.24.04.4",
                        "cves": [CVES[0]],
                        "advisory": "USN-7201-1",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    feed = load_distro_feed(feed_path)

    # Source package prefix match (php8.2 -> php8.2-cli), patched
    deb_patched = verify_backport(
        "php8.2-cli 8.2.26-1~deb12u2", cves=CVES, distro_feed=feed, check_osv=False
    )
    assert deb_patched is not None
    assert deb_patched.status is BackportStatus.PATCHED
    assert deb_patched.advisories == ("DSA-6001-1",)

    # Older Debian revision -> unpatched
    deb_old = verify_backport(
        "php8.2-cli 8.2.26-1~deb12u1", cves=CVES, distro_feed=feed, check_osv=False
    )
    assert deb_old is not None
    assert deb_old.status is BackportStatus.UNPATCHED

    # RPM feed matches Red Hat .el9_5 package
    rpm_patched = verify_backport(
        "php-cli 0:8.2.25-2.el9_5", cves=CVES, distro_feed=feed, check_osv=False
    )
    assert rpm_patched is not None
    assert rpm_patched.status is BackportStatus.PATCHED

    # Alpine apk output
    apk_old = verify_backport(
        "/usr/bin/php83 is owned by php83-8.3.14-r1",
        cves=CVES,
        distro_feed=feed,
        check_osv=False,
    )
    assert apk_old is not None
    assert apk_old.status is BackportStatus.UNPATCHED

    # Partial CVE coverage -> UNVERIFIED
    partial = verify_backport(
        "php8.3-cli 8.3.6-0ubuntu0.24.04.4", cves=CVES, distro_feed=feed, check_osv=False
    )
    assert partial is not None
    assert partial.status is BackportStatus.UNVERIFIED
    assert CVES[1] in partial.detail

    # Unmatched package -> None
    unmatched = lookup_distro_feed(
        PackageInfo("Debian", "php7.4-cli", "7.4.33-1", "php7.4-cli 7.4.33-1"),
        feed,
        cves=CVES,
    )
    assert unmatched is None


def test_load_distro_feed_list_and_errors(tmp_path: Path) -> None:
    list_feed = tmp_path / "list.json"
    list_feed.write_text(
        json.dumps([{"ecosystem": "Alpine", "package": "php83", "fixed_revision": "8.3.14-r2"}]),
        encoding="utf-8",
    )
    loaded = load_distro_feed(list_feed)
    assert len(loaded.entries) == 1

    with pytest.raises(ValueError, match="does not exist"):
        load_distro_feed(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="failed to load"):
        load_distro_feed(bad_json)

    for payload in [
        {"not_entries": []},
        ["not-an-object"],
        [{"ecosystem": "", "package": "php", "fixed_revision": "1"}],
        [{"ecosystem": "Debian", "package": "php", "fixed_revision": "1", "cves": "bad"}],
    ]:
        bad = tmp_path / "invalid.json"
        bad.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            load_distro_feed(bad)


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_no_network_traffic_without_check_osv(mock_urlopen) -> None:
    result = verify_backport(
        "php8.2-cli 8.2.26-1~deb12u2",
        cves=CVES,
        distro_feed=None,
        check_osv=False,
    )
    assert result is None
    mock_urlopen.assert_not_called()


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_osv_confirms_patched_backport(mock_urlopen) -> None:
    seen_payloads: list[dict[str, Any]] = []

    def fake_urlopen(request, timeout: float, context: ssl.SSLContext):
        assert request.full_url == OSV_QUERY_URL
        assert timeout == 3.0
        assert context.verify_mode == ssl.CERT_REQUIRED
        payload = json.loads(request.data.decode("utf-8"))
        seen_payloads.append(payload)
        if "version" in payload:
            return FakeHTTPResponse({})
        if payload["package"]["name"] == "php8.2":
            return FakeHTTPResponse(
                {
                    "vulns": [
                        {
                            "id": "DSA-6001-1",
                            "aliases": list(CVES),
                            "affected": [
                                {
                                    "package": {"ecosystem": "Debian:12", "name": "php8.2"},
                                    "ranges": [
                                        {
                                            "type": "ECOSYSTEM",
                                            "events": [
                                                {"introduced": "0"},
                                                {"fixed": "8.2.26-1~deb12u2"},
                                            ],
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            )
        return FakeHTTPResponse({})

    mock_urlopen.side_effect = fake_urlopen
    pkg = PackageInfo("Debian", "php8.2-cli", "8.2.26-1~deb12u2", "php8.2-cli 8.2.26-1~deb12u2")
    result = query_osv_backport(pkg, cves=CVES, timeout=3.0)
    assert result.status is BackportStatus.PATCHED
    assert result.fixed_revision == "8.2.26-1~deb12u2"
    assert result.advisories == ("DSA-6001-1",)
    assert result.evidence[0].kind == "osv_advisory"
    assert any(p["package"]["name"] == "php8.2" for p in seen_payloads)


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_osv_confirms_unpatched_vendor_package(mock_urlopen) -> None:
    mock_urlopen.return_value = FakeHTTPResponse(
        {
            "vulns": [
                {
                    "id": "DSA-6001-1",
                    "aliases": [CVES[0]],
                    "affected": [
                        {
                            "package": {"ecosystem": "Debian:12", "name": "php8.2-cli"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"fixed": "8.2.26-1~deb12u2"}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    pkg = PackageInfo("Debian", "php8.2-cli", "8.2.26-1~deb12u1", "php8.2-cli 8.2.26-1~deb12u1")
    result = query_osv_backport(pkg, cves=CVES, timeout=5.0)
    assert result.status is BackportStatus.UNPATCHED
    assert result.fixed_revision == "8.2.26-1~deb12u2"
    assert result.advisories == ("DSA-6001-1",)
    assert "Fixed revision: 8.2.26-1~deb12u2" in result.detail


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_osv_unverified_when_no_advisory_exists(mock_urlopen) -> None:
    mock_urlopen.side_effect = lambda *_a, **_kw: FakeHTTPResponse({})
    pkg = PackageInfo("Alpine", "php83", "8.3.14-r1", "php83 8.3.14-r1")
    result = query_osv_backport(pkg, cves=CVES, timeout=5.0)
    assert result.status is BackportStatus.UNVERIFIED
    assert result.error is None


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_osv_handles_network_and_parse_errors_gracefully(mock_urlopen) -> None:
    mock_urlopen.side_effect = urllib.error.URLError("offline")
    pkg = PackageInfo("RPM", "php-cli", "0:8.2.25-1.el9_5", "php-cli 0:8.2.25-1.el9_5")
    result = query_osv_backport(pkg, cves=CVES, timeout=5.0)
    assert result.status is BackportStatus.UNVERIFIED
    assert result.error is not None and "offline" in result.error

    mock_urlopen.side_effect = lambda *_a, **_kw: FakeHTTPResponse(["not-a-dict"])
    bad_type = query_osv_backport(pkg, cves=CVES, timeout=5.0)
    assert bad_type.status is BackportStatus.UNVERIFIED
    assert bad_type.error is not None
