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
    DistroRelease,
    PackageInfo,
    build_lineage,
    compare_apk_versions,
    compare_distro_revisions,
    compare_dpkg_versions,
    compare_rpm_versions,
    infer_ecosystem,
    load_distro_feed,
    lookup_distro_feed,
    normalize_ecosystem,
    osv_ecosystems,
    parse_distro_release,
    parse_package_revision,
    query_osv_backport,
    release_applies,
    release_from_os_release,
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
    assert normalize_ecosystem("Amazon Linux:2023") == "Amazon Linux"
    assert compare_distro_revisions("Alpine", "8.3.14-r1", "8.3.14-r2") == -1
    assert compare_distro_revisions("Red Hat", "0:8.2.25-1.el9", "0:8.2.25-2.el9") == -1
    assert (
        compare_distro_revisions("Ubuntu", "8.3.6-0ubuntu0.24.04.3", "8.3.6-0ubuntu0.24.04.4") == -1
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Debian:12", "Debian:12"),
        ("debian:12.8", "Debian:12"),
        ("Ubuntu:24.04:LTS", "Ubuntu:24.04"),
        ("Ubuntu:Pro:16.04:LTS", "Ubuntu:16.04"),
        ("Ubuntu:24.04.3", "Ubuntu:24.04"),
        ("Alpine:v3.22", "Alpine:3.22"),
        ("Alpine:3.22.1", "Alpine:3.22"),
        ("Red Hat:enterprise_linux:9::appstream", "Red Hat:9"),
        ("Red Hat:rhel_e4s:9.2::appstream", "Red Hat:9.2"),
        ("Red Hat:enterprise_linux:10.1", "Red Hat:10.1"),
        ("AlmaLinux:9", "AlmaLinux:9"),
        ("Rocky Linux:9.8", "Rocky Linux:9.8"),
        ("Fedora:43", "Fedora:43"),
        ("Amazon Linux:2023", "Amazon Linux:2023"),
        ("Debian", None),
        ("Debian:", None),
        ("Debian:sid", None),
        ("Alpine:edge", None),
        ("RPM:9", None),
        ("SUSE:15.6", None),
    ],
)
def test_parse_distro_release(value: str, expected: str | None) -> None:
    parsed = parse_distro_release(value)
    assert (str(parsed) if parsed else None) == expected


def test_release_from_os_release_ignores_derivatives_and_rolling_releases() -> None:
    assert release_from_os_release({"ID": "rhel", "VERSION_ID": "9.8"}) == DistroRelease(
        "Red Hat", "9.8"
    )
    assert release_from_os_release({"ID": "amzn", "VERSION_ID": "2023"}) is not None
    assert release_from_os_release({"ID": "debian"}) is None
    assert release_from_os_release({"ID": "linuxmint", "ID_LIKE": "ubuntu"}) is None
    assert release_from_os_release({}) is None


def test_major_only_advisories_cover_minor_releases_of_the_rhel_family() -> None:
    def applies(advisory: str, host: str) -> bool:
        left, right = parse_distro_release(advisory), parse_distro_release(host)
        assert left is not None and right is not None
        return release_applies(left, right)

    assert applies("Red Hat:9", "Red Hat:9.8")
    assert applies("Red Hat:9.2", "Red Hat:9.2")
    assert not applies("Red Hat:9.2", "Red Hat:9.4")
    assert not applies("Red Hat:9.2", "Red Hat:9")
    assert not applies("Red Hat:9", "Red Hat:10.1")
    assert not applies("Red Hat:9", "AlmaLinux:9")
    assert not applies("Debian:11", "Debian:12")


@pytest.mark.parametrize(
    ("release", "version", "same_series", "other"),
    [
        ("Debian:12", "8.2.35-1~deb12u1", "8.2.35-1~deb12u2+b1", "8.2.35-1"),
        ("Debian:13", "8.4.16-1", "8.4.16-2", "8.4.16-1+deb13u1"),
        ("Ubuntu:24.04", "8.3.6-0ubuntu0.24.04.13", "8.3.6-0ubuntu0.24.04.14", "8.3.6-0ubuntu1.1"),
        (
            "Ubuntu:16.04",
            "7.0.33-0ubuntu0.16.04.16+esm20",
            "7.0.33-0ubuntu0.16.04.16+esm21",
            "7.0.33-0ubuntu0.16.04.16",
        ),
        ("Red Hat:9", "8.0.30-8.el9_8.1", "8.0.30-9.el9_8", "8.0.30-1.el9_4.2"),
        (
            "Red Hat:9",
            "8.2.35-1.module+el9.8.0+25111+a1450321",
            "8.2.35-2.module+el9.8.0+25200+b1450321",
            "8.2.35-1.el9_8",
        ),
        ("Rocky Linux:9", "8.0.30-8.el9_8.1", "8.0.30-8.el9_8.1.rocky.0.1", "8.0.30-8.el9"),
        ("Fedora:43", "8.4.27-1.fc43", "8.4.27-2.fc43", "8.4.27-1.fc42"),
        ("Amazon Linux:2023", "8.4.27-1.amzn2023", "8.4.27-1.amzn2023.0.2", "8.4.27-1.amzn2"),
    ],
)
def test_build_lineage_separates_vendor_series(
    release: str, version: str, same_series: str, other: str
) -> None:
    distro = parse_distro_release(release)
    assert distro is not None
    lineage = build_lineage(version, distro)
    assert lineage is not None
    assert build_lineage(same_series, distro) == lineage
    assert build_lineage(other, distro) != lineage


@pytest.mark.parametrize(
    ("release", "version"),
    [
        ("Debian:12", "8.2.35-1~deb11u1"),
        ("Debian:12", "8.2.35-1+0~20261020.1+debian12~1.gbp1"),
        ("Debian:12", "8.2.35-1ubuntu1"),
        ("Debian:12", "8.2+93"),
        ("Ubuntu:24.04", "8.3.36-1+ubuntu24.04.1+deb.sury.org+1"),
        ("Ubuntu:22.04", "8.3.6-0ubuntu0.24.04.13"),
        ("Alpine:3.22", "8.3.36"),
        ("Red Hat:9", "8.0.30-33.el9.remi"),
        ("Red Hat:9", "8.0.30-8.el8_8"),
        ("Red Hat:9", "8.0.30-8.el9_8.1.alma.1"),
        ("Fedora:43", "8.4.27-1.fc43.remi"),
    ],
)
def test_build_lineage_rejects_builds_that_are_not_the_vendors(release: str, version: str) -> None:
    distro = parse_distro_release(release)
    assert distro is not None
    assert build_lineage(version, distro) is None


def test_osv_ecosystems_are_release_qualified() -> None:
    assert osv_ecosystems(DistroRelease("Debian", "12")) == ("Debian:12",)
    assert osv_ecosystems(DistroRelease("Ubuntu", "24.04")) == (
        "Ubuntu:24.04:LTS",
        "Ubuntu:Pro:24.04:LTS",
    )
    assert osv_ecosystems(DistroRelease("Ubuntu", "25.10")) == ("Ubuntu:25.10", "Ubuntu:Pro:25.10")
    assert osv_ecosystems(DistroRelease("Alpine", "3.22")) == ("Alpine:v3.22",)
    assert osv_ecosystems(DistroRelease("AlmaLinux", "9.8")) == ("AlmaLinux:9",)
    assert osv_ecosystems(DistroRelease("Red Hat", "9")) == (
        "Red Hat:enterprise_linux:9::appstream",
    )
    assert "Red Hat:rhel_e4s:9.2::appstream" in osv_ecosystems(DistroRelease("Red Hat", "9.2"))
    assert "Red Hat:enterprise_linux:10.1" in osv_ecosystems(DistroRelease("Red Hat", "10.1"))
    assert osv_ecosystems(DistroRelease("Fedora", "43")) == ()


def test_parse_package_revision_variants() -> None:
    deb = parse_package_revision("php8.2-cli 8.2.26-1~deb12u2")
    assert deb == PackageInfo(
        "Debian", "php8.2-cli", "8.2.26-1~deb12u2", "php8.2-cli 8.2.26-1~deb12u2"
    )

    ubu = parse_package_revision("php8.3-cli 8.3.6-0ubuntu0.24.04.4")
    assert ubu is not None and ubu.ecosystem == "Ubuntu"

    rpm = parse_package_revision("php-cli 0:8.2.25-2.el9_5")
    assert rpm is not None and rpm.ecosystem == "Red Hat" and rpm.name == "php-cli"
    assert rpm.vendor is None

    vendor = parse_package_revision("php-cli 0:8.2.25-2.el9_5 (Red Hat, Inc.)")
    assert vendor is not None and vendor.version == "0:8.2.25-2.el9_5"
    assert vendor.vendor == "Red Hat, Inc."

    module = parse_package_revision("php-cli 0:8.2.35-1.module+el9.8.0+25111+a1450321")
    assert module is not None and module.ecosystem == "Red Hat"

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


def feed_entry(ecosystem: str, package: str, fixed: str, **extra: object) -> dict[str, object]:
    return {
        "ecosystem": ecosystem,
        "package": package,
        "fixed_revision": fixed,
        "cves": list(CVES),
    } | extra


def test_offline_distro_feed_matching(tmp_path: Path) -> None:
    feed_path = tmp_path / "distro-feed.json"
    entries = [
        feed_entry("Debian:12", "php8.2", "8.2.29-1~deb12u2", advisory="EXAMPLE-DEB"),
        feed_entry("Red Hat:9", "php-cli", "0:8.2.25-2.el9_5"),
        feed_entry("Alpine:v3.22", "php83", "8.3.14-r2"),
        feed_entry("Ubuntu:24.04", "php8.3-cli", "8.3.6-0ubuntu0.24.04.4", cves=[CVES[0]]),
    ]
    feed_path.write_text(
        json.dumps({"schema_version": "1.0", "entries": entries}), encoding="utf-8"
    )
    feed = load_distro_feed(feed_path)

    def verify(revision: str, release: str):
        result = verify_backport(
            revision, cves=CVES, release=parse_distro_release(release), distro_feed=feed
        )
        assert result is not None
        return result

    # A source package entry covers its binary packages (php8.2 -> php8.2-cli).
    patched = verify("php8.2-cli 8.2.29-1~deb12u2", "Debian:12")
    assert patched.status is BackportStatus.PATCHED
    assert patched.advisories == ("EXAMPLE-DEB",)
    assert patched.fixed_revision == "8.2.29-1~deb12u2"
    assert patched.as_dict()["distro_release"] == "Debian:12"

    assert verify("php8.2-cli 8.2.29-1~deb12u1", "Debian:12").status is BackportStatus.UNPATCHED
    assert verify("php-cli 0:8.2.25-2.el9_5", "Red Hat:9.5").status is BackportStatus.PATCHED
    owned = "/usr/bin/php83 is owned by php83-8.3.14-r1"
    assert verify(owned, "Alpine:v3.22").status is BackportStatus.UNPATCHED

    partial = verify("php8.3-cli 8.3.6-0ubuntu0.24.04.4", "Ubuntu:24.04")
    assert partial.status is BackportStatus.UNVERIFIED
    assert CVES[1] in partial.detail and CVES[0] not in partial.detail

    # Names must match exactly: neither another source package nor a mere prefix counts.
    for unmatched in ("php7.4-cli 7.4.33-1", "php8.2-redis 8.2.29-1~deb12u2"):
        assert verify(unmatched, "Debian:12").status is BackportStatus.UNVERIFIED
    assert verify("unparseable", "Debian:12").status is BackportStatus.UNVERIFIED


def test_unknown_release_is_unverified_without_network_access(tmp_path: Path) -> None:
    package = PackageInfo("Debian", "php8.2-cli", "8.2.29-1~deb12u2", "x")
    feed_path = tmp_path / "feed.json"
    feed_path.write_text(json.dumps([feed_entry("Debian:12", "php8.2", "8.2.29-1~deb12u2")]))
    feed = load_distro_feed(feed_path)
    result = lookup_distro_feed(package, feed, cves=CVES, release=None)
    assert result.status is BackportStatus.UNVERIFIED
    with patch("php2shell_audit.backports.urllib.request.urlopen") as urlopen:
        for release in (None, DistroRelease("Fedora", "43"), DistroRelease("Debian", "11")):
            result = query_osv_backport(package, cves=CVES, release=release)
            assert result.status is BackportStatus.UNVERIFIED
            assert result.detail
    urlopen.assert_not_called()


def test_load_distro_feed_list_and_errors(tmp_path: Path) -> None:
    list_feed = tmp_path / "list.json"
    list_feed.write_text(
        json.dumps([feed_entry("Alpine:v3.22", "php83", "8.3.14-r2")]),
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
        [feed_entry("Debian:12", "php8.2", "8.2.29-1~deb12u2", cves="bad")],
    ]:
        bad = tmp_path / "invalid.json"
        bad.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            load_distro_feed(bad)


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_no_network_traffic_without_check_osv(mock_urlopen) -> None:
    result = verify_backport(
        "php8.2-cli 8.2.29-1~deb12u2",
        cves=CVES,
        release=DistroRelease("Debian", "12"),
        distro_feed=None,
        check_osv=False,
    )
    assert result is None
    mock_urlopen.assert_not_called()


@patch("php2shell_audit.backports.urllib.request.urlopen")
def test_osv_request_is_verified_tls_for_the_source_package(mock_urlopen) -> None:
    seen: list[dict[str, Any]] = []
    affected = {
        "package": {"ecosystem": "Debian:12", "name": "php8.2"},
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "8.2.29-1~deb12u2"}],
            }
        ],
    }

    def fake_urlopen(request, timeout: float, context: ssl.SSLContext):
        assert request.full_url == OSV_QUERY_URL
        assert timeout == 3.0
        assert context.verify_mode == ssl.CERT_REQUIRED
        seen.append(json.loads(request.data.decode("utf-8")))
        return FakeHTTPResponse(
            {"vulns": [{"id": "EXAMPLE-DEB", "upstream": list(CVES), "affected": [affected]}]}
        )

    mock_urlopen.side_effect = fake_urlopen
    package = PackageInfo("Debian", "php8.2-cli", "8.2.29-1~deb12u2", "x")
    release = DistroRelease("Debian", "12")
    result = query_osv_backport(package, cves=CVES, release=release, timeout=3.0)
    assert result.status is BackportStatus.PATCHED
    assert result.fixed_revision == "8.2.29-1~deb12u2"
    assert result.advisories == ("EXAMPLE-DEB",)
    assert result.evidence[0].kind == "osv_advisory"
    assert seen == [{"package": {"name": "php8.2", "ecosystem": "Debian:12"}}]


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (urllib.error.URLError("offline"), "offline"),
        ([["not-a-dict"]], "JSON object"),
        ([{"vulns": "not-a-list"}], "not a list"),
        ([b"not json"], "Expecting value"),
        ([b" " * (16 * 1024 * 1024 + 1)], "16 MiB"),
    ],
)
def test_osv_failures_are_reported_as_unverified(answer: Any, error: str) -> None:
    package = PackageInfo("Debian", "php8.2-cli", "8.2.29-1~deb12u2", "x")
    effect = answer if isinstance(answer, Exception) else [FakeHTTPResponse(a) for a in answer]
    with patch("php2shell_audit.backports.urllib.request.urlopen", side_effect=effect):
        result = query_osv_backport(package, cves=CVES, release=DistroRelease("Debian", "12"))
    assert result.status is BackportStatus.UNVERIFIED
    assert result.error is not None and error in result.error


def test_malformed_osv_records_are_not_evidence() -> None:
    package = PackageInfo("Debian", "php8.2-cli", "8.2.29-1~deb12u2", "x")
    good = {"ecosystem": "Debian:12", "name": "php8.2"}
    records = [
        "not-a-dict",
        {"id": "A", "upstream": list(CVES), "affected": "bad"},
        {"id": "B", "upstream": "bad", "affected": []},
        {"id": "C", "upstream": list(CVES), "affected": ["bad", {"package": good}]},
        {
            "id": "D",
            "upstream": list(CVES),
            "affected": [
                {"package": good, "ranges": ["bad", {"type": "ECOSYSTEM", "events": events}]}
                for events in (
                    [{"introduced": "0"}, {"last_affected": "8.2.29-1~deb12u1"}],
                    [{"introduced": "8.2.30-1"}, {"fixed": "8.2.35-1~deb12u1"}],
                )
            ],
        },
    ]
    with patch(
        "php2shell_audit.backports.urllib.request.urlopen",
        side_effect=lambda *_a, **_k: FakeHTTPResponse({"vulns": records}),
    ):
        result = query_osv_backport(package, cves=CVES, release=DistroRelease("Debian", "12"))
    assert result.status is BackportStatus.UNVERIFIED
    assert result.error is None


def test_affected_package_without_a_published_fix_is_unpatched() -> None:
    package = PackageInfo("Debian", "php8.2-cli", "8.2.29-1~deb12u2", "x")
    affected = {
        "package": {"ecosystem": "Debian:12", "name": "php8.2"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
    }
    reply = {"vulns": [{"id": "D", "upstream": [CVES[0]], "affected": [affected]}]}
    with patch(
        "php2shell_audit.backports.urllib.request.urlopen", return_value=FakeHTTPResponse(reply)
    ):
        result = query_osv_backport(package, cves=CVES, release=DistroRelease("Debian", "12"))
    assert result.status is BackportStatus.UNPATCHED
    assert result.fixed_revision is None
    assert "no fix" in result.detail
