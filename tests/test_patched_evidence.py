"""PATCHED needs positive evidence for this package, vendor, release, stream and both CVEs.

Every case goes through the command line. Fix revisions are the real vendor ones, taken from
the trimmed OSV records in ``fixtures/osv_php2shell.json`` or from the advisory named beside
them; package revisions follow the version formats those vendors use.
"""

import http.client
import io
import json
import re
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any
from unittest.mock import patch

import pytest

from php2shell_audit.cli import main

CVES = ["CVE-2026-109618", "CVE-2026-109619"]
FIXTURES = Path(__file__).parent / "fixtures"
RECORDS = json.loads((FIXTURES / "osv_php2shell.json").read_text(encoding="utf-8"))["records"]

UBUNTU_2404 = {"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "24.04"}
DEBIAN_12 = {"ID": "debian", "VERSION_ID": "12"}
ALPINE_322 = {"ID": "alpine", "VERSION_ID": "3.22.1"}
ALPINE_REPOSITORIES = tuple(
    f"https://dl-cdn.alpinelinux.org/alpine/v3.22/{name}" for name in ("main", "community")
)


def rhel(version: str) -> dict[str, str]:
    return {"ID": "rhel", "ID_LIKE": "fedora", "VERSION_ID": version}


def entry(ecosystem: str, package: str, fixed: str, cves: list[str] | None = None) -> dict:
    return {
        "ecosystem": ecosystem,
        "package": package,
        "fixed_revision": fixed,
        "cves": CVES if cves is None else cves,
    }


USN_8948 = entry("Ubuntu:24.04:LTS", "php8.3", "8.3.6-0ubuntu0.24.04.13")
DLA_4848 = entry("Debian:12", "php8.2", "8.2.35-1~deb12u1")
RHSA_87151 = entry("Red Hat:enterprise_linux:9::appstream", "php-cli", "0:8.0.30-8.el9_8.1")
RHSA_87072 = entry(
    "Red Hat:enterprise_linux:9::appstream",
    "php-cli",
    "0:8.2.35-1.module+el9.8.0+25111+a1450321",
)
RHSA_87079 = entry(
    "Red Hat:enterprise_linux:9::appstream",
    "php-cli",
    "0:8.3.36-1.module+el9.8.0+25109+6886e21a",
)
RHSA_88659 = entry("Red Hat:rhel_e4s:9.2::appstream", "php-cli", "0:8.0.30-1.el9_2.2")
RHSA_88725 = entry("Red Hat:rhel_e4s:9.4::appstream", "php-cli", "0:8.0.30-1.el9_4.2")
ALPINE_FIX = entry("Alpine:v3.22", "php83", "8.3.36-r0")
ALPINE_BACKPORT = entry("Alpine:v3.22", "php83", "8.3.30-r1")


class FakeOSV:
    """Answers like api.osv.dev: filters by package and ecosystem prefix, ignores the version."""

    def __init__(self, records: list[dict[str, Any]]) -> None:
        self.records = records
        self.ecosystems: list[str] = []

    def __call__(self, request, timeout: float, context: object = None):
        wanted = json.loads(request.data)["package"]
        self.ecosystems.append(wanted["ecosystem"])
        vulns = [
            record
            for record in self.records
            if any(
                item.get("package", {}).get("name") == wanted["name"]
                and item["package"]["ecosystem"].startswith(wanted["ecosystem"])
                for item in record["affected"]
            )
        ]
        return io.BytesIO(json.dumps({"vulns": vulns} if vulns else {}).encode())


def scan(
    capsys,
    tmp_path: Path,
    package: str,
    os_release: dict[str, str],
    *,
    feed: list[dict] | None = None,
    osv: object | None = None,
    repositories: tuple[str, ...] = ALPINE_REPOSITORIES,
    options: tuple[str, ...] = (),
) -> tuple[int, dict[str, Any]]:
    """Run ``local`` against one fake binary whose version is that of ``package``."""
    match = re.search(r"\d+\.\d+\.\d+", package.split(" is owned by ")[-1])
    assert match is not None
    php = CompletedProcess(["php"], 0, json.dumps({"version": match.group(), "sapi": "cli"}), "")
    arguments = ["local", "--php-bin", "/usr/bin/php", "--format", "json", *options]
    if feed is not None:
        path = tmp_path / "feed.json"
        path.write_text(json.dumps({"entries": feed}), encoding="utf-8")
        arguments += ["--distro-feed", str(path)]
    if osv is not None:
        arguments.append("--check-osv")
    with (
        patch("php2shell_audit.local._command", return_value=php),
        patch("php2shell_audit.local.package_revision", return_value=package),
        patch("platform.freedesktop_os_release", return_value=os_release),
        patch("php2shell_audit.local.alpine_repositories", return_value=repositories),
        patch(
            "php2shell_audit.backports.urllib.request.urlopen",
            side_effect=osv or AssertionError("unexpected network access"),
        ),
    ):
        code = main(arguments)
    return code, json.loads(capsys.readouterr().out)["findings"][0]


def backport_status(finding: dict[str, Any]) -> str:
    return finding["metadata"]["backport_verification"]["status"]


@pytest.mark.parametrize(
    ("package", "os_release", "feed"),
    [
        pytest.param(
            "php8.3-cli 8.3.30-1+ubuntu24.04.1+deb.sury.org+1",
            UBUNTU_2404,
            [USN_8948],
            id="ondrej-ppa-build-newer-than-ubuntu-backport",
        ),
        pytest.param(
            "php8.3-cli 8.3.6-1+ubuntu24.04.1+deb.sury.org+1",
            UBUNTU_2404,
            [USN_8948],
            id="ondrej-ppa-build-same-upstream-version",
        ),
        pytest.param(
            "php8.2-cli 8.2.34-1+0~20260925.1+debian12~1.gbp1",
            DEBIAN_12,
            [DLA_4848 | {"fixed_revision": "8.2.34-1~deb12u1"}],
            id="sury-debian-build",
        ),
        pytest.param(
            "php-cli 0:8.0.30-33.el9.remi (Remi's RPM repository <https://rpms.remirepo.net/>)",
            rhel("9.8"),
            [RHSA_87151],
            id="remi-build",
        ),
        pytest.param(
            "php-cli 0:8.0.30-8.el9_8.1 (Example Rebuild Project)",
            rhel("9.8"),
            [RHSA_87151],
            id="official-looking-revision-from-another-rpm-vendor",
        ),
        pytest.param(
            "php-cli 0:8.2.25-1.module+el9.5.0+22477+3a4b5c6d (Red Hat, Inc.)",
            rhel("9.8"),
            [RHSA_87151],
            id="fix-for-another-module-stream",
        ),
        pytest.param(
            "php-cli 0:8.0.30-1.el9_4 (Red Hat, Inc.)",
            rhel("9.4"),
            [RHSA_88659],
            id="el9_4-package-against-el9_2-fix",
        ),
        pytest.param(
            "php-cli 0:8.0.30-1.el9_4 (Red Hat, Inc.)",
            rhel("9.2"),
            [RHSA_88659],
            id="el9_4-package-on-el9_2-host",
        ),
        pytest.param(
            "php8.2-cli 8.2.26-1~deb12u1",
            DEBIAN_12,
            [entry("Debian:11", "php8.2", "8.2.26-1~deb11u1")],
            id="fix-for-another-debian-release",
        ),
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.13",
            {"ID": "ubuntu", "VERSION_ID": "22.04"},
            [USN_8948],
            id="host-release-differs-from-advisory",
        ),
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.13",
            {"ID": "linuxmint", "ID_LIKE": "ubuntu debian", "VERSION_ID": "22"},
            [USN_8948],
            id="derivative-distribution",
        ),
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.13",
            UBUNTU_2404,
            [USN_8948 | {"cves": CVES[:1]}],
            id="only-one-cve-covered",
        ),
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.13",
            UBUNTU_2404,
            [
                USN_8948 | {"cves": CVES[:1]},
                entry("Ubuntu:22.04:LTS", "php8.3", "8.3.6-0ubuntu0.22.04.1", CVES[1:]),
            ],
            id="second-cve-covered-for-another-release-only",
        ),
        pytest.param(
            "php8.2-cli 8.2.30-1~deb12u1",
            DEBIAN_12,
            [entry("Debian:12", "php8.2", "8.2.29-1~deb12u9")],
            id="different-upstream-version",
        ),
    ],
)
def test_feed_never_clears_a_package_without_matching_evidence(
    capsys, tmp_path: Path, package: str, os_release: dict[str, str], feed: list[dict]
) -> None:
    code, finding = scan(capsys, tmp_path, package, os_release, feed=feed)
    assert (code, finding["status"], backport_status(finding)) == (2, "affected", "unverified")
    assert finding["confidence"] == "medium"


@pytest.mark.parametrize(
    ("package", "os_release", "feed"),
    [
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.13", UBUNTU_2404, [USN_8948], id="ubuntu-exact"
        ),
        pytest.param(
            "php8.3-cli 8.3.6-0ubuntu0.24.04.14", UBUNTU_2404, [USN_8948], id="ubuntu-later"
        ),
        pytest.param(
            "php-cli 0:8.0.30-8.el9_8.1 (Red Hat, Inc.)",
            rhel("9.8"),
            [RHSA_87151, RHSA_87072, RHSA_87079],
            id="rhel-feed-listing-every-stream",
        ),
        pytest.param(
            "php-cli 0:8.0.30-1.el9_4.2 (Red Hat, Inc.)",
            rhel("9.4"),
            [RHSA_87151, RHSA_88659, RHSA_88725],
            id="rhel-e4s-fix-beside-newer-mainline-fix",
        ),
        pytest.param(
            "php-cli 0:8.0.30-8.el9_8.1.alma.1 (AlmaLinux)",
            {"ID": "almalinux", "VERSION_ID": "9.8"},
            [entry("AlmaLinux:9", "php-cli", "8.0.30-8.el9_8.1")],
            id="almalinux",
        ),
    ],
)
def test_feed_confirms_a_real_vendor_backport(
    capsys, tmp_path: Path, package: str, os_release: dict[str, str], feed: list[dict]
) -> None:
    code, finding = scan(capsys, tmp_path, package, os_release, feed=feed)
    assert (code, finding["status"], finding["confidence"]) == (0, "patched", "high")


@pytest.mark.parametrize(
    ("package", "os_release", "feed"),
    [
        ("php8.3-cli 8.3.6-0ubuntu0.24.04.12", UBUNTU_2404, [USN_8948]),
        ("php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, [DLA_4848]),
        ("php-cli 0:8.0.30-1.el9 (Red Hat, Inc.)", rhel("9.8"), [RHSA_87151]),
        ("/usr/bin/php83 is owned by php83-8.3.30-r0", ALPINE_322, [
            ALPINE_FIX
        ]),
    ],
)  # fmt: skip
def test_feed_confirms_an_unpatched_vendor_package(
    capsys, tmp_path: Path, package: str, os_release: dict[str, str], feed: list[dict]
) -> None:
    code, finding = scan(capsys, tmp_path, package, os_release, feed=feed)
    assert (code, finding["status"], finding["confidence"]) == (2, "affected", "high")
    assert backport_status(finding) == "unpatched"


@pytest.mark.parametrize(
    ("repositories", "options", "expected"),
    [
        (ALPINE_REPOSITORIES, (), "patched"),
        (
            (*ALPINE_REPOSITORIES, "@edge https://example.org/alpine/edge/community"),
            (),
            "unverified",
        ),
        (("https://example.org/custom/v3.22/php",), (), "unverified"),
        ((), (), "unverified"),
        ((), ("--distro-release", "Alpine:v3.22"), "patched"),
    ],
)
def test_alpine_release_is_trusted_only_with_its_own_repositories(
    capsys, tmp_path: Path, repositories: tuple[str, ...], options: tuple[str, ...], expected: str
) -> None:
    package = "/usr/bin/php83 is owned by php83-8.3.30-r2"
    _, finding = scan(
        capsys,
        tmp_path,
        package,
        ALPINE_322,
        feed=[ALPINE_BACKPORT],
        repositories=repositories,
        options=options,
    )
    assert backport_status(finding) == expected


@pytest.mark.parametrize(
    ("os_release", "stated", "expected"),
    [
        ({"ID": "linuxmint", "VERSION_ID": "22"}, "Ubuntu:24.04", "patched"),
        ({}, "Ubuntu:24.04:LTS", "patched"),
        ({}, "Ubuntu:22.04", "unverified"),
        (UBUNTU_2404, "Ubuntu:24.04", "patched"),
    ],
)
def test_stated_release_is_used_when_os_release_does_not_say(
    capsys, tmp_path: Path, os_release: dict[str, str], stated: str, expected: str
) -> None:
    package = "php8.3-cli 8.3.6-0ubuntu0.24.04.13"
    options = ("--distro-release", stated)
    _, finding = scan(capsys, tmp_path, package, os_release, feed=[USN_8948], options=options)
    assert backport_status(finding) == expected


@pytest.mark.parametrize(
    ("stated", "message"), [("Ubuntu:22.04", "contradicts"), ("Ubuntu", "DISTRO:RELEASE")]
)
def test_unusable_stated_release_is_a_configuration_error(
    capsys, tmp_path: Path, stated: str, message: str
) -> None:
    options = ("--distro-release", stated)
    with pytest.raises(SystemExit) as raised:
        scan(capsys, tmp_path, "php8.3-cli 8.3.6-0ubuntu0.24.04.13", UBUNTU_2404, options=options)
    assert raised.value.code == 1
    assert message in capsys.readouterr().err


def test_version_mode_needs_a_stated_release(capsys, tmp_path: Path) -> None:
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps([USN_8948]), encoding="utf-8")
    arguments = ["version", "8.3.6", "--package-revision", "php8.3-cli 8.3.6-0ubuntu0.24.04.13"]
    arguments += ["--distro-feed", str(feed)]
    assert main(arguments) == 2
    assert "--distro-release" in capsys.readouterr().out
    assert main([*arguments, "--distro-release", "Ubuntu:24.04"]) == 0


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"cves": []}, "cves"),
        ({"cves": None}, "cves"),
        ({"cves": ["fixed"]}, "cves"),
        ({"ecosystem": "Ubuntu"}, "release"),
        ({"ecosystem": "RPM"}, "release"),
        ({"fixed_revision": "FILL-IN-FROM-ADVISORY"}, "fixed_revision"),
    ],
)
def test_feed_entries_that_cannot_be_evidence_are_rejected(
    capsys, tmp_path: Path, changes: dict[str, Any], message: str
) -> None:
    item = {key: value for key, value in (USN_8948 | changes).items() if value is not None}
    with pytest.raises(SystemExit) as raised:
        scan(capsys, tmp_path, "php8.3-cli 8.3.6-0ubuntu0.24.04.13", UBUNTU_2404, feed=[item])
    assert raised.value.code == 1
    assert message in capsys.readouterr().err


def test_readme_feed_is_accepted_and_does_not_clear_vulnerable_hosts(
    capsys, tmp_path: Path
) -> None:
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    block = next(b for b in re.findall(r"```json\n(.*?)```", readme, re.S) if '"entries"' in b)
    entries = json.loads(block)["entries"]
    assert entries and all(item["url"].startswith("https://") for item in entries)
    for package, os_release in (
        ("php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12),
        ("php8.3-cli 8.3.6-0ubuntu0.24.04.12", UBUNTU_2404),
        ("/usr/bin/php83 is owned by php83-8.3.35-r0", ALPINE_322),
        ("php-cli 0:8.3.19-1.fc41 (Fedora Project)", {"ID": "fedora", "VERSION_ID": "41"}),
        ("php-cli 0:8.2.25-1.module+el9.5.0+22477+3a4b5c6d (Red Hat, Inc.)", rhel("9.5")),
    ):
        code, finding = scan(capsys, tmp_path, package, os_release, feed=entries)
        assert (code, finding["status"]) == (2, "affected"), package


@pytest.mark.parametrize(
    ("package", "os_release", "expected"),
    [
        ("php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, "unpatched"),
        ("php8.3-cli 8.3.6-0ubuntu0.24.04.1", UBUNTU_2404, "unpatched"),
        ("php8.3-cli 8.3.6-0ubuntu0.24.04.13", UBUNTU_2404, "patched"),
        ("php8.3-cli 8.3.30-1+ubuntu24.04.1+deb.sury.org+1", UBUNTU_2404, "unverified"),
        ("/usr/bin/php83 is owned by php83-8.3.30-r0", ALPINE_322, "unpatched"),
        # OSV lists no php83 fix for Alpine 3.21, so nothing can be concluded there.
        (
            "/usr/bin/php83 is owned by php83-8.3.30-r0",
            {"ID": "alpine", "VERSION_ID": "3.21.3"},
            "unverified",
        ),
        ("php-cli 0:8.0.30-8.el9_8.1 (Red Hat, Inc.)", rhel("9.8"), "patched"),
        ("php-cli 0:8.0.30-1.el9 (Red Hat, Inc.)", rhel("9.8"), "unpatched"),
        ("php-cli 0:8.0.30-1.el9_4.2 (Red Hat, Inc.)", rhel("9.4"), "patched"),
        ("php-cli 0:8.0.30-1.el9_4 (Red Hat, Inc.)", rhel("9.4"), "unpatched"),
        (
            "php-cli 0:8.0.30-8.el9_8.1.alma.1 (AlmaLinux)",
            {"ID": "almalinux", "VERSION_ID": "9.8"},
            "patched",
        ),
    ],
)
def test_osv_lookup_on_real_records(
    capsys, tmp_path: Path, package: str, os_release: dict[str, str], expected: str
) -> None:
    osv = FakeOSV(RECORDS)
    code, finding = scan(capsys, tmp_path, package, os_release, osv=osv)
    assert backport_status(finding) == expected
    assert (code, finding["status"]) == (
        (0, "patched") if expected == "patched" else (2, "affected")
    )
    assert all(":" in ecosystem for ecosystem in osv.ecosystems)


def osv_record(**changes: Any) -> dict[str, Any]:
    package = {"ecosystem": "Debian:12", "name": "php8.2"}
    events = [{"introduced": "0"}, {"fixed": "8.2.29-1~deb12u1"}]
    item = {"package": package, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
    return {"id": "DLA-TEST", "upstream": CVES, "affected": [item]} | changes


@pytest.mark.parametrize(
    "record",
    [
        pytest.param(
            osv_record(
                affected=[
                    {
                        "ranges": [
                            {
                                "type": "GIT",
                                "events": [{"introduced": "0"}, {"fixed": "5ba6ad5192"}],
                            }
                        ]
                    }
                ]
            ),
            id="git-range-without-package",
        ),
        pytest.param(
            osv_record(
                affected=[
                    {
                        "package": {"ecosystem": "Debian:12", "name": "php8.2"},
                        "ranges": [{"type": "GIT", "events": [{"fixed": "8.2.29"}]}],
                    }
                ]
            ),
            id="git-range-with-package",
        ),
        pytest.param(osv_record(withdrawn="2026-11-01T00:00:00Z"), id="withdrawn"),
        pytest.param(osv_record(upstream=CVES[:1]), id="one-cve"),
        pytest.param(osv_record(upstream=[], related=CVES), id="only-related"),
        pytest.param(
            osv_record(
                affected=[
                    {
                        "package": {"ecosystem": "Debian:11", "name": "php8.2"},
                        "ranges": [
                            {"type": "ECOSYSTEM", "events": [{"fixed": "8.2.29-1~deb11u1"}]}
                        ],
                    }
                ]
            ),
            id="other-release",
        ),
    ],
)
def test_osv_records_that_are_not_evidence(capsys, tmp_path: Path, record: dict) -> None:
    def answer(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps({"vulns": [record]}).encode())

    code, finding = scan(capsys, tmp_path, "php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, osv=answer)
    assert (code, backport_status(finding)) == (2, "unverified")


def test_osv_control_record_is_evidence(capsys, tmp_path: Path) -> None:
    def answer(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps({"vulns": [osv_record()]}).encode())

    code, finding = scan(capsys, tmp_path, "php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, osv=answer)
    assert (code, backport_status(finding)) == (0, "patched")


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ({"ranges": [{"type": "ECOSYSTEM", "events": [{"last_affected": "8.2.29-1~deb12u3"}]}]}, 2),
        ({"ranges": [{"type": "ECOSYSTEM", "events": [{"last_affected": "8.2.29-1~deb12u0"}]}]}, 0),
        ({"versions": ["8.2.29-1~deb12u1"]}, 2),
        ({"versions": ["8.2.29-1~deb12u0"]}, 0),
    ],
)
def test_osv_record_naming_the_installed_version_as_affected_wins(
    capsys, tmp_path: Path, statement: dict[str, Any], expected: int
) -> None:
    package = {"ecosystem": "Debian:12", "name": "php8.2"}
    other = osv_record(id="OTHER", affected=[{"package": package} | statement])

    def answer(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps({"vulns": [osv_record(), other]}).encode())

    code, _ = scan(capsys, tmp_path, "php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, osv=answer)
    assert code == expected


def test_osv_reply_larger_than_two_mebibytes_is_read(capsys, tmp_path: Path) -> None:
    padded = [*RECORDS, {"id": "PAD", "affected": [], "details": "x" * (3 * 1024 * 1024)}]

    def answer(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps({"vulns": padded}).encode())

    _, finding = scan(
        capsys, tmp_path, "php8.3-cli 8.3.6-0ubuntu0.24.04.1", UBUNTU_2404, osv=answer
    )
    assert backport_status(finding) == "unpatched"


def test_osv_follows_pages_and_never_clears_on_a_truncated_listing(capsys, tmp_path: Path) -> None:
    older = osv_record(id="LATER-FIX")
    older["affected"][0]["ranges"][0]["events"][1] = {"fixed": "8.2.29-1~deb12u7"}

    def paged(request, **_kwargs: object) -> io.BytesIO:
        second = "page_token" in json.loads(request.data)
        body = {"vulns": [older]} if second else {"vulns": [osv_record()], "next_page_token": "n"}
        return io.BytesIO(json.dumps(body).encode())

    def endless(*_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(json.dumps({"vulns": [osv_record()], "next_page_token": "n"}).encode())

    package = "php8.2-cli 8.2.29-1~deb12u1"
    _, finding = scan(capsys, tmp_path, package, DEBIAN_12, osv=paged)
    assert backport_status(finding) == "unpatched"
    _, finding = scan(capsys, tmp_path, package, DEBIAN_12, osv=endless)
    assert backport_status(finding) == "unverified"


@pytest.mark.parametrize(
    "error", [http.client.BadStatusLine("garbage"), http.client.IncompleteRead(b"")]
)
def test_osv_http_protocol_errors_do_not_abort_the_scan(
    capsys, tmp_path: Path, error: Exception
) -> None:
    def fail(*_args: object, **_kwargs: object) -> io.BytesIO:
        raise error

    code, finding = scan(capsys, tmp_path, "php8.2-cli 8.2.29-1~deb12u1", DEBIAN_12, osv=fail)
    assert (code, backport_status(finding)) == (2, "unverified")


def test_unpatched_wins_when_feed_and_osv_disagree(capsys, tmp_path: Path) -> None:
    package = "php8.3-cli 8.3.6-0ubuntu0.24.04.5"
    optimistic = [USN_8948 | {"fixed_revision": "8.3.6-0ubuntu0.24.04.5"}]
    _, alone = scan(capsys, tmp_path, package, UBUNTU_2404, feed=optimistic)
    assert alone["status"] == "patched"
    osv = FakeOSV(RECORDS)
    code, both = scan(capsys, tmp_path, package, UBUNTU_2404, feed=optimistic, osv=osv)
    assert osv.ecosystems
    assert (code, both["status"], backport_status(both)) == (2, "affected", "unpatched")


@pytest.mark.parametrize("php_version", ["8.4.1", "8.4.27"])
def test_version_mode_rejects_a_package_for_another_php_version(capsys, php_version: str) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["version", php_version, "--package-revision", "php8.2-cli 8.2.26-1~deb12u1"])
    assert raised.value.code == 1
    assert "8.2.26" in capsys.readouterr().err


def test_local_binary_that_differs_from_its_package_is_not_cleared(capsys, tmp_path: Path) -> None:
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps([USN_8948]), encoding="utf-8")
    php = CompletedProcess(["php"], 0, json.dumps({"version": "8.3.20"}), "")
    with (
        patch("php2shell_audit.local._command", return_value=php),
        patch(
            "php2shell_audit.local.package_revision",
            return_value="php8.3-cli 8.3.6-0ubuntu0.24.04.13",
        ),
        patch("platform.freedesktop_os_release", return_value=UBUNTU_2404),
    ):
        assert main(["local", "--php-bin", "/usr/bin/php", "--distro-feed", str(feed)]) == 2


@pytest.mark.parametrize("php_version", ["5.3.29", "5.2.17", "4.4.9"])
def test_versions_older_than_any_branch_are_affected_not_unknown(capsys, php_version: str) -> None:
    assert main(["version", php_version]) == 2
    text = capsys.readouterr().out
    assert "[AFFECTED]" in text
    assert "no lower bound" in text


def test_no_invented_lower_bound_is_printed(capsys) -> None:
    assert main(["advisories"]) == 0
    assert "5.4" not in capsys.readouterr().out


@pytest.mark.parametrize("suffix", ["~rc1", "~RC2", "_rc1", "~beta1", "RC1", "-dev"])
def test_prereleases_of_the_fixed_version_are_affected(suffix: str) -> None:
    assert main(["version", f"8.5.12{suffix}"]) == 2


def test_catalog_rejects_a_fixed_release_from_another_branch(capsys, tmp_path: Path) -> None:
    catalog = tmp_path / "catalog.json"
    catalog.write_text(
        json.dumps(
            {
                "advisories": [{"id": CVES[0], "title": "x"}],
                "fixed_releases": {"8.2": "8.2.35", "8.3": "8.2.35"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as raised:
        main(["version", "8.3.1", "--advisory-file", str(catalog)])
    assert raised.value.code == 1
    assert "8.3" in capsys.readouterr().err
