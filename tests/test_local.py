import json
import os
import subprocess
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from php2shell_audit.advisory import load_advisory_catalog
from php2shell_audit.backports import DistroRelease, load_distro_feed
from php2shell_audit.local import (
    _command,
    alpine_repositories,
    discover_binaries,
    host_release,
    inspect_binary,
    package_revision,
    scan_local,
)
from php2shell_audit.models import Confidence, Status


def php_result(
    version: str = "8.3.35",
    *,
    memory_limit: str = "128M",
    session_upload_progress: str = "1",
    fatal_error_backtraces: str = "0",
) -> CompletedProcess[str]:
    payload = {
        "version": version,
        "sapi": "cli",
        "binary": "/usr/bin/php",
        "ini": "/etc/php.ini",
        "memory_limit": memory_limit,
        "post_max_size": "8M",
        "upload_max_filesize": "2M",
        "max_input_vars": "1000",
        "max_input_nesting_level": "64",
        "session_upload_progress": session_upload_progress,
        "session_upload_progress_name": "PHP_SESSION_UPLOAD_PROGRESS",
        "session_upload_progress_prefix": "upload_progress_",
        "session_upload_progress_freq": "1%",
        "session_upload_progress_min_freq": "1",
        "session_use_only_cookies": "1",
        "session_serialize_handler": "php",
        "fatal_error_backtraces": fatal_error_backtraces,
    }
    return CompletedProcess(["php"], 0, json.dumps(payload), "")


@patch("php2shell_audit.local.package_revision", return_value=None)
@patch("php2shell_audit.local._command")
def test_local_binary_scan(command, _package) -> None:
    command.return_value = php_result(memory_limit="-1", session_upload_progress="0")
    finding = inspect_binary("/usr/bin/php")
    assert finding.status is Status.AFFECTED
    assert finding.version == "8.3.35"
    assert finding.metadata["runtime"]["sapi"] == "cli"
    assert finding.metadata["temporary_mitigation_observations"]["memory_limit_unlimited"]
    assert finding.metadata["temporary_mitigation_observations"]["session_upload_progress_disabled"]
    assert finding.metadata["temporary_mitigation_observations"]["session_use_only_cookies_enabled"]
    assert "CLI binary" in finding.metadata["scope_warning"]


@patch("php2shell_audit.local.discover_binaries", return_value=())
def test_no_local_php_is_operational_error(_discover) -> None:
    report = scan_local()
    assert report.errors
    assert report.findings == ()


@patch("php2shell_audit.local._command")
def test_invalid_php_output_and_unrecognized_version(command) -> None:
    command.return_value = CompletedProcess(["php"], 0, "not-json", "")
    assert inspect_binary("php").status is Status.ERROR

    command.return_value = CompletedProcess(["php"], 0, json.dumps({"version": "mystery"}), "")
    finding = inspect_binary("php")
    assert finding.status is Status.ERROR
    assert "not recognized" in finding.summary


@patch("php2shell_audit.local.package_revision", return_value=None)
@patch("php2shell_audit.local._command")
def test_php_command_failure_and_timeout(command, _package) -> None:
    command.return_value = CompletedProcess(["php"], 2, "", "bad configuration")
    failed = inspect_binary("php")
    assert failed.status is Status.ERROR
    assert "bad configuration" in failed.detail

    command.return_value = CompletedProcess(["php"], 127, "", "")
    silent_fail = inspect_binary("php")
    assert silent_fail.status is Status.ERROR
    assert "127" in silent_fail.detail

    command.return_value = None
    assert inspect_binary("php").status is Status.ERROR


@patch("php2shell_audit.local.subprocess.run")
def test_command_helper_handles_success_oserror_and_timeout(mock_run) -> None:
    mock_run.return_value = CompletedProcess(["echo"], 0, "ok", "")
    res = _command(["echo"])
    assert res is not None and res.stdout == "ok"

    mock_run.side_effect = OSError("not found")
    assert _command(["missing"]) is None

    mock_run.side_effect = subprocess.TimeoutExpired(["php"], 5.0)
    assert _command(["php"]) is None


@patch("php2shell_audit.local.package_revision", return_value="php8.5-cli 8.5.11-1")
@patch("php2shell_audit.local._command")
def test_package_revision_reduces_confidence(command, _package) -> None:
    command.return_value = php_result("8.5.11")
    finding = inspect_binary("/usr/bin/php")
    assert finding.status is Status.AFFECTED
    assert finding.confidence is Confidence.MEDIUM
    assert "backport" in finding.detail


@patch("php2shell_audit.local.package_revision", return_value="php8.2-cli 8.2.29-1~deb12u2")
@patch("php2shell_audit.local._command")
def test_local_binary_with_distro_feed_marks_backport_patched(
    command, _package, tmp_path: Path
) -> None:
    feed_file = tmp_path / "feed.json"
    feed_file.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "ecosystem": "Debian:12",
                        "package": "php8.2-cli",
                        "fixed_revision": "8.2.29-1~deb12u2",
                        "cves": ["CVE-2026-109618", "CVE-2026-109619"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    feed = load_distro_feed(feed_file)
    command.return_value = php_result("8.2.29")
    unknown_release = inspect_binary("/usr/bin/php8.2", distro_feed=feed)
    assert unknown_release.status is Status.AFFECTED
    finding = inspect_binary(
        "/usr/bin/php8.2", distro_feed=feed, release=DistroRelease("Debian", "12")
    )
    assert finding.status is Status.PATCHED
    assert finding.confidence is Confidence.HIGH
    assert finding.metadata["backport_verification"]["status"] == "patched"


@patch("php2shell_audit.local.verify_backport")
@patch("php2shell_audit.local.package_revision", return_value="php8.4-cli 8.4.27-1")
@patch("php2shell_audit.local._command")
def test_upstream_patched_skips_osv_check(command, _package, mock_verify) -> None:
    command.return_value = php_result("8.4.27")
    finding = inspect_binary("/usr/bin/php8.4", check_osv=True)
    assert finding.status is Status.PATCHED
    mock_verify.assert_not_called()


@patch("php2shell_audit.local.package_revision", return_value=None)
@patch("php2shell_audit.local._command")
def test_scan_local_deduplicates_explicit_binaries_and_collects_errors(
    command, _package, tmp_path: Path
) -> None:
    custom_cat = tmp_path / "cat.json"
    custom_cat.write_text(
        json.dumps(
            {
                "advisories": [{"id": "CVE-2026-0001", "title": "Test"}],
                "fixed_releases": {"8.4": "8.4.99"},
            }
        ),
        encoding="utf-8",
    )
    catalog = load_advisory_catalog(custom_cat)
    command.side_effect = [php_result("8.4.27"), None]
    report = scan_local(
        ["/usr/bin/php8.4", "/usr/bin/php8.4", "/usr/bin/bad-php"],
        catalog=catalog,
        check_osv=True,
    )
    assert len(report.findings) == 2
    assert report.findings[0].status is Status.AFFECTED
    assert report.findings[0].cves == ("CVE-2026-0001",)
    assert report.findings[1].status is Status.ERROR
    assert len(report.errors) == 1
    assert any("OSV.dev" in note for note in report.notes)


@patch("php2shell_audit.local.Path.iterdir")
@patch("php2shell_audit.local.shutil.which", return_value=None)
def test_discovery_handles_unreadable_paths(_which, iterdir) -> None:
    iterdir.side_effect = OSError("denied")
    assert discover_binaries() == ()


def test_discovery_finds_executable_php_and_deduplicates_symlinks(
    tmp_path: Path, monkeypatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    php84 = bin_dir / "php8.4"
    php84.write_text("#!/bin/sh\n", encoding="utf-8")
    php84.chmod(0o755)
    php_link = bin_dir / "php"
    php_link.symlink_to(php84)
    non_exec = bin_dir / "php8.3"
    non_exec.write_text("nope", encoding="utf-8")
    non_exec.chmod(0o644)
    other = bin_dir / "php-fpm"
    other.write_text("#!/bin/sh\n", encoding="utf-8")
    other.chmod(0o755)

    monkeypatch.setenv("PATH", str(bin_dir))
    real_iterdir = Path.iterdir
    with (
        patch(
            "php2shell_audit.local.shutil.which",
            side_effect=lambda name: str(php_link) if name == "php" else None,
        ),
        patch("php2shell_audit.local.Path.iterdir", autospec=True) as mock_iterdir,
    ):

        def guarded_iterdir(self: Path):
            if self == bin_dir:
                return real_iterdir(self)
            raise OSError("skip system dirs in unit test")

        mock_iterdir.side_effect = guarded_iterdir
        found = discover_binaries()
    assert found == (str(php84.resolve()),)
    assert os.access(php84, os.X_OK)


@patch("php2shell_audit.local._command")
@patch("php2shell_audit.local.shutil.which")
def test_debian_rpm_apk_and_missing_package_lookups(which, command) -> None:
    # dpkg-query success
    which.side_effect = lambda name: "/usr/bin/dpkg-query" if name == "dpkg-query" else None
    command.side_effect = [
        CompletedProcess([], 0, "php8.4-cli: /usr/bin/php8.4\n", ""),
        CompletedProcess([], 0, "php8.4-cli 8.4.26-1", ""),
    ]
    assert package_revision("/usr/bin/php8.4") == "php8.4-cli 8.4.26-1"

    # dpkg-query owner fails -> returns None
    command.side_effect = [CompletedProcess([], 1, "", "no path found")]
    assert package_revision("/usr/bin/php8.4") is None

    # rpm success
    which.side_effect = lambda name: "/usr/bin/rpm" if name == "rpm" else None
    owner = "php-cli 0:8.2.25-2.el9_5 (Red Hat, Inc.)"
    command.side_effect = [CompletedProcess([], 0, f"{owner}\n{owner}\n", "")]
    assert package_revision("/usr/bin/php") == owner
    assert "(%{VENDOR})\\n" in command.call_args.args[0][3]

    # a file claimed by two different packages has no single provenance
    command.side_effect = [CompletedProcess([], 0, f"{owner}\nother 0:1-1 (X)\n", "")]
    assert package_revision("/usr/bin/php") is None

    # apk success
    which.side_effect = lambda name: "/sbin/apk" if name == "apk" else None
    command.side_effect = [
        CompletedProcess([], 0, "/usr/bin/php83 is owned by php83-8.3.14-r2\n", "")
    ]
    assert package_revision("/usr/bin/php83") == "/usr/bin/php83 is owned by php83-8.3.14-r2"

    # no package manager installed
    which.side_effect = lambda _name: None
    assert package_revision("/usr/bin/php") is None


def test_host_release_from_os_release_and_repositories(tmp_path: Path) -> None:
    with patch("platform.freedesktop_os_release", side_effect=OSError("missing")):
        assert host_release() is None
        assert host_release(DistroRelease("Debian", "12")) == DistroRelease("Debian", "12")
    rhel = {"ID": "rhel", "VERSION_ID": "9.8"}
    with patch("platform.freedesktop_os_release", return_value=rhel):
        assert host_release() == DistroRelease("Red Hat", "9.8")
        assert host_release(DistroRelease("Red Hat", "9")) == DistroRelease("Red Hat", "9.8")
        with pytest.raises(ValueError, match="contradicts"):
            host_release(DistroRelease("Red Hat", "9.4"))


def test_alpine_repositories_reads_every_configured_file(tmp_path: Path) -> None:
    (tmp_path / "repositories.d").mkdir()
    (tmp_path / "repositories").write_text("# comment\n\nhttps://a/v3.22/main\n", encoding="utf-8")
    (tmp_path / "repositories.d" / "x.list").write_text("https://b/edge/main\n", encoding="utf-8")
    with patch("php2shell_audit.local.APK_CONFIG", tmp_path):
        assert alpine_repositories() == ("https://a/v3.22/main", "https://b/edge/main")
    with patch("php2shell_audit.local.APK_CONFIG", tmp_path / "absent"):
        assert alpine_repositories() == ()
