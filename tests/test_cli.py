import json
from pathlib import Path
from unittest.mock import patch

import pytest

from php2shell_audit.cli import AUTHORIZATION_ACK, main
from php2shell_audit.models import Confidence, Finding, ScanReport, Status


def test_affected_version_exit_code(capsys) -> None:
    assert main(["version", "8.5.11"]) == 2
    assert "[AFFECTED]" in capsys.readouterr().out


def test_patched_version_json(capsys) -> None:
    assert main(["version", "8.5.12", "--format", "json"]) == 0
    assert '"patched": 1' in capsys.readouterr().out


def test_advisories_subcommand_text_and_json(capsys, tmp_path: Path) -> None:
    assert main(["advisories"]) == 0
    text = capsys.readouterr().out
    assert "CVE-2026-109618" in text
    assert "PHP 8.4: 8.4.27" in text

    assert main(["advisories", "--format", "json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["fixed_releases"]["8.5"] == "8.5.12"

    custom_path = tmp_path / "custom.json"
    custom_path.write_text(
        json.dumps(
            {
                "advisories": [{"id": "CVE-2026-7777", "title": "Custom PHP CVE"}],
                "fixed_releases": {"8.4": "8.4.40"},
            }
        ),
        encoding="utf-8",
    )
    out_file = tmp_path / "advisories.txt"
    assert main(["advisories", "--advisory-file", str(custom_path), "--output", str(out_file)]) == 0
    assert "CVE-2026-7777" in out_file.read_text(encoding="utf-8")


def test_version_with_custom_advisory_file_and_distro_feed(tmp_path: Path, capsys) -> None:
    feed_path = tmp_path / "feed.json"
    feed_path.write_text(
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
    assert (
        main(
            [
                "version",
                "8.2.29",
                "--package-revision",
                "php8.2-cli 8.2.29-1~deb12u2",
                "--distro-release",
                "Debian:12",
                "--distro-feed",
                str(feed_path),
            ]
        )
        == 0
    )
    assert "[PATCHED]" in capsys.readouterr().out

    assert (
        main(
            [
                "version",
                "8.2.29",
                "--package-revision",
                "php8.2-cli 8.2.29-1~deb12u1",
                "--distro-release",
                "Debian:12",
                "--distro-feed",
                str(feed_path),
            ]
        )
        == 2
    )
    assert "[AFFECTED]" in capsys.readouterr().out


@patch("php2shell_audit.cli.scan_local")
def test_local_subcommand_passes_options(mock_scan_local, tmp_path: Path, capsys) -> None:
    mock_scan_local.return_value = ScanReport(
        "local",
        (Finding("/usr/bin/php", Status.PATCHED, Confidence.HIGH, "Patched", "ok", "8.4.27"),),
    )
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps({"entries": []}), encoding="utf-8")
    assert (
        main(
            [
                "local",
                "--php-bin",
                "/usr/bin/php",
                "--distro-feed",
                str(feed),
                "--check-osv",
                "--osv-timeout",
                "3",
            ]
        )
        == 0
    )
    assert "[PATCHED]" in capsys.readouterr().out
    assert mock_scan_local.call_args.kwargs["check_osv"] is True
    assert mock_scan_local.call_args.kwargs["osv_timeout"] == 3.0


@patch("php2shell_audit.cli.scan_remote")
def test_remote_authorized_execution(mock_scan_remote, capsys) -> None:
    mock_scan_remote.return_value = ScanReport(
        "remote",
        (Finding("https://example.test/", Status.UNKNOWN, Confidence.LOW, "Unknown", "no header"),),
    )
    assert (
        main(
            [
                "remote",
                "--target",
                "https://example.test",
                "--acknowledge-authorization",
                AUTHORIZATION_ACK,
            ]
        )
        == 0
    )
    assert "[UNKNOWN]" in capsys.readouterr().out
    assert mock_scan_remote.call_count == 1


def test_remote_dry_run_needs_no_acknowledgement(capsys) -> None:
    assert main(["remote", "--target", "https://example.test", "--dry-run"]) == 0
    assert "no traffic sent" in capsys.readouterr().out


def test_output_file(tmp_path: Path) -> None:
    output = tmp_path / "result.json"
    assert main(["version", "8.4.27", "--format", "json", "--output", str(output)]) == 0
    assert '"php_version"' in output.read_text(encoding="utf-8")


def test_hunt_command(tmp_path: Path, capsys) -> None:
    log = tmp_path / "audit.log"
    log.write_text("PHP_SESSION_UPLOAD_PROGRESS\n", encoding="utf-8")
    assert main(["hunt", "--log", str(log)]) == 2
    assert "Session upload-progress field observed" in capsys.readouterr().out


def test_target_file_dry_run(tmp_path: Path, capsys) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("# comment\nexample.test\nexample.test\n", encoding="utf-8")
    assert main(["remote", "--target-file", str(targets), "--dry-run"]) == 0
    assert "1 unique targets" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ["remote", "--target", "example.test"],
        ["remote", "--target", "example.test", "--timeout", "0", "--dry-run"],
        ["remote", "--target", "example.test", "--workers", "99", "--dry-run"],
        ["remote", "--target-file", "/nonexistent/targets.txt", "--dry-run"],
        ["remote", "--dry-run"],
        ["version", "invalid"],
        ["version", "8.4.26", "--advisory-file", "/nonexistent/advisories.json"],
        ["version", "8.4.26", "--distro-feed", "/nonexistent/feed.json"],
        ["version", "8.4.26", "--osv-timeout", "0"],
        ["local", "--osv-timeout", "120"],
        ["advisories", "--advisory-file", "/nonexistent/advisories.json"],
        [],
        ["nope"],
        ["local", "--nope"],
        ["hunt"],
        ["hunt", "--processes", "--max-files", "0"],
        ["hunt", "--processes", "--max-file-bytes", "0"],
    ],
)
def test_invalid_configuration_exits(arguments) -> None:
    with pytest.raises(SystemExit) as raised:
        main(arguments)
    assert raised.value.code == 1


def test_target_limit_exits() -> None:
    with pytest.raises(SystemExit):
        main(
            [
                "remote",
                "--target",
                "one.test",
                "--target",
                "two.test",
                "--max-targets",
                "1",
                "--dry-run",
            ]
        )
