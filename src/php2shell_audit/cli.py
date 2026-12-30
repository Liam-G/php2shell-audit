"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import NoReturn

from . import __version__
from .advisory import (
    AdvisoryCatalog,
    assess_version,
    load_advisory_catalog,
    needs_backport_check,
    parse_version,
)
from .backports import (
    DISTRO_RELEASE_EXAMPLES,
    DistroFeed,
    DistroRelease,
    load_distro_feed,
    parse_distro_release,
    parse_package_revision,
    upstream_release,
    verify_backport,
)
from .hunt import hunt
from .local import host_release, scan_local
from .models import ScanReport, Status
from .remote import scan_remote
from .reporting import render, render_advisories

AUTHORIZATION_ACK = "I_HAVE_AUTHORIZATION"


class ConfigurationError(ValueError):
    pass


class _ArgumentParser(argparse.ArgumentParser):
    """Exit 1 on usage errors: argparse uses 2, which here means "affected"."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _report_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", type=Path, help="Write the report to this file")


def _advisory_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--advisory-file",
        type=Path,
        help="Path to a custom JSON advisory catalog overriding the bundled table",
    )


def _backport_options(parser: argparse.ArgumentParser, release_help: str) -> None:
    parser.add_argument(
        "--distro-release",
        metavar="DISTRO:RELEASE",
        help=f"{release_help} (e.g. {DISTRO_RELEASE_EXAMPLES})",
    )
    parser.add_argument(
        "--distro-feed",
        type=Path,
        help="Path to an offline JSON distro backport feed",
    )
    parser.add_argument(
        "--check-osv",
        action="store_true",
        help="Opt-in: query https://api.osv.dev/v1/query for detected distro package revisions",
    )
    parser.add_argument(
        "--osv-timeout",
        type=float,
        default=5.0,
        help="Timeout in seconds for opt-in OSV.dev lookups (default: 5.0)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="php2shell-audit", description="Safe PHP2Shell exposure assessment."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    local = commands.add_parser("local", help="Inspect PHP binaries on this host")
    local.add_argument(
        "--php-bin", action="append", default=[], help="Explicit PHP binary; repeatable"
    )
    _advisory_option(local)
    _backport_options(local, "Distribution release of this host, if os-release does not say")
    _report_options(local)

    remote = commands.add_parser("remote", help="Passively inspect authorized HTTP targets")
    remote.add_argument(
        "--target", action="append", default=[], help="Authorized target URL; repeatable"
    )
    remote.add_argument("--target-file", type=Path, help="Newline-delimited authorized targets")
    remote.add_argument("--timeout", type=float, default=5.0)
    remote.add_argument("--workers", type=int, default=4)
    remote.add_argument("--max-targets", type=int, default=1000)
    remote.add_argument("--allow-insecure-http", action="store_true")
    remote.add_argument("--no-verify-tls", action="store_true")
    remote.add_argument(
        "--dry-run", action="store_true", help="Validate and count targets without traffic"
    )
    remote.add_argument("--acknowledge-authorization", metavar="PHRASE")
    _advisory_option(remote)
    _report_options(remote)

    version = commands.add_parser(
        "version", help="Assess a supplied PHP version without executing PHP"
    )
    version.add_argument("php_version")
    version.add_argument(
        "--package-revision",
        help=(
            "Optional OS package of that PHP version (e.g. 'php8.3-cli 8.3.6-0ubuntu0.24.04.13')"
        ),
    )
    _advisory_option(version)
    _backport_options(
        version, "Distribution release the package comes from; without it no fix can match"
    )
    _report_options(version)

    advisories = commands.add_parser(
        "advisories", help="Display loaded PHP advisory metadata and fixed release branches"
    )
    _advisory_option(advisories)
    advisories.add_argument("--format", choices=("text", "json"), default="text")
    advisories.add_argument("--output", type=Path, help="Write the catalog output to this file")

    hunt_parser = commands.add_parser(
        "hunt", help="Inspect local logs and process lineage for defensive indicators"
    )
    hunt_parser.add_argument("--log", action="append", default=[], type=Path)
    hunt_parser.add_argument("--log-dir", action="append", default=[], type=Path)
    hunt_parser.add_argument(
        "--processes", action="store_true", help="Inspect the current process tree"
    )
    hunt_parser.add_argument("--max-files", type=int, default=1000)
    hunt_parser.add_argument(
        "--max-file-bytes", type=int, default=50 * 1024 * 1024, metavar="BYTES"
    )
    _report_options(hunt_parser)
    return parser


def _load_targets(path: Path | None) -> list[str]:
    if path is None:
        return []
    if not path.is_file():
        raise ConfigurationError(f"target file does not exist: {path}")
    if path.stat().st_size > 10 * 1024 * 1024:
        raise ConfigurationError(f"target file exceeds 10 MiB: {path}")
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _load_catalog_arg(path: Path | None) -> AdvisoryCatalog:
    try:
        return load_advisory_catalog(path)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


def _load_feed_arg(path: Path | None) -> DistroFeed | None:
    if path is None:
        return None
    try:
        return load_distro_feed(path)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


def _parse_release_arg(value: str | None) -> DistroRelease | None:
    if value is None:
        return None
    release = parse_distro_release(value)
    if release is None:
        raise ConfigurationError(
            f"--distro-release {value!r} is not a supported DISTRO:RELEASE "
            f"(e.g. {DISTRO_RELEASE_EXAMPLES})"
        )
    return release


def _validate_osv_timeout(timeout: float) -> float:
    if not 0 < timeout <= 60:
        raise ConfigurationError("--osv-timeout must be greater than 0 and at most 60")
    return timeout


def _write_output(content: str, path: Path | None) -> None:
    if path is None:
        print(content, end="")
    else:
        path.write_text(content, encoding="utf-8")


def _execute(args: argparse.Namespace) -> ScanReport:
    if args.command == "local":
        catalog = _load_catalog_arg(args.advisory_file)
        feed = _load_feed_arg(args.distro_feed)
        osv_timeout = _validate_osv_timeout(args.osv_timeout)
        try:
            release = host_release(_parse_release_arg(args.distro_release))
        except ValueError as exc:
            raise ConfigurationError(str(exc)) from exc
        return scan_local(
            args.php_bin or None,
            catalog=catalog,
            distro_feed=feed,
            check_osv=args.check_osv,
            osv_timeout=osv_timeout,
            distro_release=release,
        )
    if args.command == "version":
        catalog = _load_catalog_arg(args.advisory_file)
        feed = _load_feed_arg(args.distro_feed)
        osv_timeout = _validate_osv_timeout(args.osv_timeout)
        release = _parse_release_arg(args.distro_release)
        version = parse_version(args.php_version)
        if not version:
            raise ConfigurationError(f"invalid PHP version: {args.php_version!r}")
        package = parse_package_revision(args.package_revision or "")
        packaged = upstream_release(package.version) if package else None
        if package and packaged not in (None, (version.major, version.minor, version.patch)):
            raise ConfigurationError(
                f"--package-revision {package.name} {package.version} is not a package of "
                f"PHP {version}"
            )
        backport = None
        if (
            args.package_revision
            and (feed is not None or args.check_osv)
            and needs_backport_check(version, catalog)
        ):
            backport = verify_backport(
                args.package_revision,
                cves=catalog.cves,
                release=release,
                distro_feed=feed,
                check_osv=args.check_osv,
                osv_timeout=osv_timeout,
            )
        finding = assess_version(
            version,
            target=args.php_version,
            source="command-line argument",
            package_revision=args.package_revision,
            catalog=catalog,
            backport=backport,
        )
        return ScanReport("version", (finding,))
    if args.command == "hunt":
        if not args.log and not args.log_dir and not args.processes:
            raise ConfigurationError("hunt requires at least one --log, --log-dir, or --processes")
        if not 1 <= args.max_files <= 10_000:
            raise ConfigurationError("--max-files must be between 1 and 10000")
        if not 1 <= args.max_file_bytes <= 1024 * 1024 * 1024:
            raise ConfigurationError("--max-file-bytes must be between 1 and 1073741824")
        return hunt(
            args.log,
            args.log_dir,
            include_processes=args.processes,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
        )

    catalog = _load_catalog_arg(args.advisory_file)
    targets = list(dict.fromkeys([*args.target, *_load_targets(args.target_file)]))
    if not targets:
        raise ConfigurationError("at least one --target or --target-file entry is required")
    if len(targets) > args.max_targets:
        raise ConfigurationError(
            f"target count {len(targets)} exceeds --max-targets {args.max_targets}"
        )
    if not 0 < args.timeout <= 120:
        raise ConfigurationError("--timeout must be greater than 0 and at most 120")
    if not 1 <= args.workers <= 32:
        raise ConfigurationError("--workers must be between 1 and 32")
    if args.dry_run:
        return ScanReport(
            "remote-dry-run",
            (),
            notes=(f"Validated scan plan for {len(targets)} unique targets; no traffic sent.",),
        )
    if args.acknowledge_authorization != AUTHORIZATION_ACK:
        raise ConfigurationError(
            f"remote mode requires --acknowledge-authorization {AUTHORIZATION_ACK}"
        )
    return scan_remote(
        targets,
        timeout=args.timeout,
        workers=args.workers,
        verify_tls=not args.no_verify_tls,
        allow_http=args.allow_insecure_http,
        catalog=catalog,
    )


def report_exit_code(report: ScanReport) -> int:
    if report.errors or any(item.status is Status.ERROR for item in report.findings):
        return 1
    if any(item.status is Status.AFFECTED for item in report.findings):
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "advisories":
            catalog = _load_catalog_arg(args.advisory_file)
            _write_output(render_advisories(catalog, args.format), args.output)
            return 0
        report = _execute(args)
        _write_output(render(report, args.format), args.output)
        return report_exit_code(report)
    except (ConfigurationError, OSError, UnicodeError) as exc:
        parser.error(str(exc))
    return 1
