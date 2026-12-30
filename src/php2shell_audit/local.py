"""Local PHP runtime discovery and inspection."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from .advisory import (
    AdvisoryCatalog,
    assess_version,
    default_catalog,
    needs_backport_check,
    parse_version,
)
from .backports import (
    DistroFeed,
    DistroRelease,
    release_applies,
    release_from_os_release,
    verify_backport,
)
from .models import Confidence, Finding, ScanReport, Status

APK_CONFIG = Path("/etc/apk")
PHP_INFO_CODE = r"""echo json_encode([
 "version" => PHP_VERSION,
 "sapi" => PHP_SAPI,
 "binary" => PHP_BINARY,
 "ini" => php_ini_loaded_file() ?: null,
 "memory_limit" => ini_get("memory_limit"),
 "post_max_size" => ini_get("post_max_size"),
 "upload_max_filesize" => ini_get("upload_max_filesize"),
 "max_input_vars" => ini_get("max_input_vars"),
 "max_input_nesting_level" => ini_get("max_input_nesting_level"),
 "session_upload_progress" => ini_get("session.upload_progress.enabled"),
 "session_upload_progress_name" => ini_get("session.upload_progress.name"),
 "session_upload_progress_prefix" => ini_get("session.upload_progress.prefix"),
 "session_upload_progress_freq" => ini_get("session.upload_progress.freq"),
 "session_upload_progress_min_freq" => ini_get("session.upload_progress.min_freq"),
 "session_use_only_cookies" => ini_get("session.use_only_cookies"),
 "session_serialize_handler" => ini_get("session.serialize_handler"),
 "fatal_error_backtraces" => ini_get("fatal_error_backtraces"),
], JSON_UNESCAPED_SLASHES);"""


def discover_binaries() -> tuple[str, ...]:
    candidates: set[str] = set()
    for name in ("php", "php8.2", "php8.3", "php8.4", "php8.5"):
        binary = shutil.which(name)
        if binary:
            candidates.add(binary)
    search_dirs = {Path(item) for item in os.environ.get("PATH", "").split(os.pathsep) if item}
    search_dirs.update((Path("/usr/bin"), Path("/usr/local/bin"), Path("/opt/homebrew/bin")))
    for directory in search_dirs:
        try:
            entries = directory.iterdir()
        except OSError:
            continue
        for entry in entries:
            if re.fullmatch(r"php(?:\d+(?:\.\d+)?)?", entry.name) and os.access(entry, os.X_OK):
                candidates.add(str(entry))
    return tuple(sorted({str(Path(item).resolve()) for item in candidates}))


def _command(args: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(  # noqa: S603 - arguments are passed without a shell
            args, check=False, capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def alpine_repositories() -> tuple[str, ...]:
    """Return the package repositories configured on an Alpine host."""
    lines: list[str] = []
    extra = sorted((APK_CONFIG / "repositories.d").glob("*.list"))
    for path in (APK_CONFIG / "repositories", *extra):
        try:
            lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
    return tuple(line.strip() for line in lines if line.strip() and line.strip()[0] != "#")


def host_release(stated: DistroRelease | None = None) -> DistroRelease | None:
    """Return the release this host's packages come from, or None if it is not certain.

    Raises ValueError if the stated release contradicts os-release.
    """
    try:
        detected = release_from_os_release(platform.freedesktop_os_release())
    except OSError:
        detected = None
    if stated is not None:
        if detected is None or release_applies(detected, stated):
            return stated
        if release_applies(stated, detected):
            return detected
        raise ValueError(f"--distro-release {stated} contradicts this host's release {detected}")
    if detected is not None and detected.ecosystem == "Alpine":
        # Alpine package versions do not name their release, and hosts often add edge.
        own = re.compile(rf"/v{re.escape(detected.release)}/(?:main|community)/?$")
        repositories = alpine_repositories()
        if not repositories or not all(own.search(line) for line in repositories):
            return None
    return detected


def package_revision(binary: str) -> str | None:
    """Return best-effort package provenance without assuming a backport is fixed."""
    resolved = str(Path(binary).resolve())
    if shutil.which("dpkg-query"):
        owner = _command(["dpkg-query", "-S", resolved])
        if owner and owner.returncode == 0 and ":" in owner.stdout:
            package = owner.stdout.split(":", 1)[0].strip()
            version = _command(["dpkg-query", "-W", "-f=${Package} ${Version}", package])
            if version and version.returncode == 0:
                return version.stdout.strip()
    if shutil.which("rpm"):
        result = _command(
            [
                "rpm",
                "-qf",
                "--qf",
                "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} (%{VENDOR})\\n",
                resolved,
            ]
        )
        owners = set(result.stdout.splitlines()) if result and result.returncode == 0 else set()
        if len(owners) == 1:
            return owners.pop().strip()
    if shutil.which("apk"):
        result = _command(["apk", "info", "--who-owns", resolved])
        if result and result.returncode == 0:
            return result.stdout.strip()
    return None


def inspect_binary(
    binary: str,
    *,
    catalog: AdvisoryCatalog | None = None,
    distro_feed: DistroFeed | None = None,
    check_osv: bool = False,
    osv_timeout: float = 5.0,
    release: DistroRelease | None = None,
) -> Finding:
    active_catalog = catalog or default_catalog()
    result = _command([binary, "-r", PHP_INFO_CODE])
    if result is None:
        return Finding(
            binary,
            Status.ERROR,
            Confidence.HIGH,
            "PHP inspection failed",
            "The binary could not be executed or timed out.",
            cves=active_catalog.cves,
        )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:500]
        return Finding(
            binary,
            Status.ERROR,
            Confidence.HIGH,
            "PHP inspection failed",
            detail or f"PHP exited with status {result.returncode}.",
            cves=active_catalog.cves,
        )
    try:
        info = json.loads(result.stdout)
        if not isinstance(info, dict):
            raise TypeError("not a JSON object")
    except (TypeError, ValueError, RecursionError):
        return Finding(
            binary,
            Status.ERROR,
            Confidence.HIGH,
            "PHP returned invalid inspection data",
            result.stdout[:500],
            cves=active_catalog.cves,
        )
    version = parse_version(str(info.get("version", "")))
    if not version:
        return Finding(
            binary,
            Status.ERROR,
            Confidence.HIGH,
            "PHP version was not recognized",
            str(info.get("version")),
            cves=active_catalog.cves,
        )
    canonical = str(Path(binary).resolve())
    package = package_revision(canonical)
    backport = None
    if (
        package
        and (distro_feed is not None or check_osv)
        and needs_backport_check(version, active_catalog)
    ):
        backport = verify_backport(
            package,
            cves=active_catalog.cves,
            release=release,
            distro_feed=distro_feed,
            check_osv=check_osv,
            osv_timeout=osv_timeout,
            php_release=(version.major, version.minor, version.patch),
        )
    metadata: dict[str, object] = {
        "runtime": info,
        "temporary_mitigation_observations": {
            "memory_limit_unlimited": str(info.get("memory_limit")) == "-1",
            "session_upload_progress_disabled": str(info.get("session_upload_progress"))
            in {"", "0"},
            "fatal_error_backtraces_disabled": str(info.get("fatal_error_backtraces")) in {"", "0"},
            "session_use_only_cookies_enabled": str(info.get("session_use_only_cookies")) == "1",
        },
        "scope_warning": (
            "These values come from the inspected CLI binary. FPM pools, Apache directory "
            "configuration, .user.ini, and other web SAPIs may override them."
        ),
    }
    return assess_version(
        version,
        target=canonical,
        source="executed local PHP binary",
        package_revision=package,
        metadata=metadata,
        catalog=active_catalog,
        backport=backport,
    )


def scan_local(
    binaries: list[str] | None = None,
    *,
    catalog: AdvisoryCatalog | None = None,
    distro_feed: DistroFeed | None = None,
    check_osv: bool = False,
    osv_timeout: float = 5.0,
    distro_release: DistroRelease | None = None,
) -> ScanReport:
    release = host_release(distro_release)
    selected = tuple(binaries) if binaries else discover_binaries()
    if not selected:
        return ScanReport(
            "local",
            (),
            errors=("No PHP binary was found; use --php-bin for a nonstandard path.",),
        )
    findings = tuple(
        inspect_binary(
            item,
            catalog=catalog,
            distro_feed=distro_feed,
            check_osv=check_osv,
            osv_timeout=osv_timeout,
            release=release,
        )
        for item in dict.fromkeys(selected)
    )
    errors = tuple(item.detail for item in findings if item.status is Status.ERROR)
    notes_list = [
        "Configuration mitigations are observations only; updating is the only "
        "complete mitigation.",
    ]
    if check_osv:
        notes_list.append("Opt-in OSV.dev distro backport verification was enabled.")
    return ScanReport("local", findings, errors, tuple(notes_list))
