"""Data-driven PHP advisory catalog and version assessment."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from .backports import BackportStatus, BackportVerification
from .models import Confidence, Evidence, Finding, PhpVersion, Status

VERSION_PATTERN = re.compile(
    r"(?<!\d)(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?P<suffix>(?:[-+~_][0-9A-Za-z.+:~_-]+|[A-Za-z][0-9A-Za-z.-]*)?)(?!\d)"
)
MAX_CATALOG_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class AdvisoryEntry:
    id: str
    title: str
    ghsa: str | None = None
    url: str | None = None
    severity: str | None = None
    cvss: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ghsa": self.ghsa,
            "title": self.title,
            "url": self.url,
            "severity": self.severity,
            "cvss": self.cvss,
        }


@dataclass(frozen=True)
class AdvisoryCatalog:
    schema_version: str
    updated: str
    advisories: tuple[AdvisoryEntry, ...]
    fixed_releases: dict[tuple[int, int], PhpVersion]
    min_affected_version: PhpVersion | None
    min_supported_branch: PhpVersion
    remediation: str
    source: str = "bundled"

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(entry.id for entry in self.advisories)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "updated": self.updated,
            "source": self.source,
            "advisories": [entry.as_dict() for entry in self.advisories],
            "min_affected_version": (
                str(self.min_affected_version) if self.min_affected_version else None
            ),
            "min_supported_branch": str(self.min_supported_branch),
            "fixed_releases": {
                f"{major}.{minor}": str(version)
                for (major, minor), version in sorted(self.fixed_releases.items())
            },
            "remediation": self.remediation,
        }


def parse_version(value: str) -> PhpVersion | None:
    match = VERSION_PATTERN.search(value)
    if not match:
        return None
    return PhpVersion(
        int(match.group("major")),
        int(match.group("minor")),
        int(match.group("patch")),
        match.group("suffix"),
    )


def _parse_catalog_data(raw: Any, *, source: str) -> AdvisoryCatalog:
    if not isinstance(raw, dict):
        raise ValueError("advisory catalog must be a JSON object")
    raw_advisories = raw.get("advisories")
    if not isinstance(raw_advisories, list) or not raw_advisories:
        raise ValueError("advisory catalog requires a non-empty 'advisories' list")
    advisories: list[AdvisoryEntry] = []
    for index, entry in enumerate(raw_advisories):
        if not isinstance(entry, dict):
            raise ValueError(f"advisory entry #{index} must be a JSON object")
        cve_id = entry.get("id")
        title = entry.get("title")
        if not isinstance(cve_id, str) or not cve_id.strip():
            raise ValueError(f"advisory entry #{index} requires a non-empty string 'id'")
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"advisory entry #{index} requires a non-empty string 'title'")
        cvss_raw = entry.get("cvss")
        cvss = float(cvss_raw) if isinstance(cvss_raw, int | float) else None
        advisories.append(
            AdvisoryEntry(
                id=cve_id.strip(),
                title=title.strip(),
                ghsa=str(entry["ghsa"]) if isinstance(entry.get("ghsa"), str) else None,
                url=str(entry["url"]) if isinstance(entry.get("url"), str) else None,
                severity=str(entry["severity"]) if isinstance(entry.get("severity"), str) else None,
                cvss=cvss,
            )
        )

    raw_fixed = raw.get("fixed_releases")
    if not isinstance(raw_fixed, dict) or not raw_fixed:
        raise ValueError("advisory catalog requires a non-empty 'fixed_releases' object")
    fixed_releases: dict[tuple[int, int], PhpVersion] = {}
    for branch_key, ver_str in raw_fixed.items():
        if not isinstance(branch_key, str) or not isinstance(ver_str, str):
            raise ValueError("fixed_releases must map 'major.minor' strings to version strings")
        parts = branch_key.strip().split(".")
        if len(parts) != 2 or not all(part.isdigit() for part in parts):
            raise ValueError(f"invalid branch key in fixed_releases: {branch_key!r}")
        branch = (int(parts[0]), int(parts[1]))
        parsed_ver = parse_version(ver_str)
        if parsed_ver is None:
            raise ValueError(f"invalid fixed version for branch {branch_key!r}: {ver_str!r}")
        if parsed_ver.branch != branch:
            raise ValueError(f"fixed version {ver_str!r} is not in branch {branch_key!r}")
        fixed_releases[branch] = parsed_ver

    # Optional: the PHP advisories say "< fixed" and state no lower bound.
    min_affected_raw = raw.get("min_affected_version")
    min_affected = parse_version(min_affected_raw) if isinstance(min_affected_raw, str) else None
    if min_affected is None and min_affected_raw is not None:
        raise ValueError(f"invalid min_affected_version: {min_affected_raw!r}")

    lowest_branch = min(fixed_releases)
    default_supported = f"{lowest_branch[0]}.{lowest_branch[1]}.0"
    min_supported_raw = raw.get("min_supported_branch", default_supported)
    min_supported = parse_version(min_supported_raw) if isinstance(min_supported_raw, str) else None
    if min_supported is None:
        raise ValueError(f"invalid min_supported_branch: {min_supported_raw!r}")

    remediation = raw.get("remediation")
    if not isinstance(remediation, str) or not remediation.strip():
        fixed_list = ", ".join(str(ver) for _, ver in sorted(fixed_releases.items()))
        remediation = (
            f"Upgrade to PHP {fixed_list} or newer in the same branch, then restart or "
            "redeploy every PHP worker. For vendor packages, install the vendor's package "
            "containing the backported fixes."
        )

    schema_version = str(raw.get("schema_version", "1.0"))
    updated = str(raw.get("updated", "unknown"))
    return AdvisoryCatalog(
        schema_version=schema_version,
        updated=updated,
        advisories=tuple(advisories),
        fixed_releases=fixed_releases,
        min_affected_version=min_affected,
        min_supported_branch=min_supported,
        remediation=remediation.strip(),
        source=source,
    )


@lru_cache(maxsize=1)
def default_catalog() -> AdvisoryCatalog:
    """Load the packaged advisory catalog from package data."""
    resource = resources.files("php2shell_audit").joinpath("data/advisories.json")
    raw = json.loads(resource.read_text(encoding="utf-8"))
    return _parse_catalog_data(raw, source="bundled")


def load_advisory_catalog(path: Path | None = None) -> AdvisoryCatalog:
    """Load either the bundled advisory catalog or a user-supplied JSON catalog."""
    if path is None:
        return default_catalog()
    if not path.is_file():
        raise ValueError(f"advisory file does not exist: {path}")
    if path.stat().st_size > MAX_CATALOG_BYTES:
        raise ValueError(f"advisory file exceeds 5 MiB: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeError) as exc:
        raise ValueError(f"failed to load advisory file {path}: {exc}") from exc
    return _parse_catalog_data(raw, source=str(path))


DEFAULT_CATALOG = default_catalog()
CVES: tuple[str, ...] = DEFAULT_CATALOG.cves
FIXED_RELEASES: dict[tuple[int, int], PhpVersion] = dict(DEFAULT_CATALOG.fixed_releases)
REMEDIATION: str = DEFAULT_CATALOG.remediation


def is_prerelease(version: PhpVersion) -> bool:
    """Recognize upstream prereleases without treating distro revisions as prereleases."""
    return bool(re.match(r"(?i)^[-~_]?(?:dev|alpha|beta|rc)", version.suffix))


def needs_backport_check(version: PhpVersion, catalog: AdvisoryCatalog | None = None) -> bool:
    """Return True if an upstream version appears affected and may be vendor-backported."""
    active_catalog = catalog or default_catalog()
    lower_bound = active_catalog.min_affected_version
    if lower_bound is not None and version < lower_bound:
        return False
    fixed = active_catalog.fixed_releases.get(version.branch)
    same_numeric = (
        (version.major, version.minor, version.patch) == (fixed.major, fixed.minor, fixed.patch)
        if fixed
        else False
    )
    if fixed and version >= fixed and not (same_numeric and is_prerelease(version)):
        return False
    return fixed is not None or version < active_catalog.min_supported_branch


def assess_version(
    version: PhpVersion,
    *,
    target: str,
    source: str,
    remote: bool = False,
    package_revision: str | None = None,
    metadata: dict[str, object] | None = None,
    catalog: AdvisoryCatalog | None = None,
    backport: BackportVerification | None = None,
) -> Finding:
    active_catalog = catalog or default_catalog()
    fixed = active_catalog.fixed_releases.get(version.branch)
    evidence = [Evidence("php_version", str(version), source)]
    if package_revision:
        evidence.append(Evidence("package_revision", package_revision, "OS package database"))
    finding_metadata = dict(metadata or {})
    if active_catalog.source != "bundled":
        finding_metadata["advisory_source"] = active_catalog.source
    if backport is not None:
        finding_metadata["backport_verification"] = backport.as_dict()
        evidence.extend(backport.evidence)

    lower_bound = active_catalog.min_affected_version
    if lower_bound is not None and version < lower_bound:
        return Finding(
            target=target,
            status=Status.UNKNOWN,
            confidence=Confidence.LOW,
            summary="Unsupported version outside the advisory range",
            detail=(
                f"The advisory catalog in use starts its affected range at PHP {lower_bound}. "
                "This older release was not assessed; that does not make it safe."
            ),
            version=str(version),
            cves=active_catalog.cves,
            evidence=tuple(evidence),
            remediation=active_catalog.remediation,
            metadata=finding_metadata,
        )
    same_numeric_release = (
        (
            version.major,
            version.minor,
            version.patch,
        )
        == (fixed.major, fixed.minor, fixed.patch)
        if fixed
        else False
    )
    if fixed and version >= fixed and not (same_numeric_release and is_prerelease(version)):
        return Finding(
            target=target,
            status=Status.PATCHED,
            confidence=Confidence.LOW if remote else Confidence.HIGH,
            summary="Version includes the upstream PHP2Shell fixes",
            detail=f"PHP {version} is at or above the fixed {fixed} release for its branch.",
            version=str(version),
            fixed_version=str(fixed),
            cves=active_catalog.cves,
            evidence=tuple(evidence),
            metadata=finding_metadata,
        )
    if fixed or version < active_catalog.min_supported_branch:
        if backport is not None and backport.status is BackportStatus.PATCHED and not remote:
            return Finding(
                target=target,
                status=Status.PATCHED,
                confidence=Confidence.HIGH,
                summary="Distribution package includes backported PHP2Shell fixes",
                detail=backport.detail,
                version=str(version),
                fixed_version=backport.fixed_revision or (str(fixed) if fixed else None),
                cves=active_catalog.cves,
                evidence=tuple(evidence),
                metadata=finding_metadata,
            )
        if backport is not None and backport.status is BackportStatus.UNPATCHED and not remote:
            return Finding(
                target=target,
                status=Status.AFFECTED,
                confidence=Confidence.HIGH,
                summary="Unpatched distribution PHP package detected",
                detail=backport.detail,
                version=str(version),
                fixed_version=backport.fixed_revision or (str(fixed) if fixed else None),
                cves=active_catalog.cves,
                evidence=tuple(evidence),
                remediation=active_catalog.remediation,
                metadata=finding_metadata,
            )
        if fixed:
            detail = f"PHP {version} is below {fixed}, the fixed release for its branch."
        else:
            detail = (
                "The advisories cover every version below the fixed releases and state no lower "
                "bound. This branch is end-of-life and has no fixed upstream release."
            )
        confidence = Confidence.LOW if remote else Confidence.HIGH
        if package_revision:
            detail += (
                " A distribution package revision was detected; a vendor backport may make the "
                "upstream comparison a false positive, so verify the vendor advisory."
            )
            confidence = Confidence.MEDIUM
            if backport is not None and backport.detail:
                detail += f" {backport.detail}"
        if remote:
            detail += " HTTP version headers may be hidden, forged, cached, or supplied by a proxy."
        return Finding(
            target=target,
            status=Status.AFFECTED,
            confidence=confidence,
            summary="Affected PHP version detected",
            detail=detail,
            version=str(version),
            fixed_version=str(fixed) if fixed else None,
            cves=active_catalog.cves,
            evidence=tuple(evidence),
            remediation=active_catalog.remediation,
            metadata=finding_metadata,
        )
    return Finding(
        target=target,
        status=Status.UNKNOWN,
        confidence=Confidence.LOW,
        summary="Version branch is not in the stable-release table",
        detail=(
            "Consult the PHP project or distribution advisory for this prerelease or future branch."
        ),
        version=str(version),
        cves=active_catalog.cves,
        evidence=tuple(evidence),
        remediation=active_catalog.remediation,
        metadata=finding_metadata,
    )
