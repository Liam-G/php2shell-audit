"""Distribution backport verification (offline feeds and optional OSV.dev lookup)."""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from . import __version__
from .models import Evidence

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
MAX_OSV_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_FEED_BYTES = 10 * 1024 * 1024

_APK_WHO_OWNS = re.compile(r"is owned by\s+(?P<pkgver>\S+)\s*$")
_APK_PKGVER_SPLIT = re.compile(r"^(?P<name>.+?)-(?P<version>\d[0-9A-Za-z._~+]*-r\d+)$")
_APK_REVISION = re.compile(r"-r(?P<rev>\d+)$")
_APK_SUFFIX = re.compile(r"_(?P<tag>alpha|beta|pre|rc|cvs|svn|git|hg|p)(?P<num>\d*)")
_APK_SUFFIX_ORDER: dict[str, int] = {
    "alpha": -4,
    "beta": -3,
    "pre": -2,
    "rc": -1,
    "cvs": 1,
    "svn": 2,
    "git": 3,
    "hg": 4,
    "p": 5,
}
_RPM_DIST_HINT = re.compile(r"\.(?:el\d+|fc\d+|amzn\d+|rhel|rocky|alma|sles|suse|module)", re.I)

_RPM_ECOSYSTEMS = frozenset(
    {
        "rpm",
        "red hat",
        "redhat",
        "rhel",
        "centos",
        "rocky",
        "rocky linux",
        "alma",
        "almalinux",
        "fedora",
        "suse",
        "sles",
        "opensuse",
        "amazon linux",
    }
)


class BackportStatus(str, Enum):
    PATCHED = "patched"
    UNPATCHED = "unpatched"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class PackageInfo:
    ecosystem: str
    name: str
    version: str
    raw: str


@dataclass(frozen=True)
class DistroBackportEntry:
    ecosystem: str
    package: str
    fixed_revision: str
    cves: tuple[str, ...] = ()
    advisory: str | None = None
    url: str | None = None


@dataclass(frozen=True)
class DistroFeed:
    entries: tuple[DistroBackportEntry, ...]
    source: str


@dataclass(frozen=True)
class BackportVerification:
    status: BackportStatus
    package: PackageInfo | None
    source: str
    detail: str
    fixed_revision: str | None = None
    advisories: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "source": self.source,
            "detail": self.detail,
            "package": (
                {
                    "ecosystem": self.package.ecosystem,
                    "name": self.package.name,
                    "version": self.package.version,
                }
                if self.package
                else None
            ),
            "fixed_revision": self.fixed_revision,
            "advisories": list(self.advisories),
            "error": self.error,
        }


def normalize_ecosystem(ecosystem: str) -> str:
    """Normalize an ecosystem name to a canonical display key."""
    cleaned = ecosystem.strip()
    lowered = cleaned.lower()
    base = lowered.split(":", 1)[0].strip()
    if base in {"debian", "dpkg"}:
        return "Debian"
    if base == "ubuntu":
        return "Ubuntu"
    if base in {"alpine", "apk"}:
        return "Alpine"
    if base in {"red hat", "redhat", "rhel"}:
        return "Red Hat"
    if base in {"rocky", "rocky linux"}:
        return "Rocky Linux"
    if base in {"alma", "almalinux"}:
        return "AlmaLinux"
    if base in {"suse", "sles", "opensuse"}:
        return "SUSE"
    if base == "fedora":
        return "Fedora"
    if base == "rpm":
        return "RPM"
    return cleaned


def ecosystems_match(feed_ecosystem: str, package_ecosystem: str) -> bool:
    """Return True if a feed ecosystem applies to the detected package ecosystem."""
    feed_norm = normalize_ecosystem(feed_ecosystem).lower()
    pkg_norm = normalize_ecosystem(package_ecosystem).lower()
    if feed_norm == pkg_norm:
        return True
    if feed_norm == "rpm" and pkg_norm in _RPM_ECOSYSTEMS:
        return True
    return pkg_norm == "rpm" and feed_norm in _RPM_ECOSYSTEMS


def infer_ecosystem(version: str, *, hint: str | None = None) -> str:
    """Infer packaging ecosystem from a package version string and optional hint."""
    if hint:
        normalized = normalize_ecosystem(hint)
        if normalized == "Debian" and "ubuntu" in version.lower():
            return "Ubuntu"
        if normalized == "RPM":
            lowered = version.lower()
            if ".el" in lowered or ".rhel" in lowered:
                return "Red Hat"
            if ".fc" in lowered:
                return "Fedora"
            if ".sles" in lowered or ".suse" in lowered:
                return "SUSE"
        return normalized
    lowered = version.lower()
    if "ubuntu" in lowered:
        return "Ubuntu"
    if "deb" in lowered or "~bpo" in lowered:
        return "Debian"
    if _APK_REVISION.search(version):
        return "Alpine"
    if _RPM_DIST_HINT.search(version):
        if ".el" in lowered or ".rhel" in lowered:
            return "Red Hat"
        if ".fc" in lowered:
            return "Fedora"
        if ".sles" in lowered or ".suse" in lowered:
            return "SUSE"
        return "RPM"
    if ":" in version and version.split(":", 1)[0].isdigit() and "-" in version:
        # Both dpkg and rpm support epochs; "0:" is characteristically emitted by rpm -qf.
        if version.startswith("0:"):
            return "RPM"
        return "Debian"
    return "Debian"


def parse_package_revision(raw: str, *, ecosystem_hint: str | None = None) -> PackageInfo | None:
    """Parse package provenance strings from dpkg-query, rpm, or apk."""
    text = raw.strip()
    if not text:
        return None
    apk_match = _APK_WHO_OWNS.search(text)
    if apk_match:
        pkgver = apk_match.group("pkgver")
        split_match = _APK_PKGVER_SPLIT.match(pkgver)
        if not split_match:
            return None
        return PackageInfo(
            ecosystem="Alpine",
            name=split_match.group("name"),
            version=split_match.group("version"),
            raw=text,
        )
    parts = text.split()
    if len(parts) >= 2:
        name, version = parts[0], parts[1]
        ecosystem = infer_ecosystem(version, hint=ecosystem_hint)
        return PackageInfo(ecosystem=ecosystem, name=name, version=version, raw=text)
    apk_inline = _APK_PKGVER_SPLIT.match(text)
    if apk_inline:
        return PackageInfo(
            ecosystem="Alpine",
            name=apk_inline.group("name"),
            version=apk_inline.group("version"),
            raw=text,
        )
    return None


def _split_epoch(version: str) -> tuple[int, str]:
    if ":" in version:
        head, tail = version.split(":", 1)
        if head.isdigit():
            return int(head), tail
    return 0, version


def _dpkg_char_rank(char: str) -> int:
    if char == "~":
        return -1
    if char == "":
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_dpkg_fragment(left: str, right: str) -> int:
    i = 0
    j = 0
    len_l = len(left)
    len_r = len(right)
    while i < len_l or j < len_r:
        while (i < len_l and not left[i].isdigit()) or (j < len_r and not right[j].isdigit()):
            cl = left[i] if (i < len_l and not left[i].isdigit()) else ""
            cr = right[j] if (j < len_r and not right[j].isdigit()) else ""
            rl = _dpkg_char_rank(cl)
            rr = _dpkg_char_rank(cr)
            if rl != rr:
                return -1 if rl < rr else 1
            if cl:
                i += 1
            if cr:
                j += 1
        start_l = i
        while i < len_l and left[i].isdigit():
            i += 1
        start_r = j
        while j < len_r and right[j].isdigit():
            j += 1
        num_l = int(left[start_l:i]) if i > start_l else 0
        num_r = int(right[start_r:j]) if j > start_r else 0
        if num_l != num_r:
            return -1 if num_l < num_r else 1
    return 0


def compare_dpkg_versions(left: str, right: str) -> int:
    """Compare two Debian/Ubuntu package versions per Debian Policy 5.6.12."""
    epoch_l, rest_l = _split_epoch(left.strip())
    epoch_r, rest_r = _split_epoch(right.strip())
    if epoch_l != epoch_r:
        return -1 if epoch_l < epoch_r else 1
    up_l, rev_l = rest_l.rsplit("-", 1) if "-" in rest_l else (rest_l, "")
    up_r, rev_r = rest_r.rsplit("-", 1) if "-" in rest_r else (rest_r, "")
    cmp_up = _compare_dpkg_fragment(up_l, up_r)
    if cmp_up != 0:
        return cmp_up
    return _compare_dpkg_fragment(rev_l, rev_r)


def _compare_rpm_fragment(left: str, right: str) -> int:
    i = 0
    j = 0
    len_l = len(left)
    len_r = len(right)
    while i < len_l or j < len_r:
        while i < len_l and not left[i].isalnum() and left[i] not in "~^":
            i += 1
        while j < len_r and not right[j].isalnum() and right[j] not in "~^":
            j += 1
        tilde_l = i < len_l and left[i] == "~"
        tilde_r = j < len_r and right[j] == "~"
        if tilde_l or tilde_r:
            if not tilde_l:
                return 1
            if not tilde_r:
                return -1
            i += 1
            j += 1
            continue
        caret_l = i < len_l and left[i] == "^"
        caret_r = j < len_r and right[j] == "^"
        if caret_l or caret_r:
            if i >= len_l:
                return -1
            if j >= len_r:
                return 1
            if not caret_l:
                return 1
            if not caret_r:
                return -1
            i += 1
            j += 1
            continue
        if i >= len_l or j >= len_r:
            break
        if left[i].isdigit():
            start_l = i
            while i < len_l and left[i].isdigit():
                i += 1
            if not right[j].isdigit():
                return 1
            start_r = j
            while j < len_r and right[j].isdigit():
                j += 1
            num_l = int(left[start_l:i])
            num_r = int(right[start_r:j])
            if num_l != num_r:
                return -1 if num_l < num_r else 1
        else:
            start_l = i
            while i < len_l and left[i].isalpha():
                i += 1
            if right[j].isdigit():
                return -1
            start_r = j
            while j < len_r and right[j].isalpha():
                j += 1
            seg_l = left[start_l:i]
            seg_r = right[start_r:j]
            if seg_l != seg_r:
                return -1 if seg_l < seg_r else 1
    if i < len_l:
        return 1
    if j < len_r:
        return -1
    return 0


def compare_rpm_versions(left: str, right: str) -> int:
    """Compare two RPM [epoch:]version[-release] strings per rpmvercmp."""
    epoch_l, rest_l = _split_epoch(left.strip())
    epoch_r, rest_r = _split_epoch(right.strip())
    if epoch_l != epoch_r:
        return -1 if epoch_l < epoch_r else 1
    ver_l, rel_l = rest_l.rsplit("-", 1) if "-" in rest_l else (rest_l, "")
    ver_r, rel_r = rest_r.rsplit("-", 1) if "-" in rest_r else (rest_r, "")
    cmp_ver = _compare_rpm_fragment(ver_l, ver_r)
    if cmp_ver != 0:
        return cmp_ver
    return _compare_rpm_fragment(rel_l, rel_r)


def _parse_apk_parts(
    version: str,
) -> tuple[tuple[int, ...], str, tuple[tuple[int, int], ...], int]:
    text = version.strip()
    rev = 0
    rev_match = _APK_REVISION.search(text)
    if rev_match:
        rev = int(rev_match.group("rev"))
        text = text[: rev_match.start()]
    suffixes: list[tuple[int, int]] = []
    first_suffix = _APK_SUFFIX.search(text)
    if first_suffix:
        base = text[: first_suffix.start()]
        for match in _APK_SUFFIX.finditer(text[first_suffix.start() :]):
            tag = match.group("tag")
            num_str = match.group("num")
            suffixes.append((_APK_SUFFIX_ORDER[tag], int(num_str) if num_str else 0))
    else:
        base = text
    letter = ""
    if base and base[-1].isalpha():
        letter = base[-1]
        base = base[:-1]
    numbers = tuple(int(part) for part in re.findall(r"\d+", base))
    return numbers, letter, tuple(suffixes), rev


def compare_apk_versions(left: str, right: str) -> int:
    """Compare two Alpine apk package versions."""
    nums_l, letter_l, suf_l, rev_l = _parse_apk_parts(left)
    nums_r, letter_r, suf_r, rev_r = _parse_apk_parts(right)
    max_len = max(len(nums_l), len(nums_r))
    for idx in range(max_len):
        nl = nums_l[idx] if idx < len(nums_l) else 0
        nr = nums_r[idx] if idx < len(nums_r) else 0
        if nl != nr:
            return -1 if nl < nr else 1
    if letter_l != letter_r:
        return -1 if letter_l < letter_r else 1
    max_suf = max(len(suf_l), len(suf_r))
    for idx in range(max_suf):
        sl = suf_l[idx] if idx < len(suf_l) else (0, 0)
        sr = suf_r[idx] if idx < len(suf_r) else (0, 0)
        if sl != sr:
            return -1 if sl < sr else 1
    if rev_l != rev_r:
        return -1 if rev_l < rev_r else 1
    return 0


def compare_distro_revisions(ecosystem: str, left: str, right: str) -> int:
    """Compare package revisions using the ecosystem's native version ordering."""
    norm = normalize_ecosystem(ecosystem).lower()
    if norm == "alpine":
        return compare_apk_versions(left, right)
    if norm in _RPM_ECOSYSTEMS:
        return compare_rpm_versions(left, right)
    return compare_dpkg_versions(left, right)


def load_distro_feed(path: Path) -> DistroFeed:
    """Load and validate an offline JSON distro backport feed."""
    if not path.is_file():
        raise ValueError(f"distro feed file does not exist: {path}")
    if path.stat().st_size > MAX_FEED_BYTES:
        raise ValueError(f"distro feed file exceeds 10 MiB: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeError) as exc:
        raise ValueError(f"failed to load distro feed {path}: {exc}") from exc
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and isinstance(raw.get("entries"), list):
        items = raw["entries"]
    else:
        raise ValueError("distro feed must be a JSON object with an 'entries' list or a JSON list")

    entries: list[DistroBackportEntry] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"distro feed entry #{index} must be a JSON object")
        ecosystem = item.get("ecosystem")
        package = item.get("package")
        fixed_revision = item.get("fixed_revision")
        if (
            not isinstance(ecosystem, str)
            or not ecosystem.strip()
            or not isinstance(package, str)
            or not package.strip()
            or not isinstance(fixed_revision, str)
            or not fixed_revision.strip()
        ):
            raise ValueError(
                f"distro feed entry #{index} requires non-empty string fields "
                "'ecosystem', 'package', and 'fixed_revision'"
            )
        raw_cves = item.get("cves", [])
        if not isinstance(raw_cves, list) or not all(isinstance(c, str) and c for c in raw_cves):
            raise ValueError(f"distro feed entry #{index} 'cves' must be a list of CVE strings")
        advisory = item.get("advisory")
        url = item.get("url")
        entries.append(
            DistroBackportEntry(
                ecosystem=normalize_ecosystem(ecosystem),
                package=package.strip(),
                fixed_revision=fixed_revision.strip(),
                cves=tuple(raw_cves),
                advisory=str(advisory) if isinstance(advisory, str) and advisory else None,
                url=str(url) if isinstance(url, str) and url else None,
            )
        )
    return DistroFeed(entries=tuple(entries), source=str(path))


def _package_name_matches(feed_pkg: str, installed_pkg: str) -> bool:
    if feed_pkg == installed_pkg:
        return True
    return installed_pkg.startswith(f"{feed_pkg}-")


def lookup_distro_feed(
    package: PackageInfo,
    feed: DistroFeed,
    *,
    cves: tuple[str, ...],
) -> BackportVerification | None:
    """Match an installed package against an offline distro backport feed."""
    exact_matches = [
        entry
        for entry in feed.entries
        if ecosystems_match(entry.ecosystem, package.ecosystem) and entry.package == package.name
    ]
    matches = exact_matches or [
        entry
        for entry in feed.entries
        if ecosystems_match(entry.ecosystem, package.ecosystem)
        and _package_name_matches(entry.package, package.name)
    ]
    if not matches:
        return None

    target_cves = set(cves)
    applicable = [
        entry for entry in matches if not entry.cves or target_cves.intersection(entry.cves)
    ]
    if not applicable:
        return None

    unpatched_entries: list[DistroBackportEntry] = []
    covered_cves: set[str] = set()
    advisory_ids: list[str] = []
    fixed_revs: list[str] = []

    for entry in applicable:
        cmp_result = compare_distro_revisions(
            package.ecosystem, package.version, entry.fixed_revision
        )
        if entry.advisory:
            advisory_ids.append(entry.advisory)
        fixed_revs.append(entry.fixed_revision)
        if cmp_result < 0:
            unpatched_entries.append(entry)
        else:
            if entry.cves:
                covered_cves.update(entry.cves)
            else:
                covered_cves.update(target_cves)

    unique_advisories = tuple(dict.fromkeys(advisory_ids))
    highest_fixed = fixed_revs[0]
    for rev in fixed_revs[1:]:
        if compare_distro_revisions(package.ecosystem, rev, highest_fixed) > 0:
            highest_fixed = rev

    if unpatched_entries:
        evidence = tuple(
            Evidence(
                "distro_backport_feed",
                f"{package.ecosystem}:{entry.package} fixed={entry.fixed_revision}"
                + (f" ({entry.advisory})" if entry.advisory else ""),
                feed.source,
            )
            for entry in unpatched_entries
        )
        return BackportVerification(
            status=BackportStatus.UNPATCHED,
            package=package,
            source=feed.source,
            detail=(
                f"Installed {package.ecosystem} package {package.name} {package.version} is older "
                f"than the vendor fixed revision {highest_fixed}."
            ),
            fixed_revision=highest_fixed,
            advisories=unique_advisories,
            evidence=evidence,
        )

    if target_cves and not target_cves.issubset(covered_cves):
        missing = sorted(target_cves - covered_cves)
        return BackportVerification(
            status=BackportStatus.UNVERIFIED,
            package=package,
            source=feed.source,
            detail=(
                f"Distro feed did not cover all advisories for {package.name} "
                f"(missing: {', '.join(missing)})."
            ),
            fixed_revision=highest_fixed,
            advisories=unique_advisories,
            evidence=(
                Evidence(
                    "distro_backport_feed",
                    f"partial coverage for {package.ecosystem}:{package.name}",
                    feed.source,
                ),
            ),
        )

    evidence = tuple(
        Evidence(
            "distro_backport_feed",
            f"{package.ecosystem}:{entry.package} >= {entry.fixed_revision}"
            + (f" ({entry.advisory})" if entry.advisory else ""),
            feed.source,
        )
        for entry in applicable
    )
    return BackportVerification(
        status=BackportStatus.PATCHED,
        package=package,
        source=feed.source,
        detail=(
            f"Installed {package.ecosystem} package {package.name} {package.version} includes the "
            f"vendor backport (fixed in {highest_fixed})."
        ),
        fixed_revision=highest_fixed,
        advisories=unique_advisories,
        evidence=evidence,
    )


def _osv_post(payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        OSV_QUERY_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"php2shell-audit/{__version__} (+osv-backport-check)",
        },
        method="POST",
    )
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
        raw = response.read(MAX_OSV_RESPONSE_BYTES + 1)
        if len(raw) > MAX_OSV_RESPONSE_BYTES:
            raise ValueError("OSV response exceeded 2 MiB limit")
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("OSV response was not a JSON object")
        return parsed


def _osv_candidate_names(package: PackageInfo) -> tuple[str, ...]:
    candidates = [package.name]
    for suffix in ("-cli", "-fpm", "-cgi", "-common", "-apache2", "-embed"):
        if package.name.endswith(suffix):
            base = package.name[: -len(suffix)]
            if base:
                candidates.append(base)
    return tuple(dict.fromkeys(candidates))


def _osv_ecosystem_name(ecosystem: str) -> str:
    norm = normalize_ecosystem(ecosystem)
    if norm == "RPM":
        return "Red Hat"
    return norm


def _vuln_matching_cves(vuln: dict[str, Any], target_cves: set[str]) -> set[str]:
    matched: set[str] = set()
    vuln_id = vuln.get("id")
    if isinstance(vuln_id, str) and vuln_id in target_cves:
        matched.add(vuln_id)
    aliases = vuln.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias in target_cves:
                matched.add(alias)
    return matched


def _extract_osv_fixed_revisions(
    vuln: dict[str, Any],
    *,
    ecosystem: str,
    candidate_names: tuple[str, ...],
) -> list[str]:
    fixed_revs: list[str] = []
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return fixed_revs
    for item in affected:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if isinstance(pkg, dict):
            pkg_eco = str(pkg.get("ecosystem", ""))
            pkg_name = str(pkg.get("name", ""))
            if pkg_eco and not ecosystems_match(pkg_eco, ecosystem):
                continue
            if pkg_name and pkg_name not in candidate_names:
                continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed_revs.append(event["fixed"])
    return fixed_revs


def query_osv_backport(
    package: PackageInfo,
    *,
    cves: tuple[str, ...],
    timeout: float = 5.0,
) -> BackportVerification:
    """Opt-in OSV.dev query distinguishing patched vs unpatched vendor packages."""
    target_cves = set(cves)
    osv_eco = _osv_ecosystem_name(package.ecosystem)
    candidate_names = _osv_candidate_names(package)

    matched_vuln_ids: list[str] = []
    vuln_fixed_revs: list[str] = []

    try:
        # 1. Exact version query: if OSV reports any target CVE for this package+version,
        #    the vendor package is confirmed UNPATCHED.
        for pkg_name in candidate_names:
            resp = _osv_post(
                {
                    "version": package.version,
                    "package": {"name": pkg_name, "ecosystem": osv_eco},
                },
                timeout=timeout,
            )
            vulns = resp.get("vulns")
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                if _vuln_matching_cves(vuln, target_cves):
                    vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                    matched_vuln_ids.append(vuln_id)
                    vuln_fixed_revs.extend(
                        _extract_osv_fixed_revisions(
                            vuln, ecosystem=osv_eco, candidate_names=candidate_names
                        )
                    )
            if matched_vuln_ids:
                break

        if matched_vuln_ids:
            unique_ids = tuple(dict.fromkeys(matched_vuln_ids))
            fixed_rev = vuln_fixed_revs[0] if vuln_fixed_revs else None
            for rev in vuln_fixed_revs[1:]:
                if fixed_rev and compare_distro_revisions(package.ecosystem, rev, fixed_rev) > 0:
                    fixed_rev = rev
            evidence = tuple(
                Evidence(
                    "osv_advisory", f"{vid} affects {package.name} {package.version}", OSV_QUERY_URL
                )
                for vid in unique_ids
            )
            detail = (
                f"OSV.dev confirms {osv_eco} package {package.name} {package.version} is "
                f"affected ({', '.join(unique_ids)})."
            )
            if fixed_rev:
                detail += f" Fixed revision: {fixed_rev}."
            return BackportVerification(
                status=BackportStatus.UNPATCHED,
                package=package,
                source=OSV_QUERY_URL,
                detail=detail,
                fixed_revision=fixed_rev,
                advisories=unique_ids,
                evidence=evidence,
            )

        # 2. Package-level query (without version) to verify OSV actually tracks the target CVEs
        #    for this package/ecosystem with a fixed revision <= installed version.
        covered_cves: set[str] = set()
        patched_advisories: list[str] = []
        patched_fixed_revs: list[str] = []
        for pkg_name in candidate_names:
            pkg_resp = _osv_post(
                {"package": {"name": pkg_name, "ecosystem": osv_eco}},
                timeout=timeout,
            )
            vulns = pkg_resp.get("vulns")
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                hits = _vuln_matching_cves(vuln, target_cves)
                if not hits:
                    continue
                fixed_candidates = _extract_osv_fixed_revisions(
                    vuln, ecosystem=osv_eco, candidate_names=candidate_names
                )
                if any(
                    compare_distro_revisions(package.ecosystem, package.version, rev) >= 0
                    for rev in fixed_candidates
                ):
                    covered_cves.update(hits)
                    vuln_id = str(vuln.get("id") or "OSV-ADVISORY")
                    patched_advisories.append(vuln_id)
                    patched_fixed_revs.extend(fixed_candidates)
            if target_cves and target_cves.issubset(covered_cves):
                break

        if target_cves and target_cves.issubset(covered_cves):
            unique_ids = tuple(dict.fromkeys(patched_advisories))
            highest_fixed = patched_fixed_revs[0] if patched_fixed_revs else None
            for rev in patched_fixed_revs[1:]:
                if (
                    highest_fixed
                    and compare_distro_revisions(package.ecosystem, rev, highest_fixed) > 0
                ):
                    highest_fixed = rev
            evidence = tuple(
                Evidence(
                    "osv_advisory",
                    f"{vid} patched in {package.name} {package.version}"
                    + (f" (fixed {highest_fixed})" if highest_fixed else ""),
                    OSV_QUERY_URL,
                )
                for vid in unique_ids
            )
            return BackportVerification(
                status=BackportStatus.PATCHED,
                package=package,
                source=OSV_QUERY_URL,
                detail=(
                    f"OSV.dev confirms {osv_eco} package {package.name} {package.version} "
                    f"includes vendor backports ({', '.join(unique_ids)})."
                ),
                fixed_revision=highest_fixed,
                advisories=unique_ids,
                evidence=evidence,
            )

        return BackportVerification(
            status=BackportStatus.UNVERIFIED,
            package=package,
            source=OSV_QUERY_URL,
            detail=(
                f"OSV.dev has no confirming vendor advisory for {osv_eco} package "
                f"{package.name} {package.version}."
            ),
            evidence=(
                Evidence(
                    "osv_advisory",
                    f"no matching vendor advisory for {osv_eco}:{package.name}",
                    OSV_QUERY_URL,
                ),
            ),
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        return BackportVerification(
            status=BackportStatus.UNVERIFIED,
            package=package,
            source=OSV_QUERY_URL,
            detail=f"OSV.dev lookup failed: {exc}",
            error=str(exc),
        )


def verify_backport(
    package_revision: str | None,
    *,
    cves: tuple[str, ...],
    distro_feed: DistroFeed | None = None,
    check_osv: bool = False,
    osv_timeout: float = 5.0,
    ecosystem_hint: str | None = None,
) -> BackportVerification | None:
    """Verify whether a distro package revision is backport-patched."""
    if not package_revision:
        return None
    package = parse_package_revision(package_revision, ecosystem_hint=ecosystem_hint)
    if package is None:
        return None
    if distro_feed is not None:
        feed_result = lookup_distro_feed(package, distro_feed, cves=cves)
        if feed_result is not None and feed_result.status is not BackportStatus.UNVERIFIED:
            return feed_result
        if not check_osv:
            return feed_result
    if check_osv:
        return query_osv_backport(package, cves=cves, timeout=osv_timeout)
    return None
