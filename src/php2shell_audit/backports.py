"""Distribution backport verification (offline feeds and optional OSV.dev lookup).

PATCHED is only ever returned on positive evidence: an official build of the package, made for
the release the host runs, carrying the same upstream version as the vendor's fixed revision and
at or above it, for every CVE in the catalog. Anything less is UNVERIFIED.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any

from . import __version__
from .models import Evidence

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
# Unfiltered replies for one PHP package reach about 3 MiB for Ubuntu.
MAX_OSV_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_OSV_PAGES = 10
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
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")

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


# Red Hat rebuilds share version numbers, so the vendor tag of the installed RPM is compared too.
_RPM_VENDORS: dict[str, str] = {
    "Red Hat": "red hat",
    "AlmaLinux": "almalinux",
    "Rocky Linux": "rocky",
    "Fedora": "fedora project",
    "Amazon Linux": "amazon linux",
}
_RHEL_FAMILY = frozenset({"Red Hat", "AlmaLinux", "Rocky Linux"})
_OS_RELEASE_IDS: dict[str, str] = {
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "alpine": "Alpine",
    "rhel": "Red Hat",
    "almalinux": "AlmaLinux",
    "rocky": "Rocky Linux",
    "fedora": "Fedora",
    "amzn": "Amazon Linux",
}
# How each supported distribution writes its release inside an ecosystem qualifier.
_RELEASE_PATTERNS: dict[str, re.Pattern[str]] = {
    "Debian": re.compile(r"^(\d+)(?:\.\d+)?$"),
    "Ubuntu": re.compile(r"(?:^|:)(\d{2}\.\d{2})(?:$|[:.])"),
    "Alpine": re.compile(r"^v?(\d+\.\d+)(?:\.\d+)?$"),
    "Red Hat": re.compile(r"(?:^|:)(\d+(?:\.\d+)?)(?:$|:)"),
    "AlmaLinux": re.compile(r"^(\d+(?:\.\d+)?)$"),
    "Rocky Linux": re.compile(r"^(\d+(?:\.\d+)?)$"),
    "Fedora": re.compile(r"^(\d+)$"),
    "Amazon Linux": re.compile(r"^(\d+)(?:\.\d+)*$"),
}
DISTRO_RELEASE_EXAMPLES = (
    "Debian:12, Ubuntu:24.04, Alpine:v3.22, Red Hat:9.8, AlmaLinux:9, Rocky Linux:9, "
    "Fedora:43, Amazon Linux:2023"
)

# Shapes of official revisions. Third-party builds (Sury, Remi, PPAs) do not fit them.
_DEBIAN_REVISION = re.compile(
    r"\d+(?:\.\d+)*(?P<tag>[+~]deb(?P<release>\d+))?(?(tag)u\d+)(?:\+b\d+)?"
)
_UBUNTU_REVISION = re.compile(r"(?P<base>\d+ubuntu\d+(?:\.\d+)*)(?P<esm>\+esm\d+)?")
_UBUNTU_RELEASE = re.compile(r"ubuntu\d+\.(\d{2}\.\d{2})(?:\.|$)")
_ALPINE_VERSION = re.compile(r"\d+(?:\.\d+)*[a-z]?(?:_[a-z]+\d*)*-r\d+")
_RHEL_RELEASE = re.compile(
    r"\d+(?:\.\d+)*\."
    r"(?:el(?P<major>\d+)(?:_(?P<minor>\d+))?"
    r"|module[+_]el(?P<mod_major>\d+)\.(?P<mod_minor>\d+)\.\d+\+\d+\+[0-9a-f]+)"
    r"(?:\.\d+)*(?:\.(?P<rebuild>alma|rocky)(?:\.\d+)*)?"
)
_FEDORA_RELEASE = re.compile(r"\d+(?:\.\d+)*\.fc(?P<release>\d+)(?:\.\d+)*")
_AMAZON_RELEASE = re.compile(r"\d+(?:\.\d+)*\.amzn(?P<release>\d+)(?:\.\d+)*")


class BackportStatus(str, Enum):
    PATCHED = "patched"
    UNPATCHED = "unpatched"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class DistroRelease:
    """A distribution and the release it is at, e.g. Ubuntu 24.04 or Red Hat 9.8."""

    ecosystem: str
    release: str

    def __str__(self) -> str:
        return f"{self.ecosystem}:{self.release}"


@dataclass(frozen=True)
class PackageInfo:
    ecosystem: str
    name: str
    version: str
    raw: str
    vendor: str | None = None


@dataclass(frozen=True)
class DistroBackportEntry:
    """A vendor statement; ``fixed_revision`` is None when no fix has been published."""

    distro: DistroRelease
    package: str
    fixed_revision: str | None
    cves: tuple[str, ...]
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
    release: DistroRelease | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "source": self.source,
            "detail": self.detail,
            "distro_release": str(self.release) if self.release else None,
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
    if base in {"amazon linux", "amazon", "amzn"}:
        return "Amazon Linux"
    if base == "rpm":
        return "RPM"
    return cleaned


def parse_distro_release(value: str) -> DistroRelease | None:
    """Parse a release-qualified ecosystem such as ``Ubuntu:24.04:LTS`` or ``Debian:12``."""
    ecosystem = normalize_ecosystem(value)
    pattern = _RELEASE_PATTERNS.get(ecosystem)
    if pattern is None or ":" not in value:
        return None
    match = pattern.search(value.split(":", 1)[1].strip())
    return DistroRelease(ecosystem, match.group(1)) if match else None


def release_from_os_release(info: Mapping[str, str]) -> DistroRelease | None:
    """Map os-release fields to a release. Derivatives are not the distribution they derive from."""
    ecosystem = _OS_RELEASE_IDS.get(info.get("ID", "").lower())
    if ecosystem is None:
        return None
    return parse_distro_release(f"{ecosystem}:{info.get('VERSION_ID', '')}")


def release_applies(advisory: DistroRelease, host: DistroRelease) -> bool:
    """Return True if an advisory for one release is a statement about the host's release."""
    if advisory.ecosystem != host.ecosystem:
        return False
    if advisory.release == host.release:
        return True
    # "Red Hat 9" advisories cover every 9.x host; a 9.4 advisory covers only 9.4.
    return (
        advisory.ecosystem in _RHEL_FAMILY
        and "." not in advisory.release
        and host.release.split(".")[0] == advisory.release
    )


def infer_ecosystem(version: str, *, hint: str | None = None) -> str:
    """Infer packaging ecosystem from a package version string and optional hint."""
    if hint:
        normalized = normalize_ecosystem(hint)
        if normalized == "Debian" and "ubuntu" in version.lower():
            return "Ubuntu"
        if normalized == "RPM":
            lowered = version.lower()
            if re.search(r"[._+]el\d", lowered) or ".rhel" in lowered:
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
        if re.search(r"[._+]el\d", lowered) or ".rhel" in lowered:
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
        vendor_match = re.search(r"\s\((?P<vendor>.*)\)$", text)
        vendor = vendor_match.group("vendor") if vendor_match else None
        return PackageInfo(ecosystem=ecosystem, name=name, version=version, raw=text, vendor=vendor)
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
    except (OSError, ValueError, RecursionError) as exc:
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
        distro = parse_distro_release(ecosystem)
        if distro is None:
            raise ValueError(
                f"distro feed entry #{index} 'ecosystem' {ecosystem!r} must name a supported "
                f"distribution and its release (e.g. {DISTRO_RELEASE_EXAMPLES})"
            )
        if _upstream_version(fixed_revision) is None:
            raise ValueError(
                f"distro feed entry #{index} 'fixed_revision' {fixed_revision!r} is not a PHP "
                "package revision"
            )
        raw_cves = item.get("cves")
        if (
            not isinstance(raw_cves, list)
            or not raw_cves
            or not all(isinstance(c, str) and _CVE_ID.fullmatch(c) for c in raw_cves)
        ):
            raise ValueError(
                f"distro feed entry #{index} 'cves' must list the CVE IDs the revision fixes"
            )
        advisory = item.get("advisory")
        url = item.get("url")
        entries.append(
            DistroBackportEntry(
                distro=distro,
                package=package.strip(),
                fixed_revision=fixed_revision.strip(),
                cves=tuple(raw_cves),
                advisory=advisory if isinstance(advisory, str) and advisory else None,
                url=url if isinstance(url, str) and url else None,
            )
        )
    return DistroFeed(entries=tuple(entries), source=str(path))


def _package_names(name: str) -> tuple[str, ...]:
    """Return the binary package name and the source package it is built from."""
    for suffix in ("-cli", "-fpm", "-cgi", "-common", "-apache2", "-embed"):
        if name.endswith(suffix) and name != suffix:
            return name, name[: -len(suffix)]
    return (name,)


def _upstream_version(version: str) -> str | None:
    """Return the upstream part of a package version, without epoch and distro revision."""
    rest = _split_epoch(version.strip())[1]
    upstream = rest.rsplit("-", 1)[0] if "-" in rest else rest
    return upstream if re.match(r"\d+\.\d+\.\d+", upstream) else None


def upstream_release(version: str) -> tuple[int, int, int] | None:
    """Return the numeric PHP release a package revision is based on."""
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", _upstream_version(version) or "")
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _rhel_minor(version: str) -> str | None:
    match = _RHEL_RELEASE.fullmatch(version.rsplit("-", 1)[-1])
    return (match["minor"] or match["mod_minor"]) if match else None


def build_lineage(version: str, distro: DistroRelease) -> str | None:
    """Identify the vendor build series of a revision, or None if it is not an official build.

    Within one series a higher revision contains the changes of a lower one. Across series, such
    as el9_4 and el9_2, or a Debian revision and a PPA rebuild of it, it says nothing.
    """
    revision = version.rsplit("-", 1)[-1] if "-" in version else ""
    if distro.ecosystem == "Debian":
        match = _DEBIAN_REVISION.fullmatch(revision)
        if match is None or match["release"] not in (None, distro.release):
            return None
        return f"debian{match['tag'] or ''}"
    if distro.ecosystem == "Ubuntu":
        match = _UBUNTU_REVISION.fullmatch(revision)
        if match is None:
            return None
        named = _UBUNTU_RELEASE.search(match["base"])
        if named and named[1] != distro.release:
            return None
        prefix, _, digits = match["base"].partition("ubuntu")
        series = digits.rsplit(".", 1)[0]
        return f"{prefix}ubuntu{series}{'+esm' if match['esm'] else ''}"
    if distro.ecosystem == "Alpine":
        return "alpine" if _ALPINE_VERSION.fullmatch(version) else None
    if distro.ecosystem in _RHEL_FAMILY:
        match = _RHEL_RELEASE.fullmatch(revision)
        if match is None or (match["major"] or match["mod_major"]) != distro.release.split(".")[0]:
            return None
        rebuilder = {"AlmaLinux": "alma", "Rocky Linux": "rocky"}.get(distro.ecosystem)
        if match["rebuild"] not in (None, rebuilder):
            return None
        return f"{'module' if match['mod_major'] else 'base'}.{_rhel_minor(version) or ''}"
    pattern = {"Fedora": _FEDORA_RELEASE, "Amazon Linux": _AMAZON_RELEASE}.get(distro.ecosystem)
    match = pattern.fullmatch(revision) if pattern else None
    return distro.release if match and match["release"] == distro.release else None


def _refusal(package: PackageInfo, release: DistroRelease | None) -> str | None:
    """Explain why vendor fix revisions say nothing about this package, if that is the case."""
    if release is None:
        return (
            "The distribution release is unknown, so no vendor fix can be matched; "
            f"state it with --distro-release (e.g. {DISTRO_RELEASE_EXAMPLES})."
        )
    label = f"{package.name} {package.version}"
    lowered = package.version.lower()
    if "sury" in lowered or "+0~" in lowered:
        return f"{label} is a Sury build, not a {release} package; {release} fixes do not apply."
    if "remi" in lowered or "remi" in (package.vendor or "").lower():
        return f"{label} is a Remi build, not a {release} package; {release} fixes do not apply."
    vendor = _RPM_VENDORS.get(release.ecosystem)
    if vendor and package.vendor is not None and not package.vendor.lower().startswith(vendor):
        return f"{label} was built by {package.vendor!r}, not by the vendor of {release}."
    if build_lineage(package.version, release) is None:
        return f"{label} is not recognised as an official {release} build."
    return None


def _entry_status(
    package: PackageInfo, entry: DistroBackportEntry, release: DistroRelease
) -> BackportStatus:
    """Judge one vendor statement that already matches the package, release and a CVE."""
    if entry.fixed_revision is None:
        return BackportStatus.UNPATCHED
    installed, fixed = upstream_release(package.version), upstream_release(entry.fixed_revision)
    if installed is None or fixed is None or installed[:2] != fixed[:2]:
        return BackportStatus.UNVERIFIED  # another PHP branch, e.g. a different module stream
    lineage = build_lineage(package.version, release)
    same_lineage = lineage == build_lineage(entry.fixed_revision, release)
    if release.ecosystem in _RHEL_FAMILY and not same_lineage:
        minors = _rhel_minor(package.version), _rhel_minor(entry.fixed_revision)
        if None not in minors and minors[0] != minors[1]:
            return BackportStatus.UNVERIFIED  # el9_4 and el9_2 are maintained separately
    if compare_distro_revisions(release.ecosystem, package.version, entry.fixed_revision) < 0:
        return BackportStatus.UNPATCHED
    same_upstream = _upstream_version(package.version) == _upstream_version(entry.fixed_revision)
    same_epoch = _split_epoch(package.version)[0] == _split_epoch(entry.fixed_revision)[0]
    if lineage is not None and same_lineage and same_upstream and same_epoch:
        return BackportStatus.PATCHED
    return BackportStatus.UNVERIFIED


def _highest_revision(ecosystem: str, entries: Iterable[DistroBackportEntry]) -> str | None:
    highest: str | None = None
    for entry in entries:
        revision = entry.fixed_revision
        if revision and (
            highest is None or compare_distro_revisions(ecosystem, revision, highest) > 0
        ):
            highest = revision
    return highest


def evaluate_entries(
    package: PackageInfo,
    entries: Iterable[DistroBackportEntry],
    *,
    cves: tuple[str, ...],
    release: DistroRelease | None,
    source: str,
    evidence_kind: str,
) -> BackportVerification:
    """Decide what vendor statements prove about an installed package."""
    refusal = _refusal(package, release)
    if refusal is not None or release is None:
        return BackportVerification(
            BackportStatus.UNVERIFIED, package, source, refusal or "", release=release
        )
    package = replace(package, ecosystem=release.ecosystem)
    targets = set(cves)
    names = _package_names(package.name)
    judged = [
        (entry, _entry_status(package, entry, release))
        for entry in entries
        if entry.package in names
        and targets.intersection(entry.cves)
        and release_applies(entry.distro, release)
    ]
    patched = [entry for entry, status in judged if status is BackportStatus.PATCHED]
    unpatched = [entry for entry, status in judged if status is BackportStatus.UNPATCHED]
    missing = sorted(targets - {cve for entry in patched for cve in entry.cves})

    if unpatched:
        status, decisive = BackportStatus.UNPATCHED, unpatched
    elif targets and not missing:
        status, decisive = BackportStatus.PATCHED, patched
    else:
        status, decisive = BackportStatus.UNVERIFIED, patched
    fixed_revision = _highest_revision(release.ecosystem, decisive)
    label = f"{release} package {package.name} {package.version}"
    if status is BackportStatus.UNPATCHED:
        detail = (
            f"Installed {label} is older than the vendor fixed revision {fixed_revision}."
            if fixed_revision
            else f"The vendor lists {label} as affected and has published no fix."
        )
    elif status is BackportStatus.PATCHED:
        detail = f"Installed {label} includes the vendor backport (fixed in {fixed_revision})."
    else:
        detail = (
            f"{source} does not show that {label} contains the vendor fixes for "
            f"{', '.join(missing)}."
        )
    symbol = "<" if status is BackportStatus.UNPATCHED else ">="
    return BackportVerification(
        status=status,
        package=package,
        source=source,
        detail=detail,
        fixed_revision=fixed_revision,
        advisories=tuple(dict.fromkeys(entry.advisory for entry in decisive if entry.advisory)),
        evidence=tuple(
            Evidence(
                evidence_kind,
                f"{entry.distro}:{entry.package} {package.version} {symbol} "
                f"{entry.fixed_revision or 'unfixed'}"
                + (f" ({entry.advisory})" if entry.advisory else ""),
                entry.url or source,
            )
            for entry in decisive
        ),
        release=release,
    )


def lookup_distro_feed(
    package: PackageInfo,
    feed: DistroFeed,
    *,
    cves: tuple[str, ...],
    release: DistroRelease | None,
) -> BackportVerification:
    """Judge an installed package against an offline distro backport feed."""
    return evaluate_entries(
        package,
        feed.entries,
        cves=cves,
        release=release,
        source=feed.source,
        evidence_kind="distro_backport_feed",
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
            raise ValueError(
                f"OSV response exceeded {MAX_OSV_RESPONSE_BYTES // (1024 * 1024)} MiB limit"
            )
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("OSV response was not a JSON object")
        return parsed


def osv_ecosystems(release: DistroRelease) -> tuple[str, ...]:
    """Return the release-qualified OSV ecosystems that describe a host release."""
    major, _, minor = release.release.partition(".")
    if release.ecosystem == "Debian":
        return (f"Debian:{release.release}",)
    if release.ecosystem == "Ubuntu":
        lts = ":LTS" if int(major) % 2 == 0 and minor == "04" else ""
        return tuple(f"{base}:{release.release}{lts}" for base in ("Ubuntu", "Ubuntu:Pro"))
    if release.ecosystem == "Alpine":
        return (f"Alpine:v{release.release}",)
    if release.ecosystem in {"AlmaLinux", "Rocky Linux"}:
        return (f"{release.ecosystem}:{major}",)
    if release.ecosystem == "Red Hat":
        if int(major) >= 10:
            return (
                f"Red Hat:enterprise_linux:{release.release}",
                f"Red Hat:enterprise_linux_eus:{release.release}",
            )
        products = ("rhel_eus", "rhel_eus_long_life", "rhel_e4s", "rhel_aus", "rhel_tus")
        extended = tuple(f"Red Hat:{p}:{release.release}::appstream" for p in products)
        return (f"Red Hat:enterprise_linux:{major}::appstream", *(extended if minor else ()))
    return ()


def _query_osv(ecosystem: str, name: str, *, timeout: float) -> list[Any]:
    """Return every record OSV lists for a package, or raise if the listing is incomplete."""
    payload: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
    records: list[Any] = []
    for _ in range(MAX_OSV_PAGES):
        reply = _osv_post(payload, timeout=timeout)
        vulns = reply.get("vulns", [])
        if not isinstance(vulns, list):
            raise ValueError("OSV response 'vulns' was not a list")
        records.extend(vulns)
        token = reply.get("next_page_token")
        if not token:
            return records
        payload = {**payload, "page_token": token}
    raise ValueError(f"OSV listing for {ecosystem} {name} exceeded {MAX_OSV_PAGES} pages")


def _vuln_cves(vuln: dict[str, Any]) -> set[str]:
    """Return the CVEs a record is about. Distribution records name them in ``upstream``."""
    found = {vuln.get("id")}
    for key in ("aliases", "upstream"):
        values = vuln.get(key)
        if isinstance(values, list):
            found.update(value for value in values if isinstance(value, str))
    return {value for value in found if isinstance(value, str)}


def _osv_fixes(item: dict[str, Any], ecosystem: str, version: str) -> list[str | None]:
    """Return the revisions that fix one affected package; None says it is affected as installed."""
    ranges, versions = item.get("ranges"), item.get("versions")
    fixes: list[str | None] = []
    if isinstance(versions, list) and version in versions and not ranges:
        fixes.append(None)
    for item_range in ranges if isinstance(ranges, list) else ():
        # GIT ranges hold upstream commits, which say nothing about a package.
        if not isinstance(item_range, dict) or item_range.get("type") != "ECOSYSTEM":
            continue
        events: dict[str, list[str]] = {}
        for event in item_range.get("events") or ():
            for kind, value in event.items() if isinstance(event, dict) else ():
                events.setdefault(kind, []).append(str(value))
        if any(
            start != "0" and compare_distro_revisions(ecosystem, version, start) < 0
            for start in events.get("introduced", ())
        ):
            continue
        last = events.get("last_affected", [])
        if any(compare_distro_revisions(ecosystem, version, value) <= 0 for value in last):
            fixes.append(None)
        if not last:
            fixes.extend(events.get("fixed") or [None])
    return fixes


def _osv_entries(
    records: Iterable[Any], package: PackageInfo, *, cves: tuple[str, ...]
) -> list[DistroBackportEntry]:
    """Convert OSV records to vendor statements, dropping whatever cannot be one."""
    entries: list[DistroBackportEntry] = []
    for vuln in records:
        if not isinstance(vuln, dict) or vuln.get("withdrawn"):
            continue
        hits = tuple(sorted(_vuln_cves(vuln).intersection(cves)))
        affected = vuln.get("affected")
        if not hits or not isinstance(affected, list):
            continue
        for item in affected:
            target = item.get("package") if isinstance(item, dict) else None
            if not isinstance(target, dict):
                continue
            distro = parse_distro_release(str(target.get("ecosystem", "")))
            if distro is None:
                continue
            entries.extend(
                DistroBackportEntry(
                    distro=distro,
                    package=str(target.get("name", "")),
                    fixed_revision=fixed,
                    cves=hits,
                    advisory=str(vuln.get("id") or "OSV record"),
                )
                for fixed in _osv_fixes(item, distro.ecosystem, package.version)
            )
    return entries


def query_osv_backport(
    package: PackageInfo,
    *,
    cves: tuple[str, ...],
    release: DistroRelease | None,
    timeout: float = 5.0,
) -> BackportVerification:
    """Opt-in OSV.dev lookup for the host's release. Sends nothing if it could prove nothing."""
    refusal = _refusal(package, release)
    ecosystems = osv_ecosystems(release) if release else ()
    if refusal is None and not ecosystems:
        refusal = f"OSV.dev publishes no advisories for {release}."
    if refusal is not None or release is None:
        return BackportVerification(
            BackportStatus.UNVERIFIED, package, OSV_QUERY_URL, refusal or "", release=release
        )
    names = _package_names(package.name)
    # RPM advisories list binary packages; the others list source packages.
    name = names[0] if release.ecosystem in _RPM_VENDORS else names[-1]
    try:
        records = [
            record
            for ecosystem in ecosystems
            for record in _query_osv(ecosystem, name, timeout=timeout)
        ]
    except (http.client.HTTPException, OSError, ValueError, RecursionError) as exc:
        return BackportVerification(
            status=BackportStatus.UNVERIFIED,
            package=package,
            source=OSV_QUERY_URL,
            detail=f"OSV.dev lookup failed: {exc}",
            error=str(exc) or type(exc).__name__,
            release=release,
        )
    return evaluate_entries(
        package,
        _osv_entries(records, package, cves=cves),
        cves=cves,
        release=release,
        source=OSV_QUERY_URL,
        evidence_kind="osv_advisory",
    )


def verify_backport(
    package_revision: str | None,
    *,
    cves: tuple[str, ...],
    release: DistroRelease | None = None,
    distro_feed: DistroFeed | None = None,
    check_osv: bool = False,
    osv_timeout: float = 5.0,
    ecosystem_hint: str | None = None,
    php_release: tuple[int, int, int] | None = None,
) -> BackportVerification | None:
    """Verify whether a distro package revision is backport-patched.

    Every requested source is consulted, and one that shows the package unpatched wins.
    """
    if not package_revision or (distro_feed is None and not check_osv):
        return None
    package = parse_package_revision(package_revision, ecosystem_hint=ecosystem_hint)
    source = distro_feed.source if distro_feed is not None else OSV_QUERY_URL
    problem = None
    if package is None:
        problem = f"The package revision {package_revision!r} was not recognised."
    elif php_release is not None and upstream_release(package.version) != php_release:
        problem = (
            f"The owning package {package.name} {package.version} is not the PHP "
            f"{'.'.join(map(str, php_release))} that the binary reports."
        )
    if package is None or problem is not None:
        return BackportVerification(
            BackportStatus.UNVERIFIED, package, source, problem or "", release=release
        )
    results: list[BackportVerification] = []
    if distro_feed is not None:
        results.append(lookup_distro_feed(package, distro_feed, cves=cves, release=release))
    if check_osv:
        results.append(query_osv_backport(package, cves=cves, release=release, timeout=osv_timeout))
    for status in (BackportStatus.UNPATCHED, BackportStatus.PATCHED):
        for result in results:
            if result.status is status:
                return result
    details = " ".join(dict.fromkeys(result.detail for result in results))
    return replace(results[-1], detail=details)
