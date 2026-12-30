import json
from pathlib import Path

import pytest

from php2shell_audit.advisory import (
    CVES,
    FIXED_RELEASES,
    assess_version,
    default_catalog,
    is_prerelease,
    load_advisory_catalog,
    needs_backport_check,
    parse_version,
)
from php2shell_audit.backports import BackportStatus, BackportVerification, PackageInfo
from php2shell_audit.models import Confidence, Evidence, PhpVersion, Status
from php2shell_audit.reporting import render_advisories


def test_parse_distribution_and_header_versions() -> None:
    assert parse_version("PHP 8.4.26 (cli)") == PhpVersion(8, 4, 26)
    assert parse_version("PHP/8.5.12") == PhpVersion(8, 5, 12)
    assert parse_version("8.2.34-1ubuntu2") == PhpVersion(8, 2, 34, "-1ubuntu2")
    assert parse_version("PHP 8.5.12RC1") == PhpVersion(8, 5, 12, "RC1")
    assert parse_version("not a version") is None


def test_bundled_catalog_loaded_from_package_data() -> None:
    catalog = default_catalog()
    assert catalog.source == "bundled"
    assert catalog.cves == CVES
    assert catalog.fixed_releases == FIXED_RELEASES
    data = catalog.as_dict()
    assert data["schema_version"] == "1.0"
    assert len(data["advisories"]) == 2
    assert data["fixed_releases"]["8.4"] == "8.4.27"


def test_load_custom_advisory_catalog(tmp_path: Path) -> None:
    custom = {
        "schema_version": "1.1",
        "updated": "2026-11-01",
        "advisories": [
            {
                "id": "CVE-2026-999999",
                "title": "Synthetic PHP vulnerability",
                "severity": "high",
                "cvss": 8.8,
                "url": "https://example.test/advisory",
            }
        ],
        "fixed_releases": {"8.4": "8.4.30", "8.5": "8.5.15"},
    }
    catalog_path = tmp_path / "custom-advisories.json"
    catalog_path.write_text(json.dumps(custom), encoding="utf-8")

    catalog = load_advisory_catalog(catalog_path)
    assert catalog.cves == ("CVE-2026-999999",)
    assert catalog.fixed_releases[(8, 4)] == PhpVersion(8, 4, 30)
    assert catalog.min_supported_branch == PhpVersion(8, 4, 0)
    assert "8.4.30" in catalog.remediation

    finding = assess_version(PhpVersion(8, 4, 29), target="php", source="test", catalog=catalog)
    assert finding.status is Status.AFFECTED
    assert finding.cves == ("CVE-2026-999999",)
    assert finding.metadata["advisory_source"] == str(catalog_path)

    patched = assess_version(PhpVersion(8, 4, 30), target="php", source="test", catalog=catalog)
    assert patched.status is Status.PATCHED


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"advisories": []},
        {"advisories": ["bad"], "fixed_releases": {"8.4": "8.4.27"}},
        {"advisories": [{"id": "", "title": "x"}], "fixed_releases": {"8.4": "8.4.27"}},
        {"advisories": [{"id": "CVE-1", "title": ""}], "fixed_releases": {"8.4": "8.4.27"}},
        {"advisories": [{"id": "CVE-1", "title": "x"}], "fixed_releases": {}},
        {"advisories": [{"id": "CVE-1", "title": "x"}], "fixed_releases": {"bad": "8.4.27"}},
        {"advisories": [{"id": "CVE-1", "title": "x"}], "fixed_releases": {"8.4": "nope"}},
        {
            "advisories": [{"id": "CVE-1", "title": "x"}],
            "fixed_releases": {"8.4": "8.4.27"},
            "min_affected_version": "bad",
        },
        {
            "advisories": [{"id": "CVE-1", "title": "x"}],
            "fixed_releases": {"8.4": "8.4.27"},
            "min_supported_branch": "bad",
        },
    ],
)
def test_invalid_custom_advisory_catalog_rejected(tmp_path: Path, payload: object) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError):
        load_advisory_catalog(path)


def test_missing_and_corrupt_advisory_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        load_advisory_catalog(tmp_path / "missing.json")
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="failed to load"):
        load_advisory_catalog(corrupt)


def test_prerelease_is_not_treated_as_fixed_release() -> None:
    candidate = PhpVersion(8, 5, 12, "RC1")
    assert is_prerelease(candidate)
    assert not is_prerelease(PhpVersion(8, 5, 12, "-1ubuntu1"))
    assert assess_version(candidate, target="x", source="test").status is Status.AFFECTED
    assert needs_backport_check(candidate)


def test_every_supported_branch_boundary() -> None:
    for branch, fixed in FIXED_RELEASES.items():
        prior = PhpVersion(*branch, fixed.patch - 1)
        assert assess_version(prior, target="x", source="test").status is Status.AFFECTED
        assert assess_version(fixed, target="x", source="test").status is Status.PATCHED
        assert needs_backport_check(prior)
        assert not needs_backport_check(fixed)


def test_old_ancient_future_and_vendor_package_classification() -> None:
    ancient = assess_version(PhpVersion(5, 3, 29), target="x", source="test")
    assert ancient.status is Status.AFFECTED
    assert "no lower bound" in ancient.detail
    assert needs_backport_check(PhpVersion(5, 3, 29))

    old = assess_version(PhpVersion(7, 4, 33), target="x", source="test")
    assert old.status is Status.AFFECTED
    assert needs_backport_check(PhpVersion(7, 4, 33))

    vendor = assess_version(
        PhpVersion(8, 2, 34), target="x", source="test", package_revision="php 8.2.34-9"
    )
    assert vendor.status is Status.AFFECTED
    assert vendor.confidence is Confidence.MEDIUM
    assert "backport" in vendor.detail

    future = assess_version(PhpVersion(8, 6, 0), target="x", source="test")
    assert future.status is Status.UNKNOWN
    assert not needs_backport_check(PhpVersion(8, 6, 0))


def test_catalog_may_state_a_lower_bound(tmp_path: Path) -> None:
    path = tmp_path / "catalog.json"
    raw = {
        "advisories": [{"id": "CVE-2026-0001", "title": "x"}],
        "fixed_releases": {"8.4": "8.4.27"},
        "min_affected_version": "8.0.0",
    }
    path.write_text(json.dumps(raw), encoding="utf-8")
    catalog = load_advisory_catalog(path)
    older = assess_version(PhpVersion(7, 4, 33), target="x", source="test", catalog=catalog)
    assert older.status is Status.UNKNOWN
    assert "not assessed" in older.detail
    assert not needs_backport_check(PhpVersion(7, 4, 33), catalog)
    assert "from 8.0.0" in render_advisories(catalog, "text")


def test_assess_version_with_backport_verifications() -> None:
    pkg = PackageInfo("Debian", "php8.2-cli", "8.2.26-1~deb12u2", "php8.2-cli 8.2.26-1~deb12u2")
    patched_bp = BackportVerification(
        status=BackportStatus.PATCHED,
        package=pkg,
        source="feed.json",
        detail="Vendor backport confirmed.",
        fixed_revision="8.2.26-1~deb12u2",
        advisories=("EXAMPLE-DEB",),
        evidence=(Evidence("distro_backport_feed", "Debian:php8.2-cli", "feed.json"),),
    )
    patched = assess_version(
        PhpVersion(8, 2, 26),
        target="/usr/bin/php8.2",
        source="test",
        package_revision=pkg.raw,
        backport=patched_bp,
    )
    assert patched.status is Status.PATCHED
    assert patched.confidence is Confidence.HIGH
    assert patched.fixed_version == "8.2.26-1~deb12u2"

    unpatched_bp = BackportVerification(
        status=BackportStatus.UNPATCHED,
        package=pkg,
        source="https://api.osv.dev/v1/query",
        detail="OSV confirms package is unpatched.",
        fixed_revision="8.2.26-1~deb12u3",
        advisories=("EXAMPLE-DEB",),
    )
    unpatched = assess_version(
        PhpVersion(8, 2, 26),
        target="/usr/bin/php8.2",
        source="test",
        package_revision=pkg.raw,
        backport=unpatched_bp,
    )
    assert unpatched.status is Status.AFFECTED
    assert unpatched.confidence is Confidence.HIGH
    assert "unpatched" in unpatched.detail.lower()

    unverified_bp = BackportVerification(
        status=BackportStatus.UNVERIFIED,
        package=pkg,
        source="https://api.osv.dev/v1/query",
        detail="No matching advisory found.",
    )
    unverified = assess_version(
        PhpVersion(8, 2, 26),
        target="/usr/bin/php8.2",
        source="test",
        package_revision=pkg.raw,
        backport=unverified_bp,
    )
    assert unverified.status is Status.AFFECTED
    assert unverified.confidence is Confidence.MEDIUM
    assert "No matching advisory found." in unverified.detail


def test_remote_evidence_is_low_confidence() -> None:
    result = assess_version(
        PhpVersion(8, 5, 11), target="https://example.test/", source="header", remote=True
    )
    assert result.status is Status.AFFECTED
    assert result.confidence is Confidence.LOW
