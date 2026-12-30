import json

from php2shell_audit.advisory import assess_version, default_catalog
from php2shell_audit.models import PhpVersion, ScanReport
from php2shell_audit.reporting import render, render_advisories


def report() -> ScanReport:
    finding = assess_version(PhpVersion(8, 2, 34), target="php", source="test")
    return ScanReport(
        "version",
        (finding,),
        errors=("sample error",),
        notes=("sample note",),
        metadata={"source": "unit-test"},
    )


def test_json_has_stable_schema_and_cves() -> None:
    data = json.loads(render(report(), "json"))
    assert data["schema_version"] == "1.0"
    assert data["summary"]["affected"] == 1
    assert data["findings"][0]["cves"] == ["CVE-2026-109618", "CVE-2026-109619"]


def test_sarif_contains_result_and_rule() -> None:
    data = json.loads(render(report(), "sarif"))
    run = data["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["id"] == "PHP2SHELL-AFFECTED-VERSION"
    assert len(run["results"]) == 1


def test_text_contains_remediation_errors_notes_and_metadata() -> None:
    text = render(report(), "text")
    assert "[AFFECTED]" in text
    assert "fix:" in text
    assert "errors:" in text
    assert "notes:" in text
    assert "metadata:" in text


def test_render_advisories_text_and_json() -> None:
    catalog = default_catalog()
    text = render_advisories(catalog, "text")
    assert "CVE-2026-109618" in text
    assert "GHSA-w8hw-w9fx-j79w" in text
    assert "PHP 8.2: 8.2.35" in text
    assert "affected_range: < 8.2.35, < 8.3.36, < 8.4.27, < 8.5.12 (the advisories" in text

    data = json.loads(render_advisories(catalog, "json"))
    assert data["source"] == "bundled"
    assert data["fixed_releases"]["8.5"] == "8.5.12"
