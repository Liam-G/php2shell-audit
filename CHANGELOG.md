# Changelog

## 0.2.0 - 2026-10-21

- Externalized CVE metadata and fixed-release version boundaries into a packaged
  JSON catalog (`src/php2shell_audit/data/advisories.json`) loaded via
  `importlib.resources`.
- Added `--advisory-file` on `local`, `remote`, `version`, and the new
  `php2shell-audit advisories` subcommand so operators can inspect or override
  PHP CVE advisory tables without modifying code.
- Added distribution backport verification (`src/php2shell_audit/backports.py`)
  with dpkg, RPM, and Alpine apk revision comparators:
  - Offline backport feed matching via `--distro-feed <json-file>`.
  - Opt-in online OSV.dev verification via `--check-osv` (disabled by default;
    never sends network traffic unless explicitly enabled).
  - Optional `--package-revision` flag on `version` for offline vendor-package
    assessment.
- Added defensive offline indicator hunting (`php2shell-audit hunt`) for log
  records and process lineage without printing raw log lines.
- Added composite GitHub Action (`action.yml`) with SARIF upload to GitHub Code
  Scanning and release automation (`.github/workflows/release.yml`) with PyPI
  Trusted Publishing and GitHub Releases.

## 0.1.0 - 2026-10-21

- Initial release of `php2shell-audit` for CVE-2026-109618 and CVE-2026-109619.
- Local PHP binary discovery, CLI runtime inspection, and OS package provenance.
- Conservative passive HTTP `HEAD` header fingerprinting with same-origin
  redirects and explicit authorization acknowledgement.
- Offline single-version assessment (`php2shell-audit version`).
- Reproducible text, JSON, and SARIF 2.1.0 output with zero runtime dependencies.
