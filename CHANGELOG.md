# Changelog

## 0.2.1 - 2026-12-30

First tagged release; 0.2.0 was never tagged or published. It corrects the vendor
backport check that 0.2.0 introduced, which could report vulnerable PHP packages
as `PATCHED` with high confidence. Results from `--distro-feed` obtained with 0.2.0
source checkouts should be checked again.

### Fixed

- `--distro-feed` compared revision numbers only. A fix for one release, vendor,
  RHEL minor release or module stream cleared packages of another, including builds
  by Ondřej Surý and Remi. `PATCHED` now needs an official build for the host's
  release, in the same series and with the same upstream version as the fix.
- A feed entry without `cves` was taken as a fix for every CVE. `cves` is now
  required.
- The feed example in the README cited advisories that are unrelated or do not
  exist (DSA-6001-1, RHSA-2026:9001) with invented revisions, and it cleared
  vulnerable hosts. It now holds three entries checked against the vendor advisories.
- `--check-osv` never confirmed anything: distribution records name their CVEs in
  `upstream`, which was not read, and replies over 2 MiB were rejected. It now
  queries the host's release, follows further pages, and accepts replies up to 16 MiB.
- When a feed said `PATCHED`, `--check-osv` was skipped. Both are now consulted, and
  the one that says unpatched wins.
- A package of another PHP version could clear the assessed version.
- A malformed HTTP reply aborted the whole scan, in `--check-osv` and in `remote`.
- `8.5.12~rc1` and `8.5.12_rc1` were treated as the fixed release.
- A custom catalog could give a branch a fixed version from another branch.
- The catalog claimed that the affected range starts at PHP 5.4.0. No advisory says
  so: they give `< fixed` and no lower bound. PHP 5.3 and older were reported as
  `UNKNOWN` with exit code 0 and are now `AFFECTED` with exit code 2.
- Invalid options and input files exited with 2, the code for an affected version.
  They now exit with 1, as documented.
- The GitHub Action read only the first line of `logs`, `log-dirs` and `php-bin`, took
  a boolean typo such as `"True"` for `false`, and did not upload a report written
  outside the workspace.
- The GitHub Action ended successfully with `fail-on-affected: "false"` when the
  scanner had rejected its input and written no report.

### Changed

- Feed entries need a release in `ecosystem` (`Debian:12`, not `Debian`) and a
  non-empty `cves` list. Feeds without them are rejected.
- `version` rejects a `--package-revision` that is not a build of the given PHP
  version, and needs `--distro-release` to confirm a backport.
- `min_affected_version` is optional in advisory catalogs and is `null` in the
  output of the bundled one.
- A tag no longer publishes to PyPI by itself. That is a separate job, enabled with
  the repository variable `PYPI_PUBLISH`, which can also be started later for an
  existing tag. Both upload only files built from the tag in the same run.
- RPM provenance includes the package vendor, for example
  `php-cli 0:8.0.30-8.el9_8.1 (Red Hat, Inc.)`.

### Added

- `--distro-release` on `local` and `version`, and `distro-release` in the GitHub
  Action, for hosts whose `os-release` does not name a supported release.
- `backport_verification.distro_release` in JSON and SARIF output.
- Releases include `SHA256SUMS` and are stopped when the tag is not the package
  version.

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
