# php2shell-audit

`php2shell-audit` is a non-destructive exposure scanner for the two critical
PHP-core vulnerabilities disclosed on 21 October 2026:

- CVE-2026-109618 — remote code execution through out-of-memory corruption;
- CVE-2026-109619 — remote code execution through stale global state.

It inventories local PHP runtimes, records package provenance and relevant
configuration, verifies vendor backports via offline feeds or opt-in OSV.dev
queries, or passively fingerprints authorized web targets. It produces
reproducible text, JSON, and SARIF 2.1.0 reports for operators and CI.

> [!CAUTION]
> Remote mode is only for systems you own or have explicit permission to test.
> It sends one ordinary `HEAD` request per target and never sends malformed
> multipart data, exhausts memory, crashes workers, or attempts code execution.

## Capabilities

- loads CVE metadata and fixed-release boundaries from a packaged JSON advisory
  catalog (`data/advisories.json`) with `--advisory-file` override support and
  an `advisories` inspection subcommand;
- discovers versioned and unversioned PHP binaries across `PATH` and common locations;
- executes a small read-only PHP expression to collect the exact runtime version, SAPI,
  loaded `php.ini`, and relevant temporary-mitigation settings;
- records Debian, Ubuntu, RPM, or Alpine package provenance when available;
- confirms vendor backports for the host's distribution release via offline
  `--distro-feed` matching (dpkg, RPM, and Alpine apk version comparators) and
  opt-in `--check-osv` verification against `https://api.osv.dev/v1/query`;
- compares PHP 8.2–8.5 against the official fixed-release boundaries;
- reports every PHP version older than 8.2 as affected and end-of-life, because the PHP
  advisories state no lower bound, while warning about possible vendor backports;
- keeps **affected version**, **patched**, **unknown**, and **operational error** distinct;
- passively reads `X-Powered-By` and `Server` headers with same-origin redirects only;
- scans target lists concurrently with bounded workers, timeout, and target-count limits;
- requires an explicit authorization acknowledgement before network traffic;
- hunts offline logs for upload-progress, multipart-session, OOM, worker-crash,
  heap-corruption, and use-after-free indicators without printing raw log lines;
- optionally snapshots process lineage for shells and network tools directly spawned
  by PHP-FPM, Apache, LiteSpeed, CGI, or FrankenPHP workers;
- supports a no-traffic dry run and offline single-version assessment;
- emits human-readable text, stable JSON, and GitHub-compatible SARIF 2.1.0;
- has no runtime dependencies beyond Python 3.10 or newer.

## Install

The package is not on PyPI. Install the wheel from the
[GitHub Release](https://github.com/Liam-G/php2shell-audit/releases):

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install https://github.com/Liam-G/php2shell-audit/releases/download/v0.2.1/php2shell_audit-0.2.1-py3-none-any.whl
php2shell-audit --version
```

or build it from the tag with
`python -m pip install git+https://github.com/Liam-G/php2shell-audit@v0.2.1`.
Each release lists the SHA-256 sums of its files in `SHA256SUMS`.

In a source checkout, use `python -m pip install .`, or run `./phpscanner.py`
without installing.

## Local inventory

Discover and inspect local PHP installations:

```bash
php2shell-audit local
```

Inspect explicit binaries and write JSON:

```bash
php2shell-audit local \
  --php-bin /usr/bin/php8.2 \
  --php-bin /opt/php/8.4/bin/php \
  --format json --output report.json
```

The configuration observations are not treated as fixes. PHP states that an
updated runtime is the only complete mitigation. After updating, restart or
redeploy every FPM, Apache, CGI, FrankenPHP, or LiteSpeed worker.

## Distribution backport verification

Distribution packages (Debian, Ubuntu, RHEL/RPM, Alpine) frequently backport
security patches without changing the upstream PHP version string. By default,
`php2shell-audit` never sends network traffic and lowers confidence to `medium`
when a distro package revision is detected.

To verify vendor backports offline using a local JSON feed:

```bash
php2shell-audit local --distro-feed ./distro-backports.json
```

Example offline feed (`distro-backports.json`), checked against the linked
vendor advisories on 30 December 2026:

```json
{
  "schema_version": "1.0",
  "entries": [
    {
      "ecosystem": "Debian:12",
      "package": "php8.2",
      "fixed_revision": "8.2.35-1~deb12u1",
      "cves": ["CVE-2026-109618", "CVE-2026-109619"],
      "advisory": "DLA-4848-1",
      "url": "https://security-tracker.debian.org/tracker/DLA-4848-1"
    },
    {
      "ecosystem": "Ubuntu:24.04",
      "package": "php8.3",
      "fixed_revision": "8.3.6-0ubuntu0.24.04.13",
      "cves": ["CVE-2026-109618", "CVE-2026-109619"],
      "advisory": "USN-8948-1",
      "url": "https://ubuntu.com/security/notices/USN-8948-1"
    },
    {
      "ecosystem": "Red Hat:9",
      "package": "php-cli",
      "fixed_revision": "0:8.0.30-8.el9_8.1",
      "cves": ["CVE-2026-109618", "CVE-2026-109619"],
      "advisory": "RHSA-2026:87151",
      "url": "https://access.redhat.com/errata/RHSA-2026:87151"
    }
  ]
}
```

Every entry needs these fields, and a feed with an incomplete entry is rejected:

- `ecosystem` names the distribution **and its release**: `Debian:12`,
  `Ubuntu:24.04`, `Alpine:v3.22`, `Red Hat:9` (all 9.x) or `Red Hat:9.4` (only
  9.4), `AlmaLinux:9`, `Rocky Linux:9`, `Fedora:43`, `Amazon Linux:2023`. The
  OSV.dev spellings, such as `Ubuntu:24.04:LTS`, work too;
- `package` is the binary package, or the source package it is built from;
- `fixed_revision` is the full package version from the vendor advisory;
- `cves` lists the CVEs that this revision fixes.

To opt in to online OSV.dev verification (`https://api.osv.dev/v1/query`, TLS
verified, bounded timeout and reply size) for detected distro packages:

```bash
php2shell-audit local --check-osv --osv-timeout 5
```

No OSV traffic is sent unless `--check-osv` is explicitly passed.

### What counts as patched

A package is upgraded to `PATCHED` with `HIGH` confidence only when the evidence
fits it exactly: an official build from the distribution, made for the release
the host runs, in the same package series, with the same upstream PHP version as
the fixed revision and at or above it, for every CVE in the catalog. It is
reported as `AFFECTED` with `HIGH` confidence when it is older than the vendor's
fix for its release. In every other case the backport stays *unverified* and the
upstream comparison stands, with `MEDIUM` confidence. In particular:

- Ondřej Surý's packages (`deb.sury.org`), Remi's packages and other rebuilds are
  separate vendors, so distribution fixes never clear them;
- RHEL maintains `el9_2`, `el9_4` and each module stream separately, so a fix for
  one never clears another;
- when the feed and OSV.dev disagree, the source that says *unpatched* wins;
- the release comes from `os-release`. If it is missing, or the host runs a
  derivative distribution, state it with `--distro-release Ubuntu:24.04`;
- Alpine package versions do not name their release, so it is trusted only when
  `/etc/apk/repositories` lists nothing but that release's `main` and `community`.
  Otherwise state it with `--distro-release`;
- OSV.dev has no Fedora or Amazon Linux advisories; use a feed for those.

## Advisory catalog

Inspect the bundled advisory catalog and fixed release branches:

```bash
php2shell-audit advisories
php2shell-audit advisories --format json
```

Supply an updated or custom PHP CVE advisory catalog without modifying code on
`local`, `remote`, `version`, or `advisories`:

```bash
php2shell-audit version 8.4.26 --advisory-file ./custom-advisories.json
php2shell-audit local --advisory-file ./custom-advisories.json
php2shell-audit advisories --advisory-file ./custom-advisories.json
```

## Authorized remote fingerprinting

Preview a target list without sending traffic:

```bash
php2shell-audit remote --target-file targets.txt --dry-run
```

Send one bounded `HEAD` request to each authorized target:

```bash
php2shell-audit remote \
  --target https://staging.example.test \
  --workers 4 --timeout 5 \
  --acknowledge-authorization I_HAVE_AUTHORIZATION
```

Generate SARIF for GitHub code scanning:

```bash
php2shell-audit remote \
  --target-file authorized-targets.txt \
  --format sarif --output php2shell.sarif \
  --acknowledge-authorization I_HAVE_AUTHORIZATION
```

Remote output is intentionally low-confidence. Headers may be absent, forged,
cached, or inserted by a proxy, and vendors can backport fixes without changing
the upstream-looking version. An `UNKNOWN` result is not a clean bill of health.

## Offline version checks

```bash
php2shell-audit version 8.4.26
php2shell-audit version 8.4.27 --format json
php2shell-audit version 8.3.6 \
  --package-revision "php8.3-cli 8.3.6-0ubuntu0.24.04.13" \
  --distro-release Ubuntu:24.04 \
  --distro-feed ./distro-backports.json
```

The package must be a build of the given PHP version. Without `--distro-release`
no vendor fix can be matched and the backport stays unverified.

## Incident hunting

Inspect explicit logs or bounded directories without sending network traffic:

```bash
php2shell-audit hunt \
  --log /var/log/php8.4-fpm.log \
  --log-dir /var/log/nginx \
  --processes \
  --format json --output php2shell-hunt.json
```

Compressed `.gz` logs are supported. The scanner caps the number of files and
bytes read, never emits raw log lines or process arguments, and records a
SHA-256 digest for every matching line. Findings are triage leads—not proof of
exploitation—and should be correlated with surrounding requests, worker logs,
container telemetry, and file changes. See
[docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md).

## GitHub Action

Use the composite action (`action.yml`) in CI workflows to audit local PHP
runtimes, pinned PHP versions, or log directories and upload SARIF results to
GitHub Code Scanning:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  php2shell:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: Liam-G/php2shell-audit@v0.2.1
        with:
          mode: local
          distro-feed: ./distro-backports.json
          upload-sarif: "true"
```

Supported modes are `local`, `version` (with `php-version`), and `hunt` (with
`logs`, `log-dirs`, and/or `processes`). Set `fail-on-affected: "false"` to
upload SARIF without failing the job on exit code `2`; a rejected input still
fails it.

## Fixed upstream releases

| Branch | First fixed release |
|---|---:|
| PHP 8.2 | 8.2.35 |
| PHP 8.3 | 8.3.36 |
| PHP 8.4 | 8.4.27 |
| PHP 8.5 | 8.5.12 |

The PHP advisories describe the affected versions as `< 8.2.35`, `< 8.3.36`,
`< 8.4.27` and `< 8.5.12`, with no lower bound. PHP 8.1 and older are
end-of-life upstream and have no fixed release, so they are reported as affected.
Some distribution or LTS vendors may ship backports, which must be confirmed
against that vendor's advisory.

## Exit codes

These are the codes of `jwt-audit` and `oidc-audit` too. `webauthn-audit` also uses
`2` for findings, but `3` for errors:

| Code | Meaning |
|---:|---|
| `0` | No affected version was detected and no operational error occurred. |
| `1` | Invalid input or an operational error prevented a complete check. |
| `2` | One or more affected versions were detected. |

`UNKNOWN` alone exits `0` because it is not a confirmed finding. Consumers
must still inspect the structured summary and should not interpret unknown as patched.

## Development

```bash
python -m pip install -e '.[dev]'
ruff check .
ruff format --check .
mypy src
pytest
python -m build
```

Tests use subprocess, filesystem, and HTTP fakes and never contact external targets.

## Evidence model and limitations

This is a version and provenance scanner, not an exploit verifier. Even a local
version comparison cannot prove exploitability because downstream vendors and
private builds may backport patches. Conversely, failure to observe a remote
PHP header proves nothing. See [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

Public exploit research was reviewed to improve defensive coverage, including
[ikow/php2shell-poc](https://github.com/ikow/php2shell-poc),
[eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC](https://github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC),
and [Zer061/CVE-2026-109618](https://github.com/Zer061/CVE-2026-109618).
Their payload builders and active triggers are deliberately not included.

Sources: [PHP security announcement](https://www.php.net/),
[CVE-2026-109618 advisory](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w),
and [CVE-2026-109619 advisory](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp).

## Webcracy Security Suite

Part of the Webcracy.ch open-source defensive security toolset:

- [jwt-audit](https://github.com/Liam-G/jwt-audit) — offline JWT/JWS/JWE and JWKS security auditor;
- [oidc-audit](https://github.com/Liam-G/oidc-audit) — OpenID Connect discovery and configuration auditor;
- [webauthn-audit](https://github.com/Liam-G/webauthn-audit) — offline-first WebAuthn and passkey ceremony auditor;
- [noirspect](https://github.com/Liam-G/noirspect) — defensive security inspection and reporting toolkit;
- [php2shell-audit](https://github.com/Liam-G/php2shell-audit) — non-destructive PHP2Shell exposure scanner and indicator hunter.

## Project

Created and maintained by [Liam Giannini](https://github.com/Liam-G) of
[Webcracy.ch](https://webcracy.ch). Licensed under the MIT License.
