# Methodology

## What the scanner establishes

Local mode executes the selected PHP interpreter and records `PHP_VERSION`,
`PHP_SAPI`, `PHP_BINARY`, the loaded configuration path, request-size limits,
input limits, session upload-progress settings, session serializer settings,
and settings mentioned in upstream temporary mitigation guidance. It then looks
up the owning OS package where the host package manager supports that operation.
These are CLI-SAPI values and are labeled accordingly; web SAPIs may override them.

Remote mode performs passive fingerprinting only. It sends a `HEAD` request,
follows redirects only on the same origin, and checks `X-Powered-By` and
`Server` for a complete PHP version. It does not infer a PHP version from a CMS,
framework, cookie, file extension, or error-page appearance.

## Classification

- `affected`: the observed version is below the upstream fixed release of its
  branch, or its branch is older than PHP 8.2. The PHP advisories state no lower
  bound, so old versions such as 5.3 are affected, not unknown;
- `patched`: the version is at or above the upstream fixed release in PHP
  8.2, 8.3, 8.4, or 8.5, or the package is a confirmed vendor backport;
- `unknown`: evidence is absent or outside the published stable-release table;
- `error`: input or an operational failure prevented assessment.

Confidence describes the evidence, not severity. Local upstream builds receive
high confidence. OS packages receive medium confidence when the upstream number
appears affected because a backport may exist. HTTP evidence is always low confidence.

## Vendor backports

A vendor fix revision is evidence only for the packages it was published for.
`patched` therefore needs all of the following, for every CVE in the catalog:

1. the installed package is an official build of the distribution. This is judged
   from the format of its revision and, for RPM, from the vendor tag. Debian and
   Alpine packages carry no vendor tag, so a private rebuild that imitates the
   official revision format cannot be told apart;
2. the advisory is for the release the host runs, from `os-release` or
   `--distro-release`;
3. the advisory names the installed package or its source package;
4. both revisions belong to the same series (for example `el9_4`, a module build,
   `~deb12uN`, or the same Ubuntu base revision) and carry the same upstream PHP
   version. A higher number in another series does not show that a patch is in it;
5. the installed revision is at or above the fixed one.

`unpatched` needs the same release and package, and a revision below the vendor's
fix. It wins over `patched` when sources disagree. Everything else is
`unverified`: the finding stays `affected` with medium confidence, and its detail
says which evidence is missing.

OSV.dev is queried by package and release, not by version, and the revisions are
compared locally. Withdrawn records, upstream commit ranges and records for other
releases are ignored. A failed or incomplete listing is never evidence.

## Deliberate exclusions

The scanner does not attempt to produce an out-of-memory condition, manipulate
session upload progress, arrange heap contents, crash a worker, disclose memory,
or execute code. Such behavior would be unsafe for an inventory tool and could
not reliably prove absence of the vulnerabilities.

Public PoCs show that build-specific assumptions can turn an attempted check
into a worker crash. For that reason the remote mode remains header-only. The
`hunt` mode instead consumes existing logs and a point-in-time process tree. It
hashes matching log lines rather than copying potentially sensitive request
bodies into reports. Its indicators are deliberately broad and require human
correlation; absence of an indicator does not prove that exploitation did not occur.
