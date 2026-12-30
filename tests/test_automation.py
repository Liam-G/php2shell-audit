"""The release workflow and the composite action, run as the shell scripts they contain."""

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

from php2shell_audit import __version__

ROOT = Path(__file__).parents[1]
RELEASE = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")


def script(source: str, marker: str) -> str:
    """Return the only ``run: |`` block containing the marker."""
    blocks = re.findall(r"^( *)(?:- )?run: \|\n((?:\1 +.*\n|\n)+)", source, re.M)
    matches = [textwrap.dedent(body) for _, body in blocks if marker in body]
    assert len(matches) == 1
    return matches[0]


def job(name: str) -> str:
    jobs = re.split(r"^  (?=[\w-]+:\n)", RELEASE.split("\njobs:\n")[1], flags=re.M)
    return next(item for item in jobs if item.startswith(f"{name}:"))


def run(code: str, cwd: Path, stub: str = "", **env: str) -> subprocess.CompletedProcess[str]:
    """Run a workflow script the way GitHub does, with stub commands first on PATH."""
    stubs = cwd / "stubs"
    stubs.mkdir(exist_ok=True)
    for name in ("gh", "php2shell-audit") if stub else ():
        (stubs / name).write_text(f"#!/bin/bash\n{stub}\n", encoding="utf-8")
        (stubs / name).chmod(0o755)
    return subprocess.run(  # noqa: S603
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", code],
        cwd=cwd,
        env={"PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}"} | env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_release_stops_when_the_tag_is_not_the_package_version(tmp_path: Path) -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    check = script(job("build"), "pyproject.toml")
    assert run(check, tmp_path, TAG=f"v{__version__}").returncode == 0
    for tag in ("v9.9.9", __version__, f"v{__version__}.1", ""):
        assert run(check, tmp_path, TAG=tag).returncode != 0


def test_github_release_does_not_depend_on_pypi() -> None:
    release = job("github-release")
    assert "needs: build\n" in release
    assert "if: github.event_name == 'push'\n" in release
    assert "GH_REPO: ${{ github.repository }}" in release
    assert "SHA256SUMS" in release
    assert "pypi" not in release.split("\n\n")[0].lower()


def test_pypi_is_optional_and_gets_only_files_built_in_the_same_run() -> None:
    pypi = job("publish-pypi")
    assert "if: github.event_name == 'workflow_dispatch' || vars.PYPI_PUBLISH == 'true'\n" in pypi
    assert "needs: build\n" in pypi
    assert "actions/download-artifact@" in pypi
    assert "run:" not in pypi
    assert "ref: refs/tags/${{ inputs.tag || github.ref_name }}\n" in job("build")
    assert "workflow_dispatch:\n    inputs:\n      tag:\n" in RELEASE


def run_action(tmp_path: Path, stub: str, **inputs: str) -> tuple[str, str]:
    output = tmp_path / "output"
    env = dict.fromkeys(re.findall(r"^        (AUDIT_\w+): \$\{\{ inputs", ACTION, re.M), "")
    booleans = ("CHECK_OSV", "PROCESSES", "UPLOAD_SARIF", "FAIL_ON_AFFECTED")
    env |= {f"AUDIT_{name}": "false" for name in booleans}
    env |= {"AUDIT_SARIF_FILE": "report.sarif", "GITHUB_OUTPUT": str(output)} | inputs
    result = run(script(ACTION, "php2shell-audit "), tmp_path, stub, **env)
    assert result.returncode == 0, result.stderr
    return output.read_text(encoding="utf-8").strip(), result.stdout


def test_action_passes_the_distribution_release(tmp_path: Path) -> None:
    for mode, extra in (("local", {}), ("version", {"AUDIT_PHP_VERSION": "8.3.6"})):
        _, stdout = run_action(
            tmp_path,
            'printf "%s|" "$@"',
            AUDIT_MODE=mode,
            AUDIT_DISTRO_RELEASE="Red Hat:9.8",
            **extra,
        )
        assert "|--distro-release|Red Hat:9.8|" in stdout


def test_action_reports_a_configuration_error_as_an_error(tmp_path: Path) -> None:
    """argparse exits 2 like an affected finding, which fail-on-affected may ignore."""
    (tmp_path / "report.sarif").write_text("from an earlier step", encoding="utf-8")
    assert run_action(tmp_path, "exit 2", AUDIT_MODE="local")[0] == "exit-code=1"
    affected = "echo '{}' > report.sarif; exit 2"
    outputs = run_action(tmp_path, affected, AUDIT_MODE="local")[0].splitlines()
    assert outputs[-2:] == ["exit-code=2", "report-written=true"]


def test_action_reads_every_line_of_a_list(tmp_path: Path) -> None:
    logs = "one.log two.log\nthree.log\n"
    _, stdout = run_action(
        tmp_path, 'printf "%s|" "$@"', AUDIT_MODE="hunt", AUDIT_LOGS=logs, AUDIT_LOG_DIRS="a\nb"
    )
    assert "|--log|one.log|--log|two.log|--log|three.log|--log-dir|a|--log-dir|b|" in stdout


@pytest.mark.parametrize(
    "name",
    ["AUDIT_CHECK_OSV", "AUDIT_PROCESSES", "AUDIT_UPLOAD_SARIF", "AUDIT_FAIL_ON_AFFECTED"],
)
def test_action_rejects_boolean_typos(tmp_path: Path, name: str) -> None:
    with pytest.raises(AssertionError):
        run_action(tmp_path, "exit 0", AUDIT_MODE="local", **{name: "True"})


def test_readme_installs_from_github_and_not_from_pypi() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert not re.search(r"pip install (?:-U |--upgrade )?php2shell-audit", readme)
    assert f"releases/download/v{__version__}/php2shell_audit-{__version__}-py3-none" in readme
    assert f"Liam-G/php2shell-audit@v{__version__}" in readme
    assert set(re.findall(r"@v(\d+\.\d+\.\d+)", readme)) == {__version__}
