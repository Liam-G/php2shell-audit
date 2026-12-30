"""Input files that the JSON parser refuses with something other than a decode error."""

from pathlib import Path

import pytest

from php2shell_audit import cli


@pytest.mark.parametrize("content", ["[" * 200_000, '{"entries": [' + "1" * 6000 + "]}"])
@pytest.mark.parametrize("option", ["--distro-feed", "--advisory-file"])
def test_hostile_json_is_a_configuration_error(
    option: str, content: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "input.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SystemExit) as stopped:
        raise SystemExit(cli.main(["version", "8.3.6", option, str(path)]))
    assert stopped.value.code not in (0, None)
    assert "failed to load" in capsys.readouterr().err
