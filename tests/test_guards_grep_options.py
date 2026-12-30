"""How grep's options are read: unusual letters, and variables that change the reading."""

import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from gptme.guards import _secret_reach
from gptme.guards.secret_path import detect, reads_secret
from gptme.tools.shell import ShellSession
from gptme.tools.shell_validation import is_allowlisted

SECRET = "zq7VALUE"
# Each prints the secret with GNU grep.
PRINTS = [
    "grep -X grep -r . nd",
    "grep -rX grep . nd",
    "POSIXLY_CORRECT=1 grep -r . -l nd",
    "POSIXLY_CORRECT=1 grep -r . nd -q",
    "env POSIXLY_CORRECT=1 grep -r . nd -c",
    "POSIXLY_CORRECT= grep -r = --include=*.txt nd",
    "export POSIXLY_CORRECT=1; grep -r . -l nd",
    'export POSIXLY_"CORRECT"=1; grep -r . -l nd',
    "set -a; set -o posix; grep -r . -l nd",
    "POSIXLY_CORRECT=1 bash -c 'grep -r . -l nd'",
]
# grep 3.6 and later ignore the variable.
REFUSED = [
    "GREP_OPTIONS=--include=*.env grep -r = --include=*.txt nd",
    "export GREP_OPTIONS=--include=*.env; grep -r = --include=*.txt nd",
    "env GREP_OPTIONS=-r grep = nd",
]
HARMLESS = [
    "grep -r . -l nd",
    "grep -r = --include=*.txt nd",
    "grep -r = nd --include=*.txt",
    "grep -rnE 'a|b' . --include=*.py",
    "grep -r GREP_OPTIONS . --include=*.txt",
    "grep -rl POSIXLY_CORRECT .",
    "grep -r -m1 --include=*.txt = nd",
    "grep -rnIHo --include=*.txt = nd",
    "rg = -g '*.txt' nd",
]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    (tmp_path / "nd").mkdir()
    (tmp_path / "nd" / ".env").write_text(f"K={SECRET}\n", encoding="utf-8")
    (tmp_path / "nd" / "a.txt").write_text("k = 1\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def shell(folder: Path) -> Iterator[ShellSession]:
    session = ShellSession(cwd=str(folder))
    yield session
    session.close()


@pytest.mark.parametrize("command", PRINTS + REFUSED)
def test_is_refused(folder: Path, command: str) -> None:
    assert reads_secret(command, folder)
    assert detect(command, folder)
    assert not is_allowlisted(command, cwd=folder)


@pytest.mark.parametrize("command", HARMLESS)
def test_is_not_refused(folder: Path, command: str) -> None:
    assert not reads_secret(command, folder)
    assert not detect(command, folder)


@pytest.mark.parametrize(
    ("command", "prints"),
    [(c, True) for c in PRINTS]
    + [(c, False) for c in HARMLESS if c.startswith("grep")],
)
def test_the_lists_are_true(folder: Path, command: str, prints: bool) -> None:
    version = subprocess.run(
        ["grep", "--version"], capture_output=True, text=True, check=False
    )
    if "GNU grep" not in version.stdout or not shutil.which("bash"):
        pytest.skip("needs GNU grep")
    result = subprocess.run(
        ["bash", "-c", command],
        cwd=folder,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (SECRET in result.stdout) is prints, result.stderr


@pytest.mark.parametrize("letter", ["S", "p"])
def test_letters_of_bsd_grep(
    folder: Path, letter: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = f"grep -r{letter} --include=*.txt = nd"
    monkeypatch.setattr(_secret_reach, "_MAY_BE_BSD_GREP", True)
    assert not reads_secret(command, folder)
    monkeypatch.setattr(_secret_reach, "_MAY_BE_BSD_GREP", False)
    assert reads_secret(command, folder)


@pytest.mark.parametrize(
    "setup",
    [
        "export POSIXLY_CORRECT=1 GREP_OPTIONS=-v",
        "set -a; set -o posix; GREP_OPTIONS=-v",
    ],
)
def test_the_shell_does_not_pass_the_variables_on(
    shell: ShellSession, setup: str
) -> None:
    code, _, err = shell.run(setup, output=False)
    assert code == 0, err
    _, out, _ = shell.run("printenv POSIXLY_CORRECT GREP_OPTIONS", output=False)
    assert not out.strip()
    _, out, _ = shell.run("grep -r . -l nd", output=False)
    assert SECRET not in out


def test_posix_mode_of_the_shell_stays(shell: ShellSession) -> None:
    shell.run("set -o posix", output=False)
    _, out, _ = shell.run("set -o | grep posix", output=False)
    assert out.split() == ["posix", "on"]


def test_inherited_variables_are_dropped(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gptme.sandbox import sandbox_shell_cmd

    monkeypatch.delenv("GPTME_SANDBOX", raising=False)
    monkeypatch.delenv("POSIXLY_CORRECT", raising=False)
    monkeypatch.delenv("GREP_OPTIONS", raising=False)
    assert sandbox_shell_cmd(["bash"])[1] is None
    monkeypatch.setenv("GREP_OPTIONS", "-v")
    monkeypatch.setenv("POSIXLY_CORRECT", "1")
    env = sandbox_shell_cmd(["bash"])[1]
    assert env
    assert "PATH" in env
    assert not {"GREP_OPTIONS", "POSIXLY_CORRECT"} & set(env)
