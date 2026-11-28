"""Tests de secretscan.cli."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secretscan.cli import app, should_use_color
from secretscan.report import NO_FINDINGS_MESSAGE

GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
ESC = "\x1b"

runner = CliRunner()


def make_project(root: Path, *, with_secret: bool) -> Path:
    """Crea una carpeta con un archivo, con o sin secreto."""
    root.mkdir(exist_ok=True)
    content = f"TOKEN = '{GITHUB_TOKEN}'\n" if with_secret else "x = 1\n"
    (root / "config.py").write_text(content, encoding="utf-8")
    return root


def make_repo(root: Path) -> Path:
    """Crea un repositorio donde el secreto se agregó y luego se borró."""
    root.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=Ana", "-c", "user.email=a@e.com", *args],
            cwd=root,
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    (root / "app.py").write_text(f"K = '{GITHUB_TOKEN}'\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "agrego clave")
    (root / "app.py").write_text("K = None\n", encoding="utf-8")
    git("commit", "-q", "-am", "quito clave")
    return root


def test_clean_folder_exits_with_0(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=False)

    result = runner.invoke(app, ["scan", str(project)])

    assert result.exit_code == 0
    assert NO_FINDINGS_MESSAGE in result.stdout


def test_findings_exit_with_1_and_are_masked(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    result = runner.invoke(app, ["scan", str(project)])

    assert result.exit_code == 1
    assert "config.py:1" in result.stdout
    assert "github-token" in result.stdout
    assert GITHUB_TOKEN not in result.stdout


def test_json_format_is_valid_json(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    result = runner.invoke(app, ["scan", str(project), "--format", "json"])

    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["total"] == 1
    assert data["findings"][0]["rule_id"] == "github-token"
    assert GITHUB_TOKEN not in result.stdout


def test_json_format_of_a_clean_folder(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=False)

    result = runner.invoke(app, ["scan", str(project), "--format", "json"])

    assert result.exit_code == 0
    assert json.loads(result.stdout)["total"] == 0


def test_a_single_file_can_be_scanned(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    result = runner.invoke(app, ["scan", str(project / "config.py")])

    assert result.exit_code == 1


def test_missing_path_exits_with_2_and_writes_to_stderr(
    tmp_path: Path,
) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "no-existe")])

    assert result.exit_code == 2
    assert "Error:" in result.stderr
    assert result.stdout == ""


def test_history_finds_a_deleted_secret(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")

    files = runner.invoke(app, ["scan", str(repo)])
    history = runner.invoke(app, ["scan", str(repo), "--history"])

    assert files.exit_code == 0
    assert history.exit_code == 1
    assert "app.py:1" in history.stdout
    assert "[" in history.stdout and "Ana" in history.stdout


def test_history_max_commits_limits_the_search(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")

    result = runner.invoke(
        app, ["scan", str(repo), "--history", "--max-commits", "1"]
    )

    assert result.exit_code == 0


def test_history_rev_is_used(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")

    ok = runner.invoke(app, ["scan", str(repo), "--history", "--rev", "main"])
    bad = runner.invoke(
        app, ["scan", str(repo), "--history", "--rev", "no-existe"]
    )

    assert ok.exit_code == 1
    assert bad.exit_code == 2
    assert "Error:" in bad.stderr


def test_history_of_a_folder_that_is_not_a_repo_exits_with_2(
    tmp_path: Path,
) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path), "--history"])

    assert result.exit_code == 2
    assert "Error:" in result.stderr


@pytest.mark.parametrize("option", [["--rev", "main"], ["--max-commits", "3"]])
def test_history_options_require_history(
    tmp_path: Path, option: list[str]
) -> None:
    project = make_project(tmp_path / "p", with_secret=False)

    result = runner.invoke(app, ["scan", str(project), *option])

    assert result.exit_code == 2
    assert "--history" in result.stderr


def test_max_commits_must_be_positive(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")

    result = runner.invoke(
        app, ["scan", str(repo), "--history", "--max-commits", "0"]
    )

    assert result.exit_code == 2


def test_color_is_off_when_not_a_terminal(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    result = runner.invoke(app, ["scan", str(project)])

    assert ESC not in result.stdout


def test_color_can_be_forced_and_disabled(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    forced = runner.invoke(app, ["scan", str(project), "--color"])
    disabled = runner.invoke(app, ["scan", str(project), "--no-color"])

    assert ESC in forced.stdout
    assert ESC not in disabled.stdout


def test_should_use_color_follows_the_terminal_and_no_color(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert should_use_color(None) is True
    assert should_use_color(False) is False

    monkeypatch.setenv("NO_COLOR", "1")
    assert should_use_color(None) is False
    assert should_use_color(True) is True

    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert should_use_color(None) is False


def test_without_arguments_it_shows_the_help() -> None:
    result = runner.invoke(app, [])

    assert "scan" in result.output


def test_it_can_be_run_as_a_module(tmp_path: Path) -> None:
    project = make_project(tmp_path / "p", with_secret=True)

    result = subprocess.run(
        [sys.executable, "-m", "secretscan", "scan", str(project)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1
    assert "github-token" in result.stdout


def test_serve_starts_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    calls: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        uvicorn, "run", lambda target, **kwargs: calls.append((target, kwargs))
    )

    result = runner.invoke(app, ["serve", "--port", "9000"])

    assert result.exit_code == 0
    assert calls == [
        ("secretscan.api:app", {"host": "127.0.0.1", "port": 9000})
    ]


def test_serve_rejects_an_invalid_port() -> None:
    result = runner.invoke(app, ["serve", "--port", "70000"])

    assert result.exit_code == 2
