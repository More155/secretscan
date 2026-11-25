"""Tests de secretscan.scanners.files."""

import os
from pathlib import Path

import pytest

from secretscan.detectors.regex import RegexDetector
from secretscan.ignore import IgnoreRules
from secretscan.scanners.files import FileScanner

# Todos los secretos se arman con fragmentos para que el repositorio no
# contenga claves completas. Son valores falsos o de ejemplo.
GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def write(root: Path, relative_path: str, content: str | bytes) -> Path:
    """Crea un archivo (y sus carpetas) dentro de ``root``."""
    file = root / relative_path
    file.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        file.write_bytes(content)
    else:
        file.write_text(content, encoding="utf-8")
    return file


def test_finds_secrets_in_nested_files_with_relative_paths(
    tmp_path: Path,
) -> None:
    write(tmp_path, "app.py", "import os\n")
    write(tmp_path, "src/config/settings.py", f'TOKEN = "{GITHUB_TOKEN}"\n')

    findings = FileScanner().scan(tmp_path)

    assert [(f.file_path, f.line, f.rule_id) for f in findings] == [
        ("src/config/settings.py", 1, "github-token")
    ]


def test_clean_project_has_no_findings(tmp_path: Path) -> None:
    write(tmp_path, "app.py", "def suma(a, b):\n    return a + b\n")

    assert FileScanner().scan(tmp_path) == []


def test_empty_folder_has_no_findings(tmp_path: Path) -> None:
    assert FileScanner().scan(tmp_path) == []


def test_results_are_ordered_by_file_and_line(tmp_path: Path) -> None:
    write(tmp_path, "b.txt", f"x\n{GITHUB_TOKEN}\n{SLACK_TOKEN}\n")
    write(tmp_path, "a.txt", f"{SLACK_TOKEN}\n")
    write(tmp_path, "sub/c.txt", f"{GITHUB_TOKEN}\n")

    findings = FileScanner().scan(tmp_path)

    assert [(f.file_path, f.line) for f in findings] == [
        ("a.txt", 1),
        ("b.txt", 2),
        ("b.txt", 3),
        ("sub/c.txt", 1),
    ]


@pytest.mark.parametrize(
    "folder",
    [".git", "node_modules", "venv", ".venv", "__pycache__"],
)
def test_skips_ignored_folders(tmp_path: Path, folder: str) -> None:
    write(tmp_path, f"{folder}/secret.txt", GITHUB_TOKEN)
    write(tmp_path, f"src/{folder}/secret.txt", GITHUB_TOKEN)

    assert FileScanner().scan(tmp_path) == []


def test_ignored_folders_can_be_customized(tmp_path: Path) -> None:
    write(tmp_path, "vendor/secret.txt", GITHUB_TOKEN)
    write(tmp_path, "node_modules/secret.txt", SLACK_TOKEN)

    findings = FileScanner(ignored_dirs=frozenset({"vendor"})).scan(tmp_path)

    assert [f.file_path for f in findings] == ["node_modules/secret.txt"]


def test_skips_binary_files(tmp_path: Path) -> None:
    write(tmp_path, "image.bin", b"\x00\x01\x02" + GITHUB_TOKEN.encode())
    write(tmp_path, "text.txt", GITHUB_TOKEN)

    findings = FileScanner().scan(tmp_path)

    assert [f.file_path for f in findings] == ["text.txt"]


def test_skips_files_over_the_size_limit(tmp_path: Path) -> None:
    write(tmp_path, "big.txt", f"{GITHUB_TOKEN}\n" + "x " * 100)
    write(tmp_path, "small.txt", GITHUB_TOKEN)

    findings = FileScanner(max_file_size=100).scan(tmp_path)

    assert [f.file_path for f in findings] == ["small.txt"]


def test_file_exactly_at_the_size_limit_is_scanned(tmp_path: Path) -> None:
    content = GITHUB_TOKEN
    write(tmp_path, "exact.txt", content)

    findings = FileScanner(max_file_size=len(content)).scan(tmp_path)

    assert len(findings) == 1


def test_invalid_utf8_does_not_break_the_scan(tmp_path: Path) -> None:
    write(tmp_path, "latin.txt", b"caf\xe9 " + GITHUB_TOKEN.encode())

    findings = FileScanner().scan(tmp_path)

    assert [f.rule_id for f in findings] == ["github-token"]


def test_windows_line_endings_keep_line_numbers(tmp_path: Path) -> None:
    write(tmp_path, "win.txt", f"uno\r\ndos\r\n{GITHUB_TOKEN}\r\n".encode())

    findings = FileScanner().scan(tmp_path)

    assert [f.line for f in findings] == [3]


def test_scans_a_single_file(tmp_path: Path) -> None:
    file = write(tmp_path, "sub/one.py", f"x = '{GITHUB_TOKEN}'\n")
    write(tmp_path, "sub/two.py", f"x = '{SLACK_TOKEN}'\n")

    findings = FileScanner().scan(file)

    assert [(f.file_path, f.rule_id) for f in findings] == [
        ("one.py", "github-token")
    ]


def test_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        FileScanner().scan(tmp_path / "no-existe")


def test_accepts_paths_as_text(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", GITHUB_TOKEN)

    assert len(FileScanner().scan(str(tmp_path))) == 1


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="sin enlaces")
def test_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    project = tmp_path / "project"
    write(outside, "secret.txt", GITHUB_TOKEN)
    project.mkdir()
    write(project, "ok.txt", "limpio\n")
    (project / "link.txt").symlink_to(outside / "secret.txt")
    (project / "link_dir").symlink_to(outside, target_is_directory=True)

    assert FileScanner().scan(project) == []


def test_secretsignore_in_the_scanned_folder_is_used(tmp_path: Path) -> None:
    write(tmp_path, ".secretsignore", "tests/fixtures/\nrule:slack-token\n")
    write(tmp_path, "tests/fixtures/a.txt", GITHUB_TOKEN)
    write(tmp_path, "src/slack.txt", SLACK_TOKEN)
    write(tmp_path, "src/real.txt", GITHUB_TOKEN)

    findings = FileScanner().scan(tmp_path)

    assert [f.file_path for f in findings] == ["src/real.txt"]


def test_explicit_ignore_rules_replace_the_file(tmp_path: Path) -> None:
    write(tmp_path, ".secretsignore", "src/\n")
    write(tmp_path, "src/a.txt", GITHUB_TOKEN)

    findings = FileScanner(ignore=IgnoreRules()).scan(tmp_path)

    assert [f.file_path for f in findings] == ["src/a.txt"]


def test_aws_example_key_is_ignored_by_default(tmp_path: Path) -> None:
    write(tmp_path, "docs.txt", f"ejemplo: {AWS_EXAMPLE_KEY}\n")

    assert FileScanner().scan(tmp_path) == []


def test_custom_detectors_are_used(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", f"{GITHUB_TOKEN}\n{AWS_EXAMPLE_KEY}\n")

    findings = FileScanner(
        detectors=[RegexDetector()], ignore=IgnoreRules(values=frozenset())
    ).scan(tmp_path)

    assert sorted(f.rule_id for f in findings) == [
        "aws-access-key",
        "github-token",
    ]


def test_no_detectors_means_no_findings(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", GITHUB_TOKEN)

    assert FileScanner(detectors=[]).scan(tmp_path) == []


def test_secret_never_appears_in_findings(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", f"{GITHUB_TOKEN}\n{SLACK_TOKEN}\n")

    findings = FileScanner().scan(tmp_path)

    assert findings
    for finding in findings:
        dumped = finding.model_dump_json() + repr(finding)
        assert GITHUB_TOKEN not in dumped
        assert SLACK_TOKEN not in dumped
