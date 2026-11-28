"""Tests de secretscan.scanners.git_history.GitHistoryScanner.

Los repositorios se arman con ``git fast-import``, que permite fijar el
autor y la fecha de cada commit para que los resultados sean exactos.
"""

import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

from secretscan.detectors.regex import RegexDetector
from secretscan.ignore import IgnoreRules
from secretscan.report import to_json, to_text
from secretscan.scanners.git_history import (
    GitHistoryError,
    GitHistoryScanner,
)

# Todos los secretos se arman con fragmentos para que el repositorio no
# contenga claves completas. Son valores falsos o de ejemplo.
GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
RANDOM_TOKEN = "Zk3Qp9XvB7mTn2LcR8wYd5HsJ4gFa6Ue"
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"

BASE_TIME = 1_700_000_000
MAIN = "refs/heads/main"


@dataclass
class Spec:
    """Un commit a crear: qué archivos cambia y quién lo hace."""

    files: dict[str, str | None]
    author: str = "Ana Pérez"
    time: int = BASE_TIME
    ref: str = MAIN
    parents: tuple[int, ...] = ()
    message: str = "commit"
    tz: str = "-0300"


def quote(path: str) -> str:
    """Entrecomilla una ruta como lo pide ``git fast-import``."""
    if not any(char in path for char in '"\\\t\n'):
        return path
    escaped = (
        path.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\t", "\\t")
        .replace("\n", "\\n")
    )
    return f'"{escaped}"'


def build_repo(path: Path, specs: list[Spec]) -> list[str]:
    """Crea un repositorio con los commits indicados.

    Returns:
        El hash de cada commit, en el mismo orden que ``specs``.
    """
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=path, check=True)
    stream = bytearray()
    for number, spec in enumerate(specs, start=1):
        who = f"{spec.author} <autor@example.com> {spec.time} {spec.tz}\n"
        message = spec.message.encode()
        stream += f"commit {spec.ref}\nmark :{number}\n".encode()
        stream += f"author {who}committer {who}".encode()
        stream += f"data {len(message)}\n".encode() + message + b"\n"
        for index, parent in enumerate(spec.parents):
            word = "from" if index == 0 else "merge"
            stream += f"{word} :{parent + 1}\n".encode()
        for name, content in spec.files.items():
            if content is None:
                stream += f"D {quote(name)}\n".encode()
                continue
            data = content.encode()
            stream += f"M 100644 inline {quote(name)}\n".encode()
            stream += f"data {len(data)}\n".encode() + data + b"\n"
        stream += b"\n"
    marks = path / ".git" / "marks.txt"
    subprocess.run(
        ["git", "fast-import", "--quiet", f"--export-marks={marks}"],
        cwd=path,
        input=bytes(stream),
        check=True,
    )
    shas = dict(line.split() for line in marks.read_text().splitlines())
    return [shas[f":{number}"] for number in range(1, len(specs) + 1)]


def at(seconds: int) -> datetime:
    """La fecha que corresponde a ``BASE_TIME + seconds``."""
    return datetime.fromtimestamp(BASE_TIME + seconds, UTC)


def test_finds_a_secret_with_commit_author_and_date(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"README.md": "hola\n"}, time=BASE_TIME),
            Spec(
                {"src/config.py": f"A = 1\nTOKEN = '{GITHUB_TOKEN}'\n"},
                author="Beto Gómez",
                time=BASE_TIME + 60,
            ),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "github-token"
    assert finding.file_path == "src/config.py"
    assert finding.line == 2
    assert finding.commit == shas[1]
    assert finding.author == "Beto Gómez"
    assert finding.date == at(60)
    assert finding.masked_value == "ghp_********71fT"


def test_finds_a_secret_that_was_added_and_then_deleted(
    tmp_path: Path,
) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"app.py": "print('hola')\n"}, time=BASE_TIME),
            Spec(
                {"app.py": f"print('hola')\nKEY = '{GITHUB_TOKEN}'\n"},
                author="Beto",
                time=BASE_TIME + 60,
            ),
            Spec(
                {"app.py": "print('hola')\n"},
                author="Carla",
                time=BASE_TIME + 120,
                message="quito la clave",
            ),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [(f.rule_id, f.line, f.commit) for f in findings] == [
        ("github-token", 2, shas[1])
    ]
    assert findings[0].author == "Beto"
    assert findings[0].date == at(60)


def test_finds_a_secret_in_a_file_that_was_deleted(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"old.env": f"SLACK={SLACK_TOKEN}\n"}),
            Spec({"old.env": None, "new.txt": "x\n"}, time=BASE_TIME + 60),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [(f.file_path, f.commit) for f in findings] == [
        ("old.env", shas[0])
    ]


def test_root_commit_is_scanned(tmp_path: Path) -> None:
    shas = build_repo(tmp_path, [Spec({"a.txt": f"{GITHUB_TOKEN}\n"})])

    findings = GitHistoryScanner().scan(tmp_path)

    assert [(f.line, f.commit) for f in findings] == [(1, shas[0])]


def test_line_numbers_are_those_of_the_commit_that_added_them(
    tmp_path: Path,
) -> None:
    original = "".join(f"linea {n}\n" for n in range(1, 61))
    edited = original.replace("linea 10\n", "linea 10\nmás\nmás\n")
    edited = edited.replace("linea 50\n", f"linea 50\nK={GITHUB_TOKEN}\n")
    build_repo(
        tmp_path,
        [
            Spec({"big.txt": original}),
            Spec({"big.txt": edited}, time=BASE_TIME + 60),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    # 60 líneas, más 2 insertadas antes de "linea 50" (que queda en la 52).
    assert [f.line for f in findings] == [53]


def test_windows_line_endings_keep_line_numbers(tmp_path: Path) -> None:
    content = f"uno\r\ndos\r\n{GITHUB_TOKEN}\r\n"
    build_repo(tmp_path, [Spec({"win.txt": content})])

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.line for f in findings] == [3]


def test_unusual_line_separators_keep_line_numbers(tmp_path: Path) -> None:
    content = f"uno\x0cdos\u2028tres\n{GITHUB_TOKEN}\n"
    build_repo(tmp_path, [Spec({"odd.txt": content})])

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.line for f in findings] == [2]


def test_a_secret_added_removed_and_added_again_is_reported_once(
    tmp_path: Path,
) -> None:
    line = f"KEY = '{GITHUB_TOKEN}'\n"
    shas = build_repo(
        tmp_path,
        [
            Spec({"a.py": line}),
            Spec({"a.py": "limpio\n"}, time=BASE_TIME + 60),
            Spec({"a.py": line}, time=BASE_TIME + 120),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.commit for f in findings] == [shas[0]]


def test_the_same_secret_in_two_files_is_reported_twice(
    tmp_path: Path,
) -> None:
    build_repo(
        tmp_path,
        [Spec({"a.txt": f"{GITHUB_TOKEN}\n", "b.txt": f"{GITHUB_TOKEN}\n"})],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.file_path for f in findings] == ["a.txt", "b.txt"]


def test_findings_come_newest_first(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"a.txt": f"{GITHUB_TOKEN}\n"}),
            Spec({"b.txt": f"{SLACK_TOKEN}\n"}, time=BASE_TIME + 60),
            Spec({"c.txt": f"K={RANDOM_TOKEN}\n"}, time=BASE_TIME + 120),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.commit for f in findings] == [shas[2], shas[1], shas[0]]


def test_merge_commits_do_not_duplicate_findings(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"base.txt": "x\n"}),
            Spec(
                {"feature.txt": f"{GITHUB_TOKEN}\n"},
                ref="refs/heads/feature",
                parents=(0,),
                time=BASE_TIME + 60,
            ),
            Spec({"main.txt": "y\n"}, time=BASE_TIME + 90, parents=(0,)),
            Spec({}, time=BASE_TIME + 120, parents=(2, 1)),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)

    assert [(f.file_path, f.commit) for f in findings] == [
        ("feature.txt", shas[1])
    ]


def test_max_commits_only_looks_at_the_most_recent(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"a.txt": f"{GITHUB_TOKEN}\n"}),
            Spec({"b.txt": f"{SLACK_TOKEN}\n"}, time=BASE_TIME + 60),
            Spec({"c.txt": "limpio\n"}, time=BASE_TIME + 120),
        ],
    )
    scanner = GitHistoryScanner()

    assert scanner.scan(tmp_path, max_commits=1) == []
    assert [f.commit for f in scanner.scan(tmp_path, max_commits=2)] == [
        shas[1]
    ]
    assert len(scanner.scan(tmp_path, max_commits=3)) == 2
    assert len(scanner.scan(tmp_path, max_commits=100)) == 2


def test_rev_selects_which_history_to_scan(tmp_path: Path) -> None:
    shas = build_repo(
        tmp_path,
        [
            Spec({"base.txt": "x\n"}),
            Spec(
                {"feature.txt": f"{GITHUB_TOKEN}\n"},
                ref="refs/heads/feature",
                parents=(0,),
                time=BASE_TIME + 60,
            ),
        ],
    )
    scanner = GitHistoryScanner()

    assert scanner.scan(tmp_path) == []
    assert [f.commit for f in scanner.scan(tmp_path, rev="feature")] == [
        shas[1]
    ]
    assert [f.commit for f in scanner.scan(tmp_path, rev=shas[1])] == [shas[1]]


def test_ignored_folders_paths_and_rules_are_skipped(tmp_path: Path) -> None:
    build_repo(
        tmp_path,
        [
            Spec(
                {
                    "node_modules/pkg/a.js": f"{GITHUB_TOKEN}\n",
                    "src/venv/b.py": f"{GITHUB_TOKEN}\n",
                    "docs/c.md": f"{GITHUB_TOKEN}\n",
                    "src/slack.txt": f"{SLACK_TOKEN}\n",
                    "src/real.txt": f"{GITHUB_TOKEN}\n",
                }
            )
        ],
    )
    ignore = IgnoreRules.from_text("docs/\nrule:slack-token")

    findings = GitHistoryScanner(ignore=ignore).scan(tmp_path)

    assert [f.file_path for f in findings] == ["src/real.txt"]


def test_secretsignore_in_the_working_tree_is_used(tmp_path: Path) -> None:
    build_repo(
        tmp_path,
        [
            Spec(
                {
                    "tests/a.txt": f"{GITHUB_TOKEN}\n",
                    "src/b.txt": f"{GITHUB_TOKEN}\n",
                }
            )
        ],
    )
    (tmp_path / ".secretsignore").write_text("tests/\n", encoding="utf-8")

    findings = GitHistoryScanner().scan(tmp_path)

    assert [f.file_path for f in findings] == ["src/b.txt"]


def test_aws_example_key_is_ignored_by_default(tmp_path: Path) -> None:
    build_repo(tmp_path, [Spec({"doc.md": f"ejemplo: {AWS_EXAMPLE_KEY}\n"})])

    assert GitHistoryScanner().scan(tmp_path) == []


def test_binary_and_oversized_additions_are_skipped(tmp_path: Path) -> None:
    build_repo(
        tmp_path,
        [
            Spec(
                {
                    "image.bin": f"\x00\x01{GITHUB_TOKEN}\n",
                    "big.txt": f"{GITHUB_TOKEN}\n" + "x " * 100,
                    "small.txt": f"{GITHUB_TOKEN}\n",
                }
            )
        ],
    )

    findings = GitHistoryScanner(max_file_size=100).scan(tmp_path)

    assert [f.file_path for f in findings] == ["small.txt"]


def test_unusual_file_names_are_reported_correctly(tmp_path: Path) -> None:
    names = ["con espacios.txt", 'con"comillas.txt', "acentuado é.txt"]
    build_repo(tmp_path, [Spec({name: f"{GITHUB_TOKEN}\n" for name in names})])

    findings = GitHistoryScanner().scan(tmp_path)

    assert sorted(f.file_path for f in findings) == sorted(names)


def test_custom_detectors_are_used(tmp_path: Path) -> None:
    build_repo(
        tmp_path,
        [Spec({"a.txt": f"{GITHUB_TOKEN}\nK={RANDOM_TOKEN}\n"})],
    )

    findings = GitHistoryScanner(detectors=[RegexDetector()]).scan(tmp_path)

    assert [f.rule_id for f in findings] == ["github-token"]


def test_entropy_findings_include_commit_information(tmp_path: Path) -> None:
    shas = build_repo(tmp_path, [Spec({"a.txt": f"K={RANDOM_TOKEN}\n"})])

    findings = GitHistoryScanner().scan(tmp_path)

    assert [(f.rule_id, f.commit) for f in findings] == [
        ("high-entropy-string", shas[0])
    ]


def test_repository_without_commits_has_no_findings(tmp_path: Path) -> None:
    subprocess.run(
        ["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True
    )

    assert GitHistoryScanner().scan(tmp_path) == []


def test_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        GitHistoryScanner().scan(tmp_path / "no-existe")


def test_folder_that_is_not_a_repository_raises(tmp_path: Path) -> None:
    with pytest.raises(GitHistoryError):
        GitHistoryScanner().scan(tmp_path)


def test_subfolder_of_a_repository_is_not_a_repository(
    tmp_path: Path,
) -> None:
    build_repo(tmp_path, [Spec({"src/a.txt": "x\n"})])
    (tmp_path / "src").mkdir()

    with pytest.raises(GitHistoryError):
        GitHistoryScanner().scan(tmp_path / "src")


@pytest.mark.parametrize("rev", ["no-existe", "--all", "-n1", "", "  "])
def test_invalid_revisions_raise(tmp_path: Path, rev: str) -> None:
    build_repo(tmp_path, [Spec({"a.txt": "x\n"})])

    with pytest.raises(GitHistoryError):
        GitHistoryScanner().scan(tmp_path, rev=rev)


@pytest.mark.parametrize("max_commits", [0, -1])
def test_max_commits_must_be_positive(
    tmp_path: Path, max_commits: int
) -> None:
    build_repo(tmp_path, [Spec({"a.txt": "x\n"})])

    with pytest.raises(ValueError):
        GitHistoryScanner().scan(tmp_path, max_commits=max_commits)


def test_no_output_ever_contains_a_complete_secret(tmp_path: Path) -> None:
    build_repo(
        tmp_path,
        [
            Spec({"a.txt": f"{GITHUB_TOKEN}\n"}),
            Spec({"a.txt": "limpio\n", "b.txt": f"{SLACK_TOKEN}\n"}),
        ],
    )

    findings = GitHistoryScanner().scan(tmp_path)
    outputs = [
        to_json(findings),
        to_json(findings, indent=None),
        to_text(findings),
        to_text(findings, color=True),
    ]

    assert len(findings) == 2
    for output in outputs:
        assert GITHUB_TOKEN not in output
        assert SLACK_TOKEN not in output


def test_a_history_of_500_commits_is_scanned_quickly(tmp_path: Path) -> None:
    files = [f"src/mod{n}.py" for n in range(20)]
    specs = [
        Spec(
            {
                files[(number + shift) % 20]: f"valor_{number} = {number}\n"
                * 30
                for shift in range(3)
            },
            time=BASE_TIME + number,
        )
        for number in range(500)
    ]
    specs[250].files["src/secret.py"] = f"K = '{GITHUB_TOKEN}'\n"
    shas = build_repo(tmp_path, specs)

    start = time.perf_counter()
    findings = GitHistoryScanner().scan(tmp_path)
    elapsed = time.perf_counter() - start

    assert [(f.file_path, f.commit) for f in findings] == [
        ("src/secret.py", shas[250])
    ]
    assert elapsed < 30
