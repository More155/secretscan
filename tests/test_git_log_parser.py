"""Tests de secretscan.scanners.git_history.parse_log."""

from datetime import UTC, datetime

from secretscan.scanners.git_history import (
    AddedLines,
    CommitInfo,
    parse_log,
)

SHA_1 = "1" * 40
SHA_2 = "2" * 40
DATE = "2026-11-20T15:30:00+00:00"
COMMIT_1 = CommitInfo(
    SHA_1, "Ana Pérez", datetime(2026, 11, 20, 15, 30, tzinfo=UTC)
)
COMMIT_2 = CommitInfo(
    SHA_2, "Beto", datetime(2026, 11, 20, 15, 30, tzinfo=UTC)
)


def header(sha: str, author: str, date: str = DATE) -> bytes:
    """Arma la línea de encabezado de un commit."""
    return f"\x00{sha}\x00{date}\x00{author}\n".encode()


def run(*lines: bytes | str) -> list[AddedLines]:
    """Interpreta las líneas (cada una termina con un salto de línea)."""
    raw = [
        line if isinstance(line, bytes) else line.encode() for line in lines
    ]
    return list(parse_log(raw))


def test_empty_output_has_no_chunks() -> None:
    assert run() == []


def test_added_lines_get_their_numbers_from_the_hunk_header() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "\n",
        "diff --git a/src/a.py b/src/a.py\n",
        "index 111..222 100644\n",
        "--- a/src/a.py\n",
        "+++ b/src/a.py\n",
        "@@ -10,0 +11,2 @@ def f():\n",
        "+uno\n",
        "+dos\n",
    )

    assert result == [
        AddedLines(COMMIT_1, "src/a.py", (11, 12), ("uno", "dos"))
    ]


def test_removed_lines_do_not_count_and_several_hunks_are_supported() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/a.py b/a.py\n",
        "+++ b/a.py\n",
        "@@ -3,2 +3,1 @@\n",
        "-vieja 1\n",
        "-vieja 2\n",
        "+nueva\n",
        "@@ -20,0 +20,2 @@\n",
        "+x\n",
        "+y\n",
    )

    assert len(result) == 1
    assert result[0].numbers == (3, 20, 21)
    assert result[0].lines == ("nueva", "x", "y")


def test_content_that_looks_like_a_header_is_still_content() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/a.md b/a.md\n",
        "+++ b/a.md\n",
        "@@ -0,0 +1,3 @@\n",
        "+++ b/otro.txt\n",
        "+diff --git a/x b/x\n",
        "+@@ -1 +1 @@\n",
    )

    assert result[0].file_path == "a.md"
    assert result[0].lines == (
        "++ b/otro.txt",
        "diff --git a/x b/x",
        "@@ -1 +1 @@",
    )


def test_no_newline_marker_is_ignored() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/a.py b/a.py\n",
        "+++ b/a.py\n",
        "@@ -1 +1 @@\n",
        "-vieja\n",
        "\\ No newline at end of file\n",
        "+nueva\n",
        "\\ No newline at end of file\n",
    )

    assert result[0].lines == ("nueva",)


def test_each_file_and_each_commit_gets_its_own_chunk() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/a.py b/a.py\n",
        "+++ b/a.py\n",
        "@@ -0,0 +1 @@\n",
        "+a1\n",
        "diff --git a/b.py b/b.py\n",
        "+++ b/b.py\n",
        "@@ -0,0 +1 @@\n",
        "+b1\n",
        header(SHA_2, "Beto"),
        "diff --git a/a.py b/a.py\n",
        "+++ b/a.py\n",
        "@@ -1,0 +2 @@\n",
        "+a2\n",
    )

    assert [(c.commit.sha, c.file_path, c.numbers) for c in result] == [
        (SHA_1, "a.py", (1,)),
        (SHA_1, "b.py", (1,)),
        (SHA_2, "a.py", (2,)),
    ]
    assert result[2].commit == COMMIT_2


def test_deleted_files_and_pure_deletions_produce_nothing() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/gone.py b/gone.py\n",
        "--- a/gone.py\n",
        "+++ /dev/null\n",
        "@@ -1,2 +0,0 @@\n",
        "-x\n",
        "-y\n",
        "diff --git a/b.py b/b.py\n",
        "+++ b/b.py\n",
        "@@ -5,2 +4,0 @@\n",
        "-z\n",
    )

    assert result == []


def test_binary_files_and_commits_without_changes_produce_nothing() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/img.png b/img.png\n",
        "Binary files /dev/null and b/img.png differ\n",
        header(SHA_2, "Beto"),
    )

    assert result == []


def test_paths_with_spaces_quotes_and_accents() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/sp ace.txt b/sp ace.txt\n",
        "+++ b/sp ace.txt\t\n",
        "@@ -0,0 +1 @@\n",
        "+a\n",
        'diff --git "a/we\\"ird.txt" "b/we\\"ird.txt"\n',
        '+++ "b/we\\"ird.txt"\n',
        "@@ -0,0 +1 @@\n",
        "+b\n",
        "diff --git a/é.txt b/é.txt\n",
        "+++ b/é.txt\n",
        "@@ -0,0 +1 @@\n",
        "+c\n",
        'diff --git "a/t\\303\\251.txt" "b/t\\303\\251.txt"\n',
        '+++ "b/t\\303\\251.txt"\n',
        "@@ -0,0 +1 @@\n",
        "+d\n",
        'diff --git "a/x\\ty\\\\z.txt" "b/x\\ty\\\\z.txt"\n',
        '+++ "b/x\\ty\\\\z.txt"\n',
        "@@ -0,0 +1 @@\n",
        "+e\n",
    )

    assert [c.file_path for c in result] == [
        "sp ace.txt",
        'we"ird.txt',
        "é.txt",
        "té.txt",
        "x\ty\\z.txt",
    ]


def test_windows_line_endings_and_other_separators_stay_on_one_line() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        "diff --git a/a.txt b/a.txt\n",
        "+++ b/a.txt\n",
        "@@ -0,0 +1,3 @@\n",
        "+uno\r\n",
        "+do\x0cs\n",
        "+tr\u2028es\n",
    )

    assert result[0].numbers == (1, 2, 3)
    assert result[0].lines == ("uno ", "do s", "tr es")


def test_invalid_utf8_is_replaced_not_fatal() -> None:
    result = run(
        header(SHA_1, "Ana Pérez"),
        b"diff --git a/a.txt b/a.txt\n",
        b"+++ b/a.txt\n",
        b"@@ -0,0 +1 @@\n",
        b"+caf\xe9\n",
    )

    assert result[0].lines == ("caf\ufffd",)


def test_unreadable_date_becomes_none() -> None:
    result = run(
        header(SHA_1, "Ana Pérez", date="no es una fecha"),
        "diff --git a/a.txt b/a.txt\n",
        "+++ b/a.txt\n",
        "@@ -0,0 +1 @@\n",
        "+x\n",
    )

    assert result[0].commit.date is None


def test_author_names_may_contain_any_text() -> None:
    result = run(
        header(SHA_1, 'Ana \xa0 "la" Pérez'),
        "diff --git a/a.txt b/a.txt\n",
        "+++ b/a.txt\n",
        "@@ -0,0 +1 @@\n",
        "+x\n",
    )

    assert result[0].commit.author == 'Ana \xa0 "la" Pérez'
