"""Tests de secretscan.report."""

import json
from datetime import UTC, datetime
from pathlib import Path

from secretscan.models import Finding, Severity
from secretscan.report import (
    NO_FINDINGS_MESSAGE,
    summarize,
    to_json,
    to_text,
)
from secretscan.scanners.files import FileScanner

# Todos los secretos se arman con fragmentos para que el repositorio no
# contenga claves completas. Son valores falsos o de ejemplo.
GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
RANDOM_TOKEN = "Zk3Qp9XvB7mTn2LcR8wYd5HsJ4gFa6Ue"
DB_PASSWORD = "s3cr3t" + "P4ssw0rd"

HIGH = Finding(
    rule_id="github-token",
    severity=Severity.HIGH,
    file_path="src/config.py",
    line=10,
    masked_value="ghp_********71fT",
)
MEDIUM = Finding(
    rule_id="database-url",
    severity=Severity.MEDIUM,
    file_path="docker/compose.yml",
    line=3,
    masked_value="********",
)
LOW = Finding(
    rule_id="high-entropy-string",
    severity=Severity.LOW,
    file_path="a.txt",
    line=1,
    masked_value="Zk3Q********Ua6U",
)
HISTORY = Finding(
    rule_id="github-token",
    severity=Severity.HIGH,
    file_path="src/old.py",
    line=7,
    masked_value="ghp_********71fT",
    commit="0123456789abcdef0123456789abcdef01234567",
    author="Ana Pérez",
    date=datetime(2026, 11, 20, 15, 30, tzinfo=UTC),
)


def test_summarize_counts_every_severity_even_when_zero() -> None:
    assert summarize([]) == {"high": 0, "medium": 0, "low": 0}
    assert summarize([HIGH, HIGH, LOW]) == {"high": 2, "medium": 0, "low": 1}


def test_json_has_a_fixed_schema() -> None:
    data = json.loads(to_json([HIGH, MEDIUM, LOW]))

    assert list(data) == ["total", "by_severity", "findings"]
    assert data["total"] == 3
    assert data["by_severity"] == {"high": 1, "medium": 1, "low": 1}
    assert [list(item) for item in data["findings"]] == [
        [
            "rule_id",
            "severity",
            "file_path",
            "line",
            "masked_value",
            "commit",
            "author",
            "date",
        ]
    ] * 3


def test_json_findings_keep_their_order_and_values() -> None:
    data = json.loads(to_json([HIGH, LOW]))

    assert data["findings"][0] == {
        "rule_id": "github-token",
        "severity": "high",
        "file_path": "src/config.py",
        "line": 10,
        "masked_value": "ghp_********71fT",
        "commit": None,
        "author": None,
        "date": None,
    }
    assert data["findings"][1]["rule_id"] == "high-entropy-string"


def test_json_includes_history_fields() -> None:
    item = json.loads(to_json([HISTORY]))["findings"][0]

    assert item["commit"] == HISTORY.commit
    assert item["author"] == "Ana Pérez"
    assert item["date"].startswith("2026-11-20T15:30:00")


def test_json_can_be_read_back_into_findings() -> None:
    findings = [HIGH, MEDIUM, HISTORY]

    data = json.loads(to_json(findings))

    assert [Finding.model_validate(i) for i in data["findings"]] == findings


def test_json_of_nothing_is_a_valid_empty_report() -> None:
    data = json.loads(to_json([]))

    assert data == {
        "total": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0},
        "findings": [],
    }


def test_json_keeps_non_ascii_characters_readable() -> None:
    assert "Ana Pérez" in to_json([HISTORY])


def test_json_indent_can_be_disabled() -> None:
    compact = to_json([HIGH], indent=None)

    assert "\n" not in compact
    assert json.loads(compact)["total"] == 1


def test_text_of_nothing_says_so() -> None:
    assert to_text([]) == NO_FINDINGS_MESSAGE


def test_text_shows_location_severity_rule_and_masked_value() -> None:
    lines = to_text([HIGH]).splitlines()

    assert lines[0].split() == [
        "src/config.py:10",
        "HIGH",
        "github-token",
        "ghp_********71fT",
    ]


def test_text_summary_uses_singular_and_plural() -> None:
    assert to_text([HIGH]).splitlines()[-1] == "1 finding (1 high)"
    assert (
        to_text([HIGH, MEDIUM, LOW]).splitlines()[-1]
        == "3 findings (1 high, 1 medium, 1 low)"
    )
    assert to_text([HIGH, HIGH]).splitlines()[-1] == "2 findings (2 high)"


def test_text_has_one_line_per_finding_then_a_blank_and_the_summary() -> None:
    lines = to_text([HIGH, MEDIUM, LOW]).splitlines()

    assert len(lines) == 5
    assert lines[3] == ""


def test_text_columns_are_aligned() -> None:
    lines = to_text([HIGH, LOW]).splitlines()

    assert lines[0].index("HIGH") == lines[1].index("LOW")


def test_text_shows_history_information() -> None:
    line = to_text([HISTORY]).splitlines()[0]

    assert line.endswith("[0123456 Ana Pérez 2026-11-20]")


def test_text_history_without_author_or_date() -> None:
    finding = HISTORY.model_copy(update={"author": None, "date": None})

    assert to_text([finding]).splitlines()[0].endswith("[0123456]")


def test_text_has_no_colors_by_default() -> None:
    assert "\033" not in to_text([HIGH, MEDIUM, LOW])


def test_text_colors_only_the_severity_when_asked() -> None:
    output = to_text([HIGH, MEDIUM, LOW], color=True)

    assert output.count("\033[0m") == 3
    assert "\033[31mHIGH  \033[0m" in output
    assert "\033[33mMEDIUM\033[0m" in output
    assert "\033[36mLOW   \033[0m" in output


def test_text_replaces_control_characters() -> None:
    hostile = Finding(
        rule_id="github-token",
        severity=Severity.HIGH,
        file_path="a\x1b[2Jb\nc.txt",
        line=1,
        masked_value="ghp_********71fT",
        commit="abc",
        author="Eve\x1b[31m",
    )

    output = to_text([hostile])

    assert "\x1b" not in output
    assert "a?[2Jb?c.txt:1" in output
    assert "Eve?[31m" in output
    assert len(output.splitlines()) == 3


def test_no_output_ever_contains_a_complete_secret(tmp_path: Path) -> None:
    secrets = [GITHUB_TOKEN, SLACK_TOKEN, RANDOM_TOKEN, DB_PASSWORD]
    (tmp_path / "config.py").write_text(
        f"GITHUB={GITHUB_TOKEN}\n"
        f"SLACK={SLACK_TOKEN}\n"
        f"OTHER={RANDOM_TOKEN}\n"
        f"URL=postgresql://admin:{DB_PASSWORD}@db.example.com/app\n",
        encoding="utf-8",
    )

    findings = FileScanner().scan(tmp_path)
    outputs = [
        to_json(findings),
        to_json(findings, indent=None),
        to_text(findings),
        to_text(findings, color=True),
    ]

    assert len(findings) == 4
    for output in outputs:
        for secret in secrets:
            assert secret not in output
