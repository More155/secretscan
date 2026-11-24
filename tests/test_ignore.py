"""Tests de secretscan.ignore."""

from pathlib import Path

import pytest

from secretscan.ignore import (
    DEFAULT_IGNORED_VALUES,
    IgnoreRules,
)
from secretscan.masking import mask_secret
from secretscan.models import Finding, Severity

# Armado con fragmentos para que no quede una clave completa en el repo.
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_EXAMPLE_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
OTHER_KEY = "AKIA" + "QWERTYUIOPASDFGH"


def make_finding(
    secret: str = OTHER_KEY,
    rule_id: str = "aws-access-key",
    file_path: str = "src/config.py",
) -> Finding:
    """Arma un hallazgo a partir de un secreto crudo."""
    return Finding.from_secret(
        secret=secret,
        rule_id=rule_id,
        severity=Severity.HIGH,
        file_path=file_path,
        line=1,
    )


def test_default_values_are_the_masked_aws_examples() -> None:
    assert mask_secret(AWS_EXAMPLE_KEY) in DEFAULT_IGNORED_VALUES
    assert mask_secret(AWS_EXAMPLE_SECRET) in DEFAULT_IGNORED_VALUES


def test_aws_examples_are_ignored_by_default() -> None:
    rules = IgnoreRules()

    assert rules.is_ignored(make_finding(AWS_EXAMPLE_KEY))
    assert rules.is_ignored(make_finding(AWS_EXAMPLE_SECRET))


def test_other_keys_are_not_ignored_by_default() -> None:
    assert not IgnoreRules().is_ignored(make_finding(OTHER_KEY))


def test_defaults_can_be_turned_off() -> None:
    rules = IgnoreRules.from_text("", use_defaults=False)

    assert not rules.is_ignored(make_finding(AWS_EXAMPLE_KEY))


def test_from_text_skips_comments_and_blank_lines() -> None:
    text = "# comentario\n\n   \n*.md\n  docs/  \n"

    rules = IgnoreRules.from_text(text)

    assert rules.paths == ("*.md", "docs/")
    assert rules.rules == frozenset()


def test_from_text_reads_rules_and_values() -> None:
    text = "rule:jwt\nrule: database-url \nvalue:ghp_********wxyz\nrule:\n"

    rules = IgnoreRules.from_text(text)

    assert rules.rules == frozenset({"jwt", "database-url"})
    assert "ghp_********wxyz" in rules.values
    assert DEFAULT_IGNORED_VALUES <= rules.values
    assert rules.paths == ()


def test_rule_exclusion_ignores_every_finding_of_that_rule() -> None:
    rules = IgnoreRules.from_text("rule:jwt")

    assert rules.is_ignored(make_finding(rule_id="jwt"))
    assert not rules.is_ignored(make_finding(rule_id="aws-access-key"))


def test_value_exclusion_ignores_that_masked_value() -> None:
    masked = mask_secret(OTHER_KEY)
    rules = IgnoreRules.from_text(f"value:{masked}")

    assert rules.is_ignored(make_finding(OTHER_KEY))


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("*.md", "README.md", True),
        ("*.md", "docs/guide.md", True),
        ("*.md", "docs/guide.mdx", False),
        ("config.py", "src/config.py", True),
        ("config.py", "src/myconfig.py", False),
        ("docs/", "docs/guide.md", True),
        ("docs/", "src/docs/guide.md", True),
        ("docs/", "mydocs/guide.md", False),
        ("docs/", "src/docs", False),
        ("src/legacy/", "src/legacy/old.py", True),
        ("src/legacy/", "other/src/legacy/old.py", False),
        ("tests/fixtures/*", "tests/fixtures/a.py", True),
        ("tests/fixtures/*", "tests/fixtures/deep/a.py", True),
        ("tests/fixtures/*", "src/tests/fixtures/a.py", False),
        ("/src/config.py", "src/config.py", True),
        ("/", "src/config.py", False),
    ],
)
def test_path_patterns(pattern: str, path: str, expected: bool) -> None:
    rules = IgnoreRules(paths=(pattern,))

    assert rules.is_path_ignored(path) is expected


@pytest.mark.parametrize(
    "path",
    ["./tests/fixtures/a.py", "tests\\fixtures\\a.py"],
    ids=["leading-dot-slash", "windows-separators"],
)
def test_paths_are_normalized(path: str) -> None:
    rules = IgnoreRules(paths=("tests/fixtures/*",))

    assert rules.is_path_ignored(path)


def test_path_exclusion_applies_to_findings() -> None:
    rules = IgnoreRules.from_text("tests/fixtures/*")

    assert rules.is_ignored(make_finding(file_path="tests/fixtures/a.py"))
    assert not rules.is_ignored(make_finding(file_path="src/a.py"))


def test_filter_keeps_order_and_drops_ignored() -> None:
    rules = IgnoreRules.from_text("docs/\nrule:jwt")
    findings = [
        make_finding(file_path="src/a.py"),
        make_finding(file_path="docs/a.md"),
        make_finding(rule_id="jwt", file_path="src/b.py"),
        make_finding(AWS_EXAMPLE_KEY, file_path="src/c.py"),
        make_finding(file_path="src/d.py"),
    ]

    result = rules.filter(findings)

    assert [f.file_path for f in result] == ["src/a.py", "src/d.py"]


def test_filter_of_nothing_is_empty() -> None:
    assert IgnoreRules().filter([]) == []


def test_from_file_reads_the_file(tmp_path: Path) -> None:
    ignore_file = tmp_path / ".secretsignore"
    ignore_file.write_text("# tests\nrule:jwt\nfixtures/\n", encoding="utf-8")

    rules = IgnoreRules.from_file(ignore_file)

    assert rules.rules == frozenset({"jwt"})
    assert rules.paths == ("fixtures/",)


def test_from_file_without_file_uses_only_defaults(tmp_path: Path) -> None:
    rules = IgnoreRules.from_file(tmp_path / ".secretsignore")

    assert rules.paths == ()
    assert rules.rules == frozenset()
    assert rules.values == DEFAULT_IGNORED_VALUES


def test_from_file_tolerates_invalid_encoding(tmp_path: Path) -> None:
    ignore_file = tmp_path / ".secretsignore"
    ignore_file.write_bytes(b"rule:jwt\n\xff\xfe\n")

    rules = IgnoreRules.from_file(ignore_file)

    assert "jwt" in rules.rules


def test_ignore_rules_are_immutable() -> None:
    rules = IgnoreRules()

    with pytest.raises(AttributeError):
        rules.paths = ("*.md",)  # type: ignore[misc]
