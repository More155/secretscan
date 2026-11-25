"""Tests de secretscan.scanners.text."""

from secretscan.detectors.entropy import EntropyDetector
from secretscan.detectors.regex import RegexDetector
from secretscan.ignore import IgnoreRules
from secretscan.models import Finding, Severity
from secretscan.scanners.text import (
    deduplicate,
    default_detectors,
    scan_text,
)

# Todos los secretos se arman con fragmentos para que el repositorio no
# contenga claves completas. Son valores falsos o de ejemplo.
GITHUB_TOKEN = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    + "."
    + "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    + "."
    + "FAKEsignature_0123456789"
)
RANDOM_TOKEN = "Na1Hedcm4pMbXDuCL1mH" + "oOsFaQfDPrAJ71fTquWo"
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FILE_PATH = "src/config.py"


def make_finding(
    rule_id: str = "aws-access-key",
    severity: Severity = Severity.HIGH,
    line: int = 1,
    masked_value: str = "AKIA********MPLE",
    file_path: str = FILE_PATH,
    commit: str | None = None,
) -> Finding:
    """Arma un hallazgo con valores por defecto."""
    return Finding(
        rule_id=rule_id,
        severity=severity,
        file_path=file_path,
        line=line,
        masked_value=masked_value,
        commit=commit,
    )


def test_default_detectors_are_regex_and_entropy() -> None:
    detectors = default_detectors()

    assert [type(d) for d in detectors] == [RegexDetector, EntropyDetector]


def test_deduplicate_keeps_everything_when_nothing_repeats() -> None:
    findings = [make_finding(line=1), make_finding(line=2)]

    assert deduplicate(findings) == findings


def test_deduplicate_removes_identical_findings() -> None:
    finding = make_finding()

    assert deduplicate([finding, finding]) == [finding]


def test_deduplicate_drops_low_findings_on_a_line_with_a_known_pattern() -> (
    None
):
    known = make_finding(severity=Severity.HIGH, line=3)
    guess = make_finding(
        rule_id="high-entropy-string", severity=Severity.LOW, line=3
    )

    assert deduplicate([known, guess]) == [known]
    assert deduplicate([guess, known]) == [known]


def test_deduplicate_keeps_low_findings_on_other_lines() -> None:
    known = make_finding(severity=Severity.HIGH, line=3)
    guess = make_finding(
        rule_id="high-entropy-string", severity=Severity.LOW, line=4
    )

    assert deduplicate([known, guess]) == [known, guess]


def test_deduplicate_does_not_mix_files_or_commits() -> None:
    known = make_finding(severity=Severity.HIGH, commit="abc")
    other_file = make_finding(
        rule_id="high-entropy-string",
        severity=Severity.LOW,
        file_path="other.py",
        commit="abc",
    )
    other_commit = make_finding(
        rule_id="high-entropy-string", severity=Severity.LOW, commit="def"
    )

    result = deduplicate([known, other_file, other_commit])

    assert result == [known, other_file, other_commit]


def test_github_token_is_reported_once_with_high_severity() -> None:
    findings = scan_text(
        f"token={GITHUB_TOKEN}", FILE_PATH, default_detectors()
    )

    assert [f.rule_id for f in findings] == ["github-token"]
    assert findings[0].severity == Severity.HIGH


def test_jwt_is_reported_once_and_not_split_by_entropy() -> None:
    findings = scan_text(f"Bearer {JWT_TOKEN}", FILE_PATH, default_detectors())

    assert [f.rule_id for f in findings] == ["jwt"]


def test_unknown_random_token_is_reported_by_entropy() -> None:
    findings = scan_text(f"KEY={RANDOM_TOKEN}", FILE_PATH, default_detectors())

    assert [f.rule_id for f in findings] == ["high-entropy-string"]
    assert findings[0].severity == Severity.LOW


def test_results_are_sorted_by_line() -> None:
    text = f"{RANDOM_TOKEN}\nlimpio\n{GITHUB_TOKEN}\n"

    findings = scan_text(text, FILE_PATH, default_detectors())

    assert [f.line for f in findings] == [1, 3]


def test_ignore_rules_are_applied_at_the_end() -> None:
    text = f"a={AWS_EXAMPLE_KEY}\nb={GITHUB_TOKEN}\n"

    findings = scan_text(text, FILE_PATH, default_detectors(), IgnoreRules())

    assert [f.rule_id for f in findings] == ["github-token"]


def test_ignoring_a_rule_does_not_bring_back_entropy_findings() -> None:
    ignore = IgnoreRules.from_text("rule:jwt")

    findings = scan_text(
        f"Bearer {JWT_TOKEN}", FILE_PATH, default_detectors(), ignore
    )

    assert findings == []


def test_without_ignore_rules_nothing_is_excluded() -> None:
    findings = scan_text(f"a={AWS_EXAMPLE_KEY}", FILE_PATH, [RegexDetector()])

    assert [f.rule_id for f in findings] == ["aws-access-key"]


def test_no_detectors_means_no_findings() -> None:
    assert scan_text(f"a={GITHUB_TOKEN}", FILE_PATH, []) == []
