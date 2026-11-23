"""Tests de secretscan.detectors.regex."""

import pytest

from secretscan.detectors.base import Detector
from secretscan.detectors.regex import RegexDetector, RegexRule
from secretscan.models import Severity

# Armado con fragmentos para que no quede una clave completa en el repo.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_TEMP_KEY = "ASIA" + "IOSFODNN7EXAMPLE"
FILE_PATH = "src/config.py"


@pytest.fixture
def detector() -> RegexDetector:
    """Detector con las reglas por defecto."""
    return RegexDetector()


def test_regex_detector_is_a_detector(detector: RegexDetector) -> None:
    assert isinstance(detector, Detector)


def test_detects_aws_key_in_a_line(detector: RegexDetector) -> None:
    findings = detector.detect(f'aws_key = "{AWS_KEY}"', FILE_PATH)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "aws-access-key"
    assert finding.severity == Severity.HIGH
    assert finding.file_path == FILE_PATH
    assert finding.line == 1
    assert finding.masked_value == "AKIA********MPLE"


def test_detects_temporary_aws_key(detector: RegexDetector) -> None:
    findings = detector.detect(f"key={AWS_TEMP_KEY}", FILE_PATH)

    assert len(findings) == 1
    assert findings[0].masked_value == "ASIA********MPLE"


def test_reports_the_correct_line_number(detector: RegexDetector) -> None:
    text = "\n".join(["import os", "", f'KEY = "{AWS_KEY}"', "print('hola')"])

    findings = detector.detect(text, FILE_PATH)

    assert [f.line for f in findings] == [3]


def test_line_numbers_with_windows_line_endings(
    detector: RegexDetector,
) -> None:
    text = f"primera\r\nsegunda\r\n{AWS_KEY}\r\n"

    findings = detector.detect(text, FILE_PATH)

    assert [f.line for f in findings] == [3]


def test_detects_multiple_keys(detector: RegexDetector) -> None:
    text = f"{AWS_KEY} {AWS_TEMP_KEY}\nsin secretos\n{AWS_KEY}"

    findings = detector.detect(text, FILE_PATH)

    assert [f.line for f in findings] == [1, 1, 3]


def test_clean_code_has_no_findings(detector: RegexDetector) -> None:
    text = "def suma(a, b):\n    return a + b\n"

    assert detector.detect(text, FILE_PATH) == []


def test_empty_text_has_no_findings(detector: RegexDetector) -> None:
    assert detector.detect("", FILE_PATH) == []


@pytest.mark.parametrize(
    "text",
    [
        AWS_KEY[:-1],
        AWS_KEY + "X",
        AWS_KEY.lower(),
        "x" + AWS_KEY,
    ],
    ids=["too-short", "too-long", "lowercase", "glued-to-letters"],
)
def test_near_misses_are_not_detected(
    detector: RegexDetector, text: str
) -> None:
    assert detector.detect(text, FILE_PATH) == []


def test_accepts_custom_rules() -> None:
    rule = RegexRule(
        rule_id="demo-token",
        severity=Severity.LOW,
        pattern=r"DEMO-[0-9]{4}",
    )
    custom = RegexDetector([rule])

    findings = custom.detect(f"token DEMO-1234 y {AWS_KEY}", FILE_PATH)

    assert len(findings) == 1
    assert findings[0].rule_id == "demo-token"
    assert findings[0].severity == Severity.LOW
    assert findings[0].masked_value == "********"


def test_secret_never_appears_in_findings(detector: RegexDetector) -> None:
    findings = detector.detect(f"key={AWS_KEY}", FILE_PATH)

    assert findings
    for finding in findings:
        assert AWS_KEY not in finding.model_dump_json()
        assert AWS_KEY not in repr(finding)
