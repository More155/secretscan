"""Tests de secretscan.detectors.entropy."""

import pytest

from secretscan.detectors.base import Detector
from secretscan.detectors.entropy import EntropyDetector, shannon_entropy
from secretscan.models import Severity

# Cadena aleatoria de 40 caracteres, armada con fragmentos.
TOKEN = "Na1Hedcm4pMbXDuCL1mH" + "oOsFaQfDPrAJ71fTquWo"
TOKEN_MASKED = "Na1H********quWo"
FILE_PATH = "src/config.py"


@pytest.fixture
def detector() -> EntropyDetector:
    """Detector con la configuración por defecto."""
    return EntropyDetector()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0.0),
        ("aaaa", 0.0),
        ("ab", 1.0),
        ("aabb", 1.0),
        ("abcd", 2.0),
        ("abcdefgh", 3.0),
    ],
)
def test_shannon_entropy_known_values(text: str, expected: float) -> None:
    assert shannon_entropy(text) == pytest.approx(expected)


def test_random_text_has_more_entropy_than_repetitive_text() -> None:
    assert shannon_entropy(TOKEN) > shannon_entropy("a" * len(TOKEN))


def test_entropy_detector_is_a_detector(detector: EntropyDetector) -> None:
    assert isinstance(detector, Detector)


@pytest.mark.parametrize(
    "text",
    [TOKEN, f'api_key = "{TOKEN}"', f"API_KEY={TOKEN}"],
    ids=["alone", "quoted", "key-value"],
)
def test_detects_random_token(detector: EntropyDetector, text: str) -> None:
    findings = detector.detect(text, FILE_PATH)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "high-entropy-string"
    assert finding.severity == Severity.LOW
    assert finding.file_path == FILE_PATH
    assert finding.line == 1
    assert finding.masked_value == TOKEN_MASKED


def test_reports_the_correct_line_number(detector: EntropyDetector) -> None:
    text = f"import os\n\nTOKEN = '{TOKEN}'\nprint('hola')\n"

    findings = detector.detect(text, FILE_PATH)

    assert [f.line for f in findings] == [3]


def test_detects_multiple_tokens(detector: EntropyDetector) -> None:
    text = f"{TOKEN} {TOKEN}\nsin secretos\n{TOKEN}"

    findings = detector.detect(text, FILE_PATH)

    assert [f.line for f in findings] == [1, 1, 3]


def test_detects_hex_that_is_not_a_hash(detector: EntropyDetector) -> None:
    findings = detector.detect("e3b0c44298fc1c149afbf4c8996fb9", FILE_PATH)

    assert len(findings) == 1
    assert findings[0].masked_value == "e3b0********6fb9"


@pytest.mark.parametrize(
    "text",
    [
        "a" * 40,
        "xyz" * 8,
        "ab" * 15,
        "this_is_a_very_long_variable_name_for_testing",
        "calculateTotalPriceWithDiscountAndTax",
        "src/secretscan/detectors/entropy",
        "Esta es una línea normal de texto con muchas palabras comunes",
        "12345678901234567890123456789012",
        TOKEN[:14],
        "",
    ],
    ids=[
        "same-character",
        "repeated-pattern",
        "low-entropy-hex",
        "snake-case-name",
        "camel-case-name",
        "file-path",
        "plain-text",
        "only-digits",
        "too-short",
        "empty",
    ],
)
def test_ordinary_text_is_not_detected(
    detector: EntropyDetector, text: str
) -> None:
    assert detector.detect(text, FILE_PATH) == []


@pytest.mark.parametrize(
    "text",
    [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "123e4567-e89b-12d3-a456-426614174000",
    ],
    ids=["md5", "sha1", "sha256", "uuid"],
)
def test_hashes_and_uuids_are_not_detected(
    detector: EntropyDetector, text: str
) -> None:
    assert detector.detect(text, FILE_PATH) == []


def test_lower_threshold_detects_more() -> None:
    text = "xyz" * 8

    assert EntropyDetector().detect(text, FILE_PATH) == []
    assert EntropyDetector(base64_threshold=1.0).detect(text, FILE_PATH)


def test_higher_min_length_detects_less() -> None:
    assert EntropyDetector(min_length=50).detect(TOKEN, FILE_PATH) == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"min_length": 0},
        {"base64_threshold": 0},
        {"hex_threshold": -1.0},
    ],
    ids=["min-length", "base64-threshold", "hex-threshold"],
)
def test_invalid_configuration_is_rejected(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        EntropyDetector(**kwargs)


def test_secret_never_appears_in_findings(detector: EntropyDetector) -> None:
    findings = detector.detect(f"key={TOKEN}", FILE_PATH)

    assert findings
    for finding in findings:
        assert TOKEN not in finding.model_dump_json()
        assert TOKEN not in repr(finding)
