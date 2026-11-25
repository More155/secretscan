"""Tests de las reglas regex incluidas por defecto en secretscan."""

import pytest

from secretscan.detectors.regex import DEFAULT_RULES, RegexDetector
from secretscan.models import Severity

# Todos los secretos se arman con fragmentos para que el repositorio no
# contenga claves completas. Son valores falsos o de ejemplo.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
GITHUB_PAT = "github_pat_" + "A1" * 41
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
STRIPE_KEY = "sk_" + "live_0123456789abcdefghijklmn"
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
DB_PASSWORD = "s3cr3t" + "P4ssw0rd"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    + "."
    + "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    + "."
    + "FAKEsignature_0123456789"
)
FILE_PATH = "src/config.py"

DETECTION_CASES = [
    pytest.param(
        f'aws_secret_access_key = "{AWS_SECRET}"',
        "aws-secret-key",
        Severity.MEDIUM,
        "wJal********EKEY",
        id="aws-secret-key",
    ),
    pytest.param(
        f"GITHUB_TOKEN={GITHUB_TOKEN}",
        "github-token",
        Severity.HIGH,
        "ghp_********wxyz",
        id="github-token",
    ),
    pytest.param(
        f"token = {GITHUB_PAT}",
        "github-token",
        Severity.HIGH,
        "gith********A1A1",
        id="github-fine-grained-token",
    ),
    pytest.param(
        f"SLACK_TOKEN={SLACK_TOKEN}",
        "slack-token",
        Severity.HIGH,
        "xoxb********uvwx",
        id="slack-token",
    ),
    pytest.param(
        f"STRIPE_KEY={STRIPE_KEY}",
        "stripe-secret-key",
        Severity.HIGH,
        "sk_l********klmn",
        id="stripe-secret-key",
    ),
    pytest.param(
        PRIVATE_KEY_HEADER,
        "private-key",
        Severity.HIGH,
        "----********----",
        id="private-key",
    ),
    pytest.param(
        f'DATABASE_URL = "postgresql://admin:{DB_PASSWORD}@db.example.com/app"',
        "database-url",
        Severity.MEDIUM,
        "********",
        id="database-url",
    ),
    pytest.param(
        f"Authorization: Bearer {JWT_TOKEN}",
        "jwt",
        Severity.MEDIUM,
        "eyJh********6789",
        id="jwt",
    ),
]

NEGATIVE_CASES = [
    pytest.param(AWS_SECRET, id="aws-secret-without-context"),
    pytest.param("ghp_" + "abc", id="github-token-too-short"),
    pytest.param("xoxz-" + "123456789012-abcdefghijkl", id="slack-wrong-type"),
    pytest.param(
        "sk_" + "test_0123456789abcdefghijklmn", id="stripe-test-key"
    ),
    pytest.param("-----BEGIN " + "PUBLIC KEY-----", id="public-key"),
    pytest.param(
        "postgresql://admin@db.example.com/app", id="database-url-no-password"
    ),
    pytest.param(JWT_TOKEN.rsplit(".", 1)[0], id="jwt-without-signature"),
]

ALL_SECRETS_LINES = [
    f"aws_access_key_id = {AWS_KEY}",
    f'aws_secret_access_key = "{AWS_SECRET}"',
    f"GITHUB_TOKEN={GITHUB_TOKEN}",
    f"SLACK_TOKEN={SLACK_TOKEN}",
    f"STRIPE_KEY={STRIPE_KEY}",
    PRIVATE_KEY_HEADER,
    f"DATABASE_URL=postgresql://admin:{DB_PASSWORD}@db.example.com/app",
    f"Authorization: Bearer {JWT_TOKEN}",
]


@pytest.mark.parametrize(
    ("text", "rule_id", "severity", "masked_value"), DETECTION_CASES
)
def test_detects_each_secret_type(
    text: str, rule_id: str, severity: Severity, masked_value: str
) -> None:
    findings = RegexDetector().detect(text, FILE_PATH)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == rule_id
    assert finding.severity == severity
    assert finding.masked_value == masked_value


@pytest.mark.parametrize("text", NEGATIVE_CASES)
def test_near_misses_are_not_detected(text: str) -> None:
    assert RegexDetector().detect(text, FILE_PATH) == []


def test_all_rules_work_together_without_overlap() -> None:
    text = "\n".join(ALL_SECRETS_LINES)

    findings = RegexDetector().detect(text, FILE_PATH)

    assert [f.rule_id for f in findings] == [
        "aws-access-key",
        "aws-secret-key",
        "github-token",
        "slack-token",
        "stripe-secret-key",
        "private-key",
        "database-url",
        "jwt",
    ]
    assert [f.line for f in findings] == list(range(1, 9))


def test_default_rules_cover_at_least_eight_types() -> None:
    rule_ids = {rule.rule_id for rule in DEFAULT_RULES}

    assert len(rule_ids) == len(DEFAULT_RULES)
    assert len(rule_ids) >= 8


def test_no_secret_appears_in_any_finding() -> None:
    text = "\n".join(ALL_SECRETS_LINES)
    secrets = [
        AWS_KEY,
        AWS_SECRET,
        GITHUB_TOKEN,
        SLACK_TOKEN,
        STRIPE_KEY,
        PRIVATE_KEY_HEADER,
        DB_PASSWORD,
        JWT_TOKEN,
    ]

    findings = RegexDetector().detect(text, FILE_PATH)

    dumped = "".join(f.model_dump_json() + repr(f) for f in findings)
    for secret in secrets:
        assert secret not in dumped


@pytest.mark.parametrize(
    "text",
    [
        "postgresql://admin:${DB_PASSWORD}@db.example.com/app",
        "postgresql://admin:$DB_PASSWORD@db.example.com/app",
        'url = f"postgresql://admin:{DB_PASSWORD}@db.example.com/app"',
        "mysql://admin:{{ password }}@db.example.com/app",
        "postgresql://admin:<password>@db.example.com/app",
        "postgresql://admin:%s@db.example.com/app",
        "postgresql://admin:%(password)s@db.example.com/app",
    ],
    ids=[
        "shell-braces",
        "shell-variable",
        "python-fstring",
        "jinja-template",
        "angle-brackets",
        "printf-placeholder",
        "python-format",
    ],
)
def test_database_url_placeholders_are_not_detected(text: str) -> None:
    assert RegexDetector().detect(text, FILE_PATH) == []


@pytest.mark.parametrize(
    "password",
    [DB_PASSWORD, "p{ss}word123", "pa$$word99", "pass<1>word", "pa%ss1234"],
    ids=["plain", "brace-inside", "dollar-inside", "angle-inside", "percent"],
)
def test_database_url_with_special_characters_inside_is_detected(
    password: str,
) -> None:
    text = f"postgresql://admin:{password}@db.example.com/app"

    findings = RegexDetector().detect(text, FILE_PATH)

    assert [f.rule_id for f in findings] == ["database-url"]
    assert findings[0].severity == Severity.MEDIUM
    assert password not in findings[0].model_dump_json()
