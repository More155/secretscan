"""Detector de secretos basado en expresiones regulares."""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from secretscan.detectors.base import Detector
from secretscan.models import Finding, Severity


@dataclass(frozen=True)
class RegexRule:
    """Regla de detección basada en una expresión regular.

    Attributes:
        rule_id: Identificador de la regla (por ejemplo ``aws-access-key``).
        severity: Gravedad de los hallazgos de esta regla.
        pattern: Expresión regular, como texto, que identifica el secreto.
        secret_group: Grupo de la expresión que contiene el secreto. Con 0
            (el valor por defecto), el secreto es toda la coincidencia.
    """

    rule_id: str
    severity: Severity
    pattern: str
    secret_group: int = 0


AWS_ACCESS_KEY = RegexRule(
    rule_id="aws-access-key",
    severity=Severity.HIGH,
    pattern=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
)

# La clave secreta de AWS no tiene prefijo, así que solo se detecta si está
# asignada a un nombre que la delata (por ejemplo ``aws_secret_access_key``).
AWS_SECRET_KEY = RegexRule(
    rule_id="aws-secret-key",
    severity=Severity.MEDIUM,
    pattern=(
        r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?"
        r"([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
    ),
    secret_group=1,
)

GITHUB_TOKEN = RegexRule(
    rule_id="github-token",
    severity=Severity.HIGH,
    pattern=(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}"
        r"|github_pat_[A-Za-z0-9_]{82})\b"
    ),
)

SLACK_TOKEN = RegexRule(
    rule_id="slack-token",
    severity=Severity.HIGH,
    pattern=r"\bxox[abprs]-[0-9A-Za-z-]{10,}",
)

# Solo claves "live": las de prueba (sk_test_) no dan acceso real.
STRIPE_SECRET_KEY = RegexRule(
    rule_id="stripe-secret-key",
    severity=Severity.HIGH,
    pattern=r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,99}\b",
)

# Como se analiza línea por línea, se detecta el encabezado de la clave.
PRIVATE_KEY = RegexRule(
    rule_id="private-key",
    severity=Severity.HIGH,
    pattern=(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?"
        r"PRIVATE KEY(?: BLOCK)?-----"
    ),
)

# El secreto es solo la contraseña (grupo 1) de la URL. Se ignoran las
# contraseñas que empiezan con $, {, < o %: son placeholders como
# ${DB_PASSWORD}, {password}, <password> o %s, no contraseñas reales.
DATABASE_URL = RegexRule(
    rule_id="database-url",
    severity=Severity.MEDIUM,
    pattern=(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?"
        r"|amqps?)://[^\s:/@\"']+:([^\s@\"'${<%][^\s@\"']*)@"
    ),
    secret_group=1,
)

JWT = RegexRule(
    rule_id="jwt",
    severity=Severity.MEDIUM,
    pattern=(
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{10,}"
    ),
)

DEFAULT_RULES: tuple[RegexRule, ...] = (
    AWS_ACCESS_KEY,
    AWS_SECRET_KEY,
    GITHUB_TOKEN,
    SLACK_TOKEN,
    STRIPE_SECRET_KEY,
    PRIVATE_KEY,
    DATABASE_URL,
    JWT,
)


class RegexDetector(Detector):
    """Detector que aplica una lista de reglas regex línea por línea."""

    def __init__(self, rules: Sequence[RegexRule] = DEFAULT_RULES) -> None:
        """Compila las reglas una sola vez, al crear el detector.

        Args:
            rules: Reglas a aplicar. Por defecto, las reglas incluidas.
        """
        self._compiled = [(rule, re.compile(rule.pattern)) for rule in rules]

    def detect(self, text: str, file_path: str) -> list[Finding]:
        """Busca coincidencias de cada regla, línea por línea.

        Args:
            text: Contenido a analizar, posiblemente de varias líneas.
            file_path: Ruta del archivo de origen, para informarla en
                cada hallazgo.

        Returns:
            Lista de hallazgos con el secreto ya enmascarado. Está vacía
            si no se encontró nada.
        """
        findings: list[Finding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for rule, regex in self._compiled:
                for match in regex.finditer(line):
                    findings.append(
                        Finding.from_secret(
                            secret=match.group(rule.secret_group),
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            file_path=file_path,
                            line=line_number,
                        )
                    )
        return findings
