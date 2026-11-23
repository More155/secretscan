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
    """

    rule_id: str
    severity: Severity
    pattern: str


AWS_ACCESS_KEY = RegexRule(
    rule_id="aws-access-key",
    severity=Severity.HIGH,
    pattern=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
)

DEFAULT_RULES: tuple[RegexRule, ...] = (AWS_ACCESS_KEY,)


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
                            secret=match.group(),
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            file_path=file_path,
                            line=line_number,
                        )
                    )
        return findings