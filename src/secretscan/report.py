"""Reportes de hallazgos: JSON para programas y texto para la consola."""

import json
import re
from collections.abc import Sequence

from secretscan.models import Finding, Severity

SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
SEVERITY_LABEL_WIDTH = 6
SHORT_COMMIT_LENGTH = 7
NO_FINDINGS_MESSAGE = "No secrets found."

_COLORS = {
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def summarize(findings: Sequence[Finding]) -> dict[str, int]:
    """Cuenta los hallazgos de cada gravedad.

    Args:
        findings: Hallazgos a contar.

    Returns:
        Un diccionario con las tres gravedades (``high``, ``medium`` y
        ``low``), incluso las que tienen cero hallazgos.
    """
    counts = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def to_json(findings: Sequence[Finding], indent: int | None = 2) -> str:
    """Genera el reporte en JSON, con un esquema fijo.

    El resultado tiene siempre las mismas claves: ``total``,
    ``by_severity`` y ``findings``. Cada hallazgo incluye ``rule_id``,
    ``severity``, ``file_path``, ``line``, ``masked_value``, ``commit``,
    ``author`` y ``date``. Los campos del historial valen ``null`` cuando
    no aplican. Como un ``Finding`` solo guarda el valor enmascarado, el
    reporte nunca contiene un secreto completo.

    Args:
        findings: Hallazgos a incluir.
        indent: Sangría del JSON. Con ``None`` sale en una sola línea.

    Returns:
        El reporte como texto JSON.
    """
    payload = {
        "total": len(findings),
        "by_severity": summarize(findings),
        "findings": [finding.model_dump(mode="json") for finding in findings],
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False)


def to_text(findings: Sequence[Finding], *, color: bool = False) -> str:
    """Genera el reporte en texto, pensado para leerse en la consola.

    Cada hallazgo ocupa una línea con la ubicación, la gravedad, la regla
    y el valor enmascarado. En los escaneos de historial se agrega el
    commit, el autor y la fecha. Al final hay una línea de resumen. Los
    caracteres de control (por ejemplo, secuencias de escape en el nombre
    de un archivo) se reemplazan por ``?`` para que no puedan alterar la
    terminal.

    Args:
        findings: Hallazgos a mostrar.
        color: Si es verdadero, colorea la gravedad con códigos ANSI.

    Returns:
        El reporte como texto, sin salto de línea final.
    """
    if not findings:
        return NO_FINDINGS_MESSAGE

    locations = [f"{_clean(f.file_path)}:{f.line}" for f in findings]
    rules = [_clean(f.rule_id) for f in findings]
    location_width = max(len(location) for location in locations)
    rule_width = max(len(rule) for rule in rules)

    lines = []
    for finding, location, rule in zip(
        findings, locations, rules, strict=True
    ):
        label = finding.severity.value.upper().ljust(SEVERITY_LABEL_WIDTH)
        if color:
            label = f"{_COLORS[finding.severity]}{label}{_RESET}"
        line = (
            f"{location.ljust(location_width)}  {label}  "
            f"{rule.ljust(rule_width)}  {_clean(finding.masked_value)}"
        )
        lines.append(line + _history_suffix(finding))
    lines.extend(["", _summary_line(findings)])
    return "\n".join(lines)


def _history_suffix(finding: Finding) -> str:
    """Devuelve ``[commit autor fecha]`` si el hallazgo es del historial."""
    if finding.commit is None:
        return ""
    parts = [_clean(finding.commit[:SHORT_COMMIT_LENGTH])]
    if finding.author is not None:
        parts.append(_clean(finding.author))
    if finding.date is not None:
        parts.append(finding.date.date().isoformat())
    return "  [" + " ".join(parts) + "]"


def _summary_line(findings: Sequence[Finding]) -> str:
    """Arma la línea de resumen, por ejemplo ``2 findings (1 high, 1 low)``."""
    counts = summarize(findings)
    parts = [
        f"{counts[s.value]} {s.value}"
        for s in SEVERITY_ORDER
        if counts[s.value]
    ]
    noun = "finding" if len(findings) == 1 else "findings"
    return f"{len(findings)} {noun} ({', '.join(parts)})"


def _clean(text: str) -> str:
    """Reemplaza los caracteres de control por ``?``."""
    return _CONTROL_CHARS.sub("?", text)
