"""Análisis de un texto con varios detectores, compartido por los escáneres."""

from collections.abc import Iterable, Sequence

from secretscan.detectors.base import Detector
from secretscan.detectors.entropy import EntropyDetector
from secretscan.detectors.regex import RegexDetector
from secretscan.ignore import IgnoreRules
from secretscan.models import Finding, Severity


def default_detectors() -> list[Detector]:
    """Crea los detectores que se usan por defecto.

    Returns:
        Un detector de regex y uno de entropía, con su configuración
        por defecto.
    """
    return [RegexDetector(), EntropyDetector()]


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    """Elimina los hallazgos repetidos o redundantes.

    Un mismo secreto puede ser encontrado por más de un detector (por
    ejemplo, un token de GitHub lo detecta el regex y también la
    entropía). Se aplican dos reglas:

    * Si una línea ya tiene un hallazgo de gravedad media o alta (un
      patrón conocido), se descartan los de gravedad baja de esa misma
      línea, porque son solo una suposición por entropía.
    * Los hallazgos idénticos (misma regla, línea y valor enmascarado)
      se reducen a uno.

    Args:
        findings: Hallazgos de uno o varios detectores.

    Returns:
        Los hallazgos restantes, en el mismo orden en que llegaron.
    """
    items = list(findings)
    known_lines = {
        (f.file_path, f.line, f.commit)
        for f in items
        if f.severity != Severity.LOW
    }
    seen: set[tuple[str, int, str | None, str, str]] = set()
    result: list[Finding] = []
    for finding in items:
        line_key = (finding.file_path, finding.line, finding.commit)
        if finding.severity == Severity.LOW and line_key in known_lines:
            continue
        key = (*line_key, finding.rule_id, finding.masked_value)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result


def scan_text(
    text: str,
    file_path: str,
    detectors: Sequence[Detector],
    ignore: IgnoreRules | None = None,
) -> list[Finding]:
    """Analiza un texto con todos los detectores y limpia el resultado.

    Pasos: corre cada detector, elimina duplicados, ordena por línea y,
    al final, descarta lo que indiquen las exclusiones. Se deduplica antes
    de excluir para que, al ignorar una regla, no reaparezcan sus
    coincidencias como hallazgos de entropía.

    Args:
        text: Contenido a analizar.
        file_path: Ruta de origen, para informarla en cada hallazgo.
        detectors: Detectores a aplicar.
        ignore: Exclusiones a aplicar. Si es ``None``, no se excluye nada.

    Returns:
        Los hallazgos ordenados por número de línea.
    """
    findings: list[Finding] = []
    for detector in detectors:
        findings.extend(detector.detect(text, file_path))
    findings = sorted(deduplicate(findings), key=lambda f: f.line)
    if ignore is not None:
        findings = ignore.filter(findings)
    return findings
