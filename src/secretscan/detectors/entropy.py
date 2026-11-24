"""Detector de secretos basado en la entropía de Shannon."""

import math
import re
from collections import Counter

from secretscan.detectors.base import Detector
from secretscan.models import Finding, Severity

RULE_ID = "high-entropy-string"
DEFAULT_MIN_LENGTH = 20
DEFAULT_BASE64_THRESHOLD = 4.5
DEFAULT_HEX_THRESHOLD = 3.0

# Largos típicos de hashes en hexadecimal: MD5, SHA-1, SHA-224, SHA-256,
# SHA-384 y SHA-512. Son muy comunes en el código y no son secretos.
HASH_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})

# Texto "tipo token": letras, números y los símbolos de base64 y base64url.
# El relleno ``=`` solo se admite al final, para cortar ``clave=valor``.
CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


def shannon_entropy(text: str) -> float:
    """Calcula la entropía de Shannon de un texto, en bits por carácter.

    Mide qué tan impredecible es el texto. Un texto repetitivo
    (``"aaaa"``) tiene entropía 0, y uno con todos los caracteres
    distintos y bien repartidos tiene la máxima posible.

    Args:
        text: Texto a medir.

    Returns:
        La entropía en bits por carácter. Es 0.0 para un texto vacío.

    Examples:
        >>> shannon_entropy("aaaa")
        0.0
        >>> shannon_entropy("abcd")
        2.0
    """
    if not text:
        return 0.0
    total = len(text)
    return sum(
        count / total * math.log2(total / count)
        for count in Counter(text).values()
    )


class EntropyDetector(Detector):
    """Detector de cadenas aleatorias, sin patrón conocido, por entropía.

    Extrae del texto las cadenas con aspecto de token y marca las que
    tienen una entropía alta. Sus hallazgos son de gravedad baja, porque
    no hay ningún contexto que confirme que se trata de un secreto.
    """

    def __init__(
        self,
        min_length: int = DEFAULT_MIN_LENGTH,
        base64_threshold: float = DEFAULT_BASE64_THRESHOLD,
        hex_threshold: float = DEFAULT_HEX_THRESHOLD,
    ) -> None:
        """Configura el largo mínimo y los umbrales de entropía.

        Args:
            min_length: Largo mínimo de una cadena para analizarla.
            base64_threshold: Entropía mínima para cadenas en general.
            hex_threshold: Entropía mínima para cadenas solo hexadecimales.
                Es más baja porque el hexadecimal tiene solo 16 símbolos.

        Raises:
            ValueError: Si el largo mínimo es menor que 1 o si algún
                umbral no es positivo.
        """
        if min_length < 1:
            raise ValueError("min_length debe ser al menos 1")
        if base64_threshold <= 0 or hex_threshold <= 0:
            raise ValueError("los umbrales de entropía deben ser positivos")
        self._min_length = min_length
        self._base64_threshold = base64_threshold
        self._hex_threshold = hex_threshold

    def detect(self, text: str, file_path: str) -> list[Finding]:
        """Busca cadenas de alta entropía, línea por línea.

        Args:
            text: Contenido a analizar, posiblemente de varias líneas.
            file_path: Ruta del archivo de origen, para informarla en
                cada hallazgo.

        Returns:
            Lista de hallazgos de gravedad baja, con el valor ya
            enmascarado. Está vacía si no se encontró nada.
        """
        findings: list[Finding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for match in CANDIDATE.finditer(line):
                token = match.group()
                if self._is_secret(token):
                    findings.append(
                        Finding.from_secret(
                            secret=token,
                            rule_id=RULE_ID,
                            severity=Severity.LOW,
                            file_path=file_path,
                            line=line_number,
                        )
                    )
        return findings

    def _is_secret(self, token: str) -> bool:
        """Indica si una cadena parece un secreto por su entropía."""
        if len(token) < self._min_length or token.isdigit():
            return False
        is_hex = HEX_ONLY.fullmatch(token) is not None
        if is_hex and len(token) in HASH_LENGTHS:
            return False
        threshold = self._hex_threshold if is_hex else self._base64_threshold
        return shannon_entropy(token) >= threshold
