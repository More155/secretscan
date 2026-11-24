"""Exclusiones: archivo ``.secretsignore`` y valores de ejemplo conocidos."""

from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Self

from secretscan.models import Finding

IGNORE_FILE_NAME = ".secretsignore"
RULE_PREFIX = "rule:"
VALUE_PREFIX = "value:"

# Valores de ejemplo de la documentación oficial de AWS, ya enmascarados
# (``AKIAIOSFODNN7EXAMPLE`` y ``wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY``).
# No son credenciales reales, pero aparecen en miles de repositorios.
DEFAULT_IGNORED_VALUES = frozenset({"AKIA********MPLE", "wJal********EKEY"})


@dataclass(frozen=True)
class IgnoreRules:
    """Conjunto de exclusiones que se aplican a los hallazgos.

    Se puede construir a mano o leyendo un archivo ``.secretsignore``,
    donde cada línea puede ser:

    * Un comentario (empieza con ``#``) o una línea en blanco.
    * ``rule:<id>``: ignora todos los hallazgos de esa regla.
    * ``value:<valor enmascarado>``: ignora los hallazgos con ese valor
      enmascarado (por ejemplo ``value:AKIA********MPLE``).
    * Cualquier otra cosa es un patrón de ruta (ver ``is_path_ignored``).

    Attributes:
        paths: Patrones de ruta a ignorar.
        rules: Identificadores de reglas a ignorar.
        values: Valores enmascarados a ignorar.
    """

    paths: tuple[str, ...] = ()
    rules: frozenset[str] = frozenset()
    values: frozenset[str] = DEFAULT_IGNORED_VALUES

    @classmethod
    def from_text(cls, text: str, *, use_defaults: bool = True) -> Self:
        """Crea las exclusiones a partir del texto de un ``.secretsignore``.

        Args:
            text: Contenido del archivo, una exclusión por línea.
            use_defaults: Si es verdadero, suma los valores de ejemplo
                conocidos (``DEFAULT_IGNORED_VALUES``).

        Returns:
            Las exclusiones leídas, sin comentarios ni líneas vacías.
        """
        paths: list[str] = []
        rules: set[str] = set()
        values: set[str] = set(DEFAULT_IGNORED_VALUES if use_defaults else ())
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(RULE_PREFIX):
                rule_id = line.removeprefix(RULE_PREFIX).strip()
                if rule_id:
                    rules.add(rule_id)
            elif line.startswith(VALUE_PREFIX):
                value = line.removeprefix(VALUE_PREFIX).strip()
                if value:
                    values.add(value)
            else:
                paths.append(line)
        return cls(tuple(paths), frozenset(rules), frozenset(values))

    @classmethod
    def from_file(cls, path: Path | str, *, use_defaults: bool = True) -> Self:
        """Crea las exclusiones leyendo un archivo ``.secretsignore``.

        Si el archivo no existe, devuelve solo las exclusiones por defecto.

        Args:
            path: Ruta del archivo ``.secretsignore``.
            use_defaults: Si es verdadero, suma los valores de ejemplo
                conocidos.

        Returns:
            Las exclusiones leídas del archivo.
        """
        file = Path(path)
        text = ""
        if file.is_file():
            text = file.read_text(encoding="utf-8", errors="replace")
        return cls.from_text(text, use_defaults=use_defaults)

    def is_path_ignored(self, file_path: str) -> bool:
        """Indica si una ruta coincide con algún patrón de ruta.

        Reglas de los patrones:

        * ``*.md``: sin ``/``, se compara con el nombre del archivo, en
          cualquier carpeta.
        * ``docs/``: con ``/`` al final, ignora esa carpeta. Si no tiene
          otra ``/``, la carpeta puede estar en cualquier nivel.
        * ``tests/fixtures/*``: con ``/`` en el medio, se compara con la
          ruta completa desde la raíz. El ``*`` también cruza carpetas.

        Args:
            file_path: Ruta relativa del archivo. Se aceptan separadores de
                Windows y un ``./`` inicial.

        Returns:
            Verdadero si algún patrón coincide.
        """
        path = file_path.replace("\\", "/").removeprefix("./")
        return any(_matches(pattern, path) for pattern in self.paths)

    def is_ignored(self, finding: Finding) -> bool:
        """Indica si un hallazgo debe excluirse.

        Args:
            finding: El hallazgo a evaluar.

        Returns:
            Verdadero si su regla, su valor enmascarado o su ruta están
            excluidos.
        """
        return (
            finding.rule_id in self.rules
            or finding.masked_value in self.values
            or self.is_path_ignored(finding.file_path)
        )

    def filter(self, findings: Iterable[Finding]) -> list[Finding]:
        """Descarta los hallazgos excluidos.

        Args:
            findings: Hallazgos a filtrar.

        Returns:
            Los hallazgos que no están excluidos, en el mismo orden.
        """
        return [f for f in findings if not self.is_ignored(f)]


def _matches(pattern: str, path: str) -> bool:
    """Indica si un patrón de ruta coincide con una ruta ya normalizada."""
    pattern = pattern.replace("\\", "/").removeprefix("./")
    if pattern.endswith("/"):
        folder = pattern.rstrip("/")
        if not folder:
            return False
        if "/" in folder:
            return path.startswith(folder + "/")
        return folder in path.split("/")[:-1]
    if "/" in pattern:
        return fnmatchcase(path, pattern.removeprefix("/"))
    return fnmatchcase(path.rsplit("/", 1)[-1], pattern)
