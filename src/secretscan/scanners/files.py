"""Escáner que recorre una carpeta (o un archivo) y busca secretos."""

import os
from collections.abc import Iterator, Sequence
from pathlib import Path

from secretscan.detectors.base import Detector
from secretscan.ignore import IGNORE_FILE_NAME, IgnoreRules
from secretscan.models import Finding
from secretscan.scanners.text import default_detectors, scan_text

MAX_FILE_SIZE = 1_000_000
BINARY_CHECK_BYTES = 8192
DEFAULT_IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
    }
)


class FileScanner:
    """Recorre archivos de texto y busca secretos con los detectores.

    Se saltea las carpetas ignoradas, los enlaces simbólicos, los
    archivos binarios, los que superan el tamaño máximo y los que no se
    pueden leer. Los archivos salteados no generan error ni aviso.
    """

    def __init__(
        self,
        detectors: Sequence[Detector] | None = None,
        ignore: IgnoreRules | None = None,
        max_file_size: int = MAX_FILE_SIZE,
        ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
    ) -> None:
        """Configura el escáner.

        Args:
            detectors: Detectores a aplicar. Por defecto, regex y entropía.
            ignore: Exclusiones. Si es ``None``, se lee el archivo
                ``.secretsignore`` de la carpeta que se escanea (si
                existe), más los valores de ejemplo por defecto.
            max_file_size: Tamaño máximo, en bytes, de los archivos a
                analizar.
            ignored_dirs: Nombres de carpetas que no se recorren.
        """
        self._detectors = (
            list(detectors) if detectors is not None else default_detectors()
        )
        self._ignore = ignore
        self._max_file_size = max_file_size
        self._ignored_dirs = ignored_dirs

    def scan(self, path: Path | str) -> list[Finding]:
        """Escanea una carpeta (de forma recursiva) o un archivo.

        Las rutas de los hallazgos son relativas a la carpeta escaneada
        (o a la carpeta del archivo), con ``/`` como separador.

        Args:
            path: Carpeta o archivo a escanear.

        Returns:
            Los hallazgos, ordenados por archivo y por línea.

        Raises:
            FileNotFoundError: Si la ruta no existe.
        """
        root = Path(path)
        if not root.exists():
            raise FileNotFoundError(f"No existe la ruta: {root}")
        base = root if root.is_dir() else root.parent
        ignore = self._ignore
        if ignore is None:
            ignore = IgnoreRules.from_file(base / IGNORE_FILE_NAME)

        files = self._walk(root) if root.is_dir() else iter([root])
        findings: list[Finding] = []
        for file in files:
            relative_path = file.relative_to(base).as_posix()
            if ignore.is_path_ignored(relative_path):
                continue
            text = self._read_text(file)
            if text is None:
                continue
            findings.extend(
                scan_text(text, relative_path, self._detectors, ignore)
            )
        return findings

    def _walk(self, root: Path) -> Iterator[Path]:
        """Recorre una carpeta en orden alfabético, salteando lo ignorado."""
        for dir_path, dir_names, file_names in os.walk(root):
            dir_names[:] = sorted(
                name for name in dir_names if name not in self._ignored_dirs
            )
            for name in sorted(file_names):
                file = Path(dir_path) / name
                if not file.is_symlink():
                    yield file

    def _read_text(self, file: Path) -> str | None:
        """Lee un archivo como texto, o devuelve ``None`` si hay que saltearlo.

        Se saltean los archivos que no se pueden leer, los que superan el
        tamaño máximo y los binarios (los que tienen un byte nulo al
        principio).
        """
        try:
            if file.stat().st_size > self._max_file_size:
                return None
            data = file.read_bytes()
        except OSError:
            return None
        if b"\x00" in data[:BINARY_CHECK_BYTES]:
            return None
        return data.decode("utf-8", errors="replace")
