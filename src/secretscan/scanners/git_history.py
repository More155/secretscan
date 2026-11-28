"""Escáner que recorre el historial de Git y busca secretos agregados."""

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from git import (
    GitCommandError,
    InvalidGitRepositoryError,
    NoSuchPathError,
    Repo,
)

from secretscan.detectors.base import Detector
from secretscan.ignore import IGNORE_FILE_NAME, IgnoreRules
from secretscan.models import Finding
from secretscan.scanners.files import DEFAULT_IGNORED_DIRS, MAX_FILE_SIZE
from secretscan.scanners.text import default_detectors, scan_text

# Cada commit empieza con una línea que arranca con un byte nulo (algo que
# no puede aparecer en el diff de un archivo de texto), seguido de hash,
# fecha de autoría (ISO 8601) y nombre del autor.
LOG_FORMAT = "%x00%H%x00%aI%x00%an"

_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
# Separadores de línea que ``str.splitlines`` reconoce además de ``\n``.
# Se reemplazan para que cada línea agregada siga siendo una sola línea.
_LINE_BREAKS = re.compile(r"[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_SIMPLE_ESCAPES = {
    ord("a"): 7,
    ord("b"): 8,
    ord("f"): 12,
    ord("n"): 10,
    ord("r"): 13,
    ord("t"): 9,
    ord("v"): 11,
    ord('"'): 34,
    ord("\\"): 92,
}
_OCTAL_DIGITS = b"01234567"


class GitHistoryError(Exception):
    """Error al leer el historial: no es un repositorio o la rama no existe."""


@dataclass(frozen=True)
class CommitInfo:
    """Datos de un commit que se informan en los hallazgos.

    Attributes:
        sha: Hash completo del commit.
        author: Nombre del autor.
        date: Fecha de autoría, o ``None`` si no se pudo leer.
    """

    sha: str
    author: str
    date: datetime | None


@dataclass(frozen=True)
class AddedLines:
    """Las líneas que un commit agregó a un archivo.

    Attributes:
        commit: El commit que agregó las líneas.
        file_path: Ruta del archivo, con ``/`` como separador.
        numbers: Número de cada línea agregada, en el archivo tal como
            quedó en ese commit.
        lines: Texto de cada línea agregada, sin saltos de línea.
    """

    commit: CommitInfo
    file_path: str
    numbers: tuple[int, ...]
    lines: tuple[str, ...]


def parse_log(lines: Iterable[bytes]) -> Iterator[AddedLines]:
    """Interpreta la salida de ``git log -p -U0`` con ``LOG_FORMAT``.

    Solo se tienen en cuenta las líneas agregadas (las que empiezan con
    ``+``). El número de cada una sale del encabezado de su bloque
    (``@@ -a,b +c,d @@``). Se ignoran las líneas borradas, los archivos
    eliminados y los binarios, que no tienen bloques de texto.

    Args:
        lines: Líneas de la salida de Git, como bytes.

    Yields:
        Un ``AddedLines`` por cada archivo de cada commit que tenga
        líneas agregadas, en el orden en que aparecen.
    """
    commit: CommitInfo | None = None
    path: str | None = None
    in_hunk = False
    next_number = 0
    numbers: list[int] = []
    added: list[str] = []

    def take() -> AddedLines | None:
        nonlocal numbers, added
        result = None
        if commit is not None and path is not None and added:
            result = AddedLines(commit, path, tuple(numbers), tuple(added))
        numbers, added = [], []
        return result

    for raw in lines:
        line = raw.rstrip(b"\n")
        if in_hunk and line[:1] == b"+":
            text = line[1:].decode("utf-8", errors="replace")
            added.append(_LINE_BREAKS.sub(" ", text))
            numbers.append(next_number)
            next_number += 1
        elif in_hunk and line[:1] in (b"-", b"\\"):
            continue
        elif line.startswith(b"\x00"):
            if chunk := take():
                yield chunk
            commit = _parse_header(line)
            path, in_hunk = None, False
        elif line.startswith(b"diff --git "):
            if chunk := take():
                yield chunk
            path, in_hunk = None, False
        elif not in_hunk and line.startswith(b"+++ "):
            path = _parse_path(line[4:])
        elif line.startswith(b"@@ "):
            match = _HUNK_HEADER.match(line.decode("utf-8", errors="replace"))
            if match:
                next_number = int(match.group(1))
                in_hunk = True
    if chunk := take():
        yield chunk


def _parse_header(line: bytes) -> CommitInfo:
    """Interpreta la línea de encabezado de un commit (``LOG_FORMAT``)."""
    text = line.decode("utf-8", errors="replace")
    _, sha, date_text, author = text.split("\x00", 3)
    try:
        date: datetime | None = datetime.fromisoformat(date_text)
    except ValueError:
        date = None
    return CommitInfo(sha=sha, author=author, date=date)


def _parse_path(raw: bytes) -> str | None:
    """Obtiene la ruta de una línea ``+++``, o ``None`` si no hay archivo.

    Git antepone ``b/``, entrecomilla los nombres con caracteres
    especiales (por ejemplo, comillas) y agrega un tabulador al final de
    los que tienen espacios.
    """
    if raw.startswith(b'"'):
        raw = _unquote(raw[1:-1] if raw.endswith(b'"') else raw[1:])
    else:
        raw = raw.rstrip(b"\t")
    if raw == b"/dev/null" or not raw.startswith(b"b/"):
        return None
    return raw[2:].decode("utf-8", errors="replace")


def _unquote(raw: bytes) -> bytes:
    """Deshace el entrecomillado estilo C que usa Git en los nombres."""
    out = bytearray()
    i = 0
    while i < len(raw):
        char = raw[i]
        if char == ord("\\") and i + 1 < len(raw):
            following = raw[i + 1]
            if following in _SIMPLE_ESCAPES:
                out.append(_SIMPLE_ESCAPES[following])
                i += 2
                continue
            if following in _OCTAL_DIGITS:
                digits = raw[i + 1 : i + 4]
                length = 0
                while length < len(digits) and digits[length] in _OCTAL_DIGITS:
                    length += 1
                out.append(int(digits[:length], 8) & 0xFF)
                i += 1 + length
                continue
        out.append(char)
        i += 1
    return bytes(out)


class GitHistoryScanner:
    """Busca secretos en las líneas que cada commit agregó al repositorio.

    Detecta también los secretos que ya fueron borrados, porque en algún
    momento fueron agregados. Cada secreto se informa una sola vez, en el
    commit donde apareció por primera vez.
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
                ``.secretsignore`` de la carpeta del repositorio (en su
                estado actual), más los valores de ejemplo por defecto.
            max_file_size: Tamaño máximo, en bytes, del texto agregado a
                un archivo en un commit. Si lo supera, se saltea.
            ignored_dirs: Nombres de carpetas que no se analizan.
        """
        self._detectors = (
            list(detectors) if detectors is not None else default_detectors()
        )
        self._ignore = ignore
        self._max_file_size = max_file_size
        self._ignored_dirs = ignored_dirs

    def scan(
        self,
        repo_path: Path | str,
        *,
        rev: str = "HEAD",
        max_commits: int | None = None,
    ) -> list[Finding]:
        """Escanea el historial de un repositorio.

        Los hallazgos salen del más reciente al más antiguo, como
        ``git log``. El número de línea es el del archivo en el commit
        que lo agregó, y puede no coincidir con el actual.

        Args:
            repo_path: Carpeta raíz del repositorio.
            rev: Rama, etiqueta o commit desde el que se recorre el
                historial hacia atrás. Por defecto, la rama actual.
            max_commits: Cantidad máxima de commits a recorrer (los más
                recientes). Si es ``None``, se recorre todo.

        Returns:
            Los hallazgos, con ``commit``, ``author`` y ``date``.

        Raises:
            FileNotFoundError: Si la ruta no existe.
            GitHistoryError: Si la ruta no es un repositorio de Git o si
                ``rev`` no existe.
            ValueError: Si ``max_commits`` es menor que 1.
        """
        if max_commits is not None and max_commits < 1:
            raise ValueError("max_commits debe ser al menos 1")
        if not rev.strip() or rev.startswith("-"):
            raise GitHistoryError(f"Referencia inválida: {rev!r}")
        repo = self._open(repo_path)
        if rev == "HEAD" and not repo.head.is_valid():
            return []
        ignore = self._ignore_rules(repo)

        seen: set[tuple[str, str, str]] = set()
        chunks: list[list[Finding]] = []
        last_sha = ""
        for added in self._read_log(repo, rev, max_commits):
            if added.commit.sha != last_sha:
                chunks.append([])
                last_sha = added.commit.sha
            chunks[-1].extend(self._scan_added(added, ignore, seen))
        return [finding for chunk in reversed(chunks) for finding in chunk]

    def _open(self, repo_path: Path | str) -> Repo:
        """Abre el repositorio, o falla con un error claro."""
        root = Path(repo_path)
        if not root.exists():
            raise FileNotFoundError(f"No existe la ruta: {root}")
        try:
            return Repo(root)
        except (InvalidGitRepositoryError, NoSuchPathError) as error:
            raise GitHistoryError(
                f"No es un repositorio de Git: {root}"
            ) from error

    def _ignore_rules(self, repo: Repo) -> IgnoreRules:
        """Devuelve las exclusiones a usar para este repositorio."""
        if self._ignore is not None:
            return self._ignore
        if repo.working_tree_dir is None:
            return IgnoreRules()
        return IgnoreRules.from_file(
            Path(repo.working_tree_dir) / IGNORE_FILE_NAME
        )

    def _read_log(
        self, repo: Repo, rev: str, max_commits: int | None
    ) -> Iterator[AddedLines]:
        """Pide a Git el historial, en una sola pasada y en streaming.

        Los commits salen del más antiguo al más nuevo. Se fijan las
        opciones que cambian el formato del diff para que la salida no
        dependa de la configuración personal de Git.
        """
        args = [
            "-p",
            "-U0",
            "-M",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-show-signature",
            "--encoding=UTF-8",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--diff-filter=ACMR",
            "--reverse",
            f"--format={LOG_FORMAT}",
        ]
        if max_commits is not None:
            args += ["-n", str(max_commits)]
        args += [rev, "--"]
        process = repo.git(c="core.quotepath=false").log(
            *args, as_process=True
        )
        if process.stdout is None:
            raise GitHistoryError("No se pudo leer la salida de Git")
        try:
            yield from parse_log(process.stdout)
            process.wait()
        except GitCommandError as error:
            raise GitHistoryError(
                f"No se pudo leer el historial desde {rev!r}"
            ) from error

    def _scan_added(
        self,
        added: AddedLines,
        ignore: IgnoreRules,
        seen: set[tuple[str, str, str]],
    ) -> list[Finding]:
        """Analiza las líneas agregadas a un archivo en un commit."""
        if self._should_skip(added, ignore):
            return []
        findings: list[Finding] = []
        text = "\n".join(added.lines)
        for finding in scan_text(
            text, added.file_path, self._detectors, ignore
        ):
            key = (added.file_path, finding.rule_id, finding.masked_value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                finding.model_copy(
                    update={
                        "line": added.numbers[finding.line - 1],
                        "commit": added.commit.sha,
                        "author": added.commit.author,
                        "date": added.commit.date,
                    }
                )
            )
        return findings

    def _should_skip(self, added: AddedLines, ignore: IgnoreRules) -> bool:
        """Indica si hay que saltear un archivo de un commit."""
        folders = added.file_path.split("/")[:-1]
        if any(folder in self._ignored_dirs for folder in folders):
            return True
        if ignore.is_path_ignored(added.file_path):
            return True
        size = sum(len(line.encode("utf-8")) + 1 for line in added.lines)
        return size > self._max_file_size or any(
            "\x00" in line for line in added.lines
        )
