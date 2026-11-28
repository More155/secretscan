"""Línea de comandos de secretscan."""

import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from secretscan.report import to_json, to_text
from secretscan.scanners.files import FileScanner
from secretscan.scanners.git_history import GitHistoryError, GitHistoryScanner

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

HELP = "Detecta credenciales expuestas en archivos y en el historial de Git."

app = typer.Typer(
    help=HELP,
    add_completion=False,
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    """Formatos de salida del reporte."""

    TEXT = "text"
    JSON = "json"


@app.callback()
def main() -> None:
    """Detecta credenciales expuestas en archivos y en el historial de Git."""


def should_use_color(color: bool | None) -> bool:
    """Decide si el reporte lleva color.

    Si la persona lo pidió (``--color`` o ``--no-color``), se respeta.
    Si no, se usa color solo cuando la salida es una terminal y la
    variable de entorno ``NO_COLOR`` no está definida.

    Args:
        color: Valor de la opción, o ``None`` si no se indicó.

    Returns:
        ``True`` si hay que colorear la salida.
    """
    if color is not None:
        return color
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def fail(message: str) -> typer.Exit:
    """Muestra un error en la salida de errores y arma la salida con 2."""
    typer.echo(f"Error: {message}", err=True)
    return typer.Exit(EXIT_ERROR)


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(help="Carpeta o archivo a escanear (o repositorio)."),
    ],
    history: Annotated[
        bool,
        typer.Option(
            "--history",
            help="Escanea el historial de Git en lugar de los archivos.",
        ),
    ] = False,
    rev: Annotated[
        str,
        typer.Option(
            "--rev", help="Con --history: rama, etiqueta o commit de partida."
        ),
    ] = "HEAD",
    max_commits: Annotated[
        int | None,
        typer.Option(
            "--max-commits",
            min=1,
            help="Con --history: cantidad de commits más recientes a mirar.",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", help="Formato del reporte."),
    ] = OutputFormat.TEXT,
    color: Annotated[
        bool | None,
        typer.Option(
            "--color/--no-color",
            help="Fuerza o apaga el color (por defecto, según la terminal).",
        ),
    ] = None,
) -> None:
    """Busca secretos y muestra un reporte.

    Termina con código 0 si no hay hallazgos, 1 si los hay y 2 si hubo
    un error (por ejemplo, una ruta que no existe).
    """
    if not history and (rev != "HEAD" or max_commits is not None):
        raise fail("--rev y --max-commits requieren --history.")
    try:
        if history:
            findings = GitHistoryScanner().scan(
                path, rev=rev, max_commits=max_commits
            )
        else:
            findings = FileScanner().scan(path)
    except (FileNotFoundError, GitHistoryError) as error:
        raise fail(str(error)) from error

    if output_format is OutputFormat.JSON:
        typer.echo(to_json(findings))
    else:
        use_color = should_use_color(color)
        typer.echo(to_text(findings, color=use_color), color=use_color)
    raise typer.Exit(EXIT_FINDINGS if findings else EXIT_OK)


@app.command()
def serve(
    host: Annotated[
        str,
        typer.Option(help="Dirección en la que escucha el servidor."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option(min=1, max=65535, help="Puerto del servidor."),
    ] = 8000,
) -> None:
    """Inicia la API HTTP (documentación interactiva en /docs)."""
    import uvicorn

    uvicorn.run("secretscan.api:app", host=host, port=port)
