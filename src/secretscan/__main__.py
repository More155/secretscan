"""Permite ejecutar la herramienta con ``python -m secretscan``."""

from secretscan.cli import app

if __name__ == "__main__":
    app(prog_name="secretscan")
