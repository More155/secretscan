"""Evaluación de secretscan sobre un corpus etiquetado.

El corpus mezcla casos que deben detectarse y casos que no. Cada caso
está etiquetado a mano con las líneas y reglas esperadas. Las métricas
(precisión y recall) sirven para detectar regresiones: si un cambio en
una regla hace perder un secreto o agrega falsos positivos, el test
falla. Para ver la tabla completa: ``pytest tests/test_evaluation.py -s``.

El corpus lo escribió el mismo autor de las reglas, así que mide
regresiones y no la calidad real de la herramienta en repositorios
ajenos. Todos los secretos son falsos y se arman con fragmentos.
"""

import subprocess
from dataclasses import dataclass
from pathlib import Path

from secretscan.scanners.files import FileScanner
from secretscan.scanners.git_history import GitHistoryScanner

ENTROPY = "high-entropy-string"

# Valores falsos, armados con fragmentos para que el repositorio no
# contenga claves completas.
AWS_KEY = "AKIA" + "QYLPMN5HHHFPZAM2"
AWS_SECRET = "kXt9Lp2QwErTyUiOp3AsDfGhJkLzXcVbNm4Q8d7s"
GITHUB = "ghp_" + "Na1Hedcm4pMbXDuCL1mHoOsFaQfDPrAJ71fT"
SLACK = "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
STRIPE = "sk_" + "live_" + "51Hq9dJkLmNoPqRsTuVwXyZ0"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
DB_URL = "postgres://app:" + "S3cr3tPass99" + "@db.internal:5432/app"
JWT = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)
RANDOM_TOKEN = "Zk3Qp9XvB7mTn2LcR8wYd5HsJ4gFa6Ue"


@dataclass(frozen=True)
class Case:
    """Un archivo del corpus y los hallazgos que se esperan en él."""

    path: str
    content: str
    expected: tuple[tuple[int, str], ...] = ()
    known_issue: bool = False


POSITIVES = [
    Case(
        "settings.py",
        f'import os\n\nAWS_ACCESS_KEY_ID = "{AWS_KEY}"\n',
        ((3, "aws-access-key"),),
    ),
    Case(
        "deploy/aws.env",
        f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n",
        ((1, "aws-secret-key"),),
    ),
    Case(
        "ci/config.yml",
        f"env:\n  aws_secret_access_key: '{AWS_SECRET}'\n",
        ((2, "aws-secret-key"),),
    ),
    Case(
        "scripts/push.sh",
        f"#!/bin/sh\ngit push https://x:{GITHUB}@github.com/o/r.git\n",
        ((2, "github-token"),),
    ),
    Case(
        "app/config.json",
        f'{{\n  "token": "{GITHUB}"\n}}\n',
        ((2, "github-token"),),
    ),
    Case(
        "notify.js",
        f"const TOKEN = '{SLACK}';\n",
        ((1, "slack-token"),),
    ),
    Case(
        "billing/stripe.py",
        f'STRIPE_KEY = "{STRIPE}"\n',
        ((1, "stripe-secret-key"),),
    ),
    Case(
        "keys/id_rsa",
        f"{PEM}\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        ((1, "private-key"),),
    ),
    Case(
        "docker-compose.yml",
        f"services:\n  web:\n    environment:\n      DB: {DB_URL}\n",
        ((4, "database-url"),),
    ),
    Case(
        "README.md",
        f"Conectar con:\n\n    psql {DB_URL}\n",
        ((3, "database-url"),),
    ),
    Case(
        "auth/test_token.txt",
        f"Authorization: Bearer {JWT}\n",
        ((1, "jwt"),),
    ),
    Case(
        "service/client.py",
        f'API_TOKEN = "{RANDOM_TOKEN}"\n',
        ((1, ENTROPY),),
    ),
    Case(
        "mixed.env",
        f"A=1\nGH={GITHUB}\nB=2\nSL={SLACK}\n",
        ((2, "github-token"), (4, "slack-token")),
    ),
]

NEGATIVES = [
    Case("docs/aws.md", "Ejemplo: AKIA" + "IOSFODNN7EXAMPLE\n"),
    Case(
        "config/db.yml",
        "url: postgres://user:${DB_PASSWORD}@db:5432/app\n"
        "alt: postgres://user:{DB_PASSWORD}@db:5432/app\n"
        "tpl: postgres://user:<password>@db:5432/app\n",
    ),
    Case(
        "hashes.txt",
        "md5    d41d8cd98f00b204e9800998ecf8427e\n"
        "sha1   da39a3ee5e6b4b0d3255bfef95601890afd80709\n"
        "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934c"
        "a495991b7852b855\n",
    ),
    Case(
        "ids.txt",
        "uuid 550e8400-e29b-41d4-a716-446655440000\n"
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8\n",
    ),
    Case(
        "lib/util.py",
        "def a_very_long_function_name_for_testing_purposes():\n"
        "    return some_other_quite_long_variable_name_here\n",
    ),
    Case(
        "docs/links.md",
        "https://github.com/org/repo/blob/main/src/very/long/path/file.py\n",
    ),
    Case(
        "notes.txt", "Esto es un texto normal, sin ningún secreto adentro.\n"
    ),
    Case("empty.txt", ""),
    Case("blob.bin", "\x00\x01" + GITHUB + "\n"),
    Case("node_modules/pkg/a.js", f"const t = '{GITHUB}';\n"),
]

# Falsos positivos que hoy se conocen y están documentados en el README.
KNOWN_ISSUES = [
    Case(
        "package-lock.json",
        '"integrity": "sha512-'
        "pU3KGCUwux1tEyze1iN7LtkeP3IfyxlxF0SU1kk8nVw0YL4xIB5p/tqg7ui5mX9c"
        'fCmZ/a/lkyU81lSvTfrXFA==",\n',
        known_issue=True,
    ),
    Case(
        "docs/example.md",
        "postgres://usuario:password@localhost:5432/mi_base\n",
        known_issue=True,
    ),
]


def write_corpus(root: Path, cases: list[Case]) -> None:
    """Escribe los archivos del corpus en una carpeta."""
    for case in cases:
        target = root / case.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(case.content, encoding="utf-8")


def measure(root: Path, cases: list[Case]) -> dict[str, dict[str, int]]:
    """Escanea una carpeta y cuenta aciertos y errores por regla.

    Returns:
        Para cada regla, la cantidad de verdaderos positivos (``tp``),
        falsos positivos (``fp``) y falsos negativos (``fn``).
    """
    expected = {
        (case.path, line, rule)
        for case in cases
        for line, rule in case.expected
    }
    found = {
        (f.file_path, f.line, f.rule_id) for f in FileScanner().scan(root)
    }
    counts: dict[str, dict[str, int]] = {}
    for _, _, rule in expected | found:
        counts.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0})
    for item in expected & found:
        counts[item[2]]["tp"] += 1
    for item in found - expected:
        counts[item[2]]["fp"] += 1
    for item in expected - found:
        counts[item[2]]["fn"] += 1
    return counts


def ratio(numerator: int, denominator: int) -> float:
    """Divide, y devuelve 1.0 si no hay nada que medir."""
    return numerator / denominator if denominator else 1.0


def totals(counts: dict[str, dict[str, int]]) -> tuple[float, float]:
    """Calcula la precisión y el recall global."""
    tp = sum(c["tp"] for c in counts.values())
    fp = sum(c["fp"] for c in counts.values())
    fn = sum(c["fn"] for c in counts.values())
    return ratio(tp, tp + fp), ratio(tp, tp + fn)


def print_table(title: str, counts: dict[str, dict[str, int]]) -> None:
    """Imprime las métricas en formato de tabla Markdown."""
    print(f"\n{title}")
    print("| Regla | TP | FP | FN | Precisión | Recall |")
    print("|---|---|---|---|---|---|")
    for rule in sorted(counts):
        c = counts[rule]
        p = ratio(c["tp"], c["tp"] + c["fp"])
        r = ratio(c["tp"], c["tp"] + c["fn"])
        print(
            f"| {rule} | {c['tp']} | {c['fp']} | {c['fn']} "
            f"| {p:.0%} | {r:.0%} |"
        )
    precision, recall = totals(counts)
    print(f"Total: precisión {precision:.0%}, recall {recall:.0%}")


def test_corpus_has_no_misses_and_no_false_alarms(tmp_path: Path) -> None:
    cases = POSITIVES + NEGATIVES
    write_corpus(tmp_path, cases)

    counts = measure(tmp_path, cases)
    print_table("Corpus etiquetado", counts)

    precision, recall = totals(counts)
    assert recall == 1.0
    assert precision == 1.0


def test_known_issues_are_reported_as_false_positives(
    tmp_path: Path,
) -> None:
    write_corpus(tmp_path, KNOWN_ISSUES)

    counts = measure(tmp_path, KNOWN_ISSUES)
    print_table("Falsos positivos conocidos", counts)

    false_positives = sum(c["fp"] for c in counts.values())
    assert false_positives == len(KNOWN_ISSUES)


def git(root: Path, *args: str) -> None:
    """Ejecuta un comando de Git dentro de una carpeta."""
    subprocess.run(
        ["git", "-c", "user.name=Ana", "-c", "user.email=a@e.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def test_history_finds_secrets_that_a_file_scan_cannot(
    tmp_path: Path,
) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    secrets = {
        "a.py": f'K = "{GITHUB}"\n',
        "b.py": f'K = "{SLACK}"\n',
        "c.py": f'K = "{STRIPE}"\n',
        "d.py": f'K = "{AWS_KEY}"\n',
    }
    for name, content in secrets.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
        git(tmp_path, "add", ".")
        git(tmp_path, "commit", "-q", "-m", f"agrego {name}")
    for name in ("a.py", "b.py", "c.py"):
        (tmp_path / name).write_text("K = None\n", encoding="utf-8")
    git(tmp_path, "commit", "-q", "-am", "quito las claves")

    in_files = FileScanner().scan(tmp_path)
    in_history = GitHistoryScanner().scan(tmp_path)

    print(
        f"\nHistorial: {len(in_history)} secretos en el historial, "
        f"{len(in_files)} en los archivos actuales"
    )
    assert len(in_files) == 1
    assert len(in_history) == 4
    assert {f.file_path for f in in_history} == set(secrets)