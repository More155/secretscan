"""API HTTP de secretscan (FastAPI).

La API analiza el contenido que recibe en el cuerpo del pedido. No lee
archivos ni repositorios del servidor, así que no expone su sistema de
archivos. El escaneo del historial de Git solo está en la línea de
comandos.
"""

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from secretscan import __version__
from secretscan.ignore import IgnoreRules
from secretscan.models import Finding
from secretscan.report import summarize
from secretscan.scanners.text import default_detectors, scan_text

MAX_FILES = 100
MAX_TOTAL_BYTES = 1_000_000
MAX_BODY_BYTES = 2_000_000
MAX_PATH_LENGTH = 500

_DETECTORS = default_detectors()


class ScanFile(BaseModel):
    """Un archivo a analizar: su ruta (solo informativa) y su contenido."""

    path: str = Field(min_length=1, max_length=MAX_PATH_LENGTH)
    content: str


class ScanRequest(BaseModel):
    """Pedido de escaneo.

    Attributes:
        files: Archivos a analizar.
        ignore: Texto de un archivo ``.secretsignore`` (opcional).
    """

    files: list[ScanFile] = Field(min_length=1, max_length=MAX_FILES)
    ignore: str = ""

    @model_validator(mode="after")
    def _check_total_size(self) -> "ScanRequest":
        """Rechaza los pedidos cuyo contenido total es demasiado grande."""
        size = sum(len(f.content.encode("utf-8")) for f in self.files)
        if size > MAX_TOTAL_BYTES:
            raise ValueError(
                f"El contenido supera el máximo de {MAX_TOTAL_BYTES} bytes"
            )
        return self


class ScanResponse(BaseModel):
    """Resultado de un escaneo, con el mismo esquema que el reporte JSON."""

    total: int
    by_severity: dict[str, int]
    findings: list[Finding]


class HealthResponse(BaseModel):
    """Estado del servicio."""

    status: str
    version: str


app = FastAPI(
    title="secretscan",
    version=__version__,
    description="Detecta credenciales expuestas en el texto que se envía.",
)


@app.exception_handler(RequestValidationError)
def validation_error_handler(
    request: Request, error: RequestValidationError
) -> JSONResponse:
    """Responde los errores de validación sin repetir el contenido enviado.

    La respuesta por defecto de FastAPI incluye el valor recibido
    (``input``), que acá podría ser un secreto.
    """
    detail = [
        {"loc": e["loc"], "msg": e["msg"], "type": e["type"]}
        for e in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


def limit_body_size(request: Request) -> None:
    """Rechaza (413) los pedidos que declaran un cuerpo demasiado grande."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Pedido demasiado grande")


@app.get("/health")
def health() -> HealthResponse:
    """Indica que el servicio está funcionando."""
    return HealthResponse(status="ok", version=__version__)


@app.post("/scan", dependencies=[Depends(limit_body_size)])
def scan(payload: ScanRequest) -> ScanResponse:
    """Busca secretos en los archivos enviados.

    Los hallazgos salen en el orden de los archivos del pedido y, dentro
    de cada archivo, por número de línea. Nunca incluyen un secreto
    completo, solo su valor enmascarado.
    """
    ignore = IgnoreRules.from_text(payload.ignore)
    findings: list[Finding] = []
    for file in payload.files:
        if ignore.is_path_ignored(file.path) or "\x00" in file.content:
            continue
        findings.extend(scan_text(file.content, file.path, _DETECTORS, ignore))
    return ScanResponse(
        total=len(findings),
        by_severity=summarize(findings),
        findings=findings,
    )
