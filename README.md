# secretscan

Herramienta gratuita y de código abierto que **detecta credenciales
expuestas** (claves, tokens, contraseñas) en archivos y en el historial de
Git. Se usa desde la terminal y también como API HTTP.

Proyecto final de Programación 1 (Ciencia de Datos e IA, ISTEA).

## ¿Qué problema resuelve?

Subir una clave de AWS o un token de GitHub a un repositorio es un error
muy común y caro. Y borrarla en un commit posterior **no alcanza**: queda en
el historial de Git, y cualquiera con acceso al repositorio puede
recuperarla con `git log -p`.

`secretscan` busca esas credenciales en dos lugares:

- en los **archivos actuales** de una carpeta, y
- en el **historial de commits**, incluso las que ya fueron borradas.

Nunca muestra el secreto completo: todos los reportes llevan solo una
versión enmascarada (por ejemplo `ghp_********71fT`).

## Instalación

Requiere Python 3.11 o superior y Git.

```bash
git clone https://github.com/More155/secretscan.git
cd secretscan
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso desde la terminal

```bash
# Escanea una carpeta (o un archivo)
secretscan scan .

# Escanea el historial de Git
secretscan scan . --history

# Solo los 50 commits más recientes, o desde una rama concreta
secretscan scan . --history --max-commits 50
secretscan scan . --history --rev develop

# Reporte en JSON (ideal para otros programas)
secretscan scan . --format json
```

Ejemplo de salida:

```
config.py:1  HIGH    github-token  ghp_********71fT

1 finding (1 high)
```

En el historial, cada línea termina con `[commit autor fecha]`.

**Código de salida:** `0` si no hay hallazgos, `1` si los hay y `2` si hubo
un error (por ejemplo, una ruta que no existe). Así se puede usar en scripts
y en CI: `secretscan scan . || exit 1`.

El color solo se usa cuando la salida es una terminal y no está definida la
variable `NO_COLOR`. Se puede forzar con `--color` o apagar con
`--no-color`.

## Uso como API

```bash
secretscan serve            # escucha en http://127.0.0.1:8000
```

La documentación interactiva queda en `http://127.0.0.1:8000/docs`.

| Método | Ruta | Qué hace |
|---|---|---|
| `GET` | `/health` | Indica que el servicio está vivo y su versión |
| `POST` | `/scan` | Busca secretos en los archivos enviados |

```bash
curl -s -X POST localhost:8000/scan \
  -H 'content-type: application/json' \
  -d '{"files": [{"path": "config.py", "content": "x = 1"}]}'
```

El cuerpo lleva `files` (hasta 100 archivos, cada uno con `path` y
`content`) y, opcionalmente, `ignore` con el texto de un `.secretsignore`.
La respuesta tiene el mismo esquema que `--format json`:

```json
{
  "total": 1,
  "by_severity": {"high": 1, "medium": 0, "low": 0},
  "findings": [
    {
      "rule_id": "github-token",
      "severity": "high",
      "file_path": "config.py",
      "line": 1,
      "masked_value": "ghp_********71fT",
      "commit": null,
      "author": null,
      "date": null
    }
  ]
}
```

La API **recibe el contenido en el pedido y no lee el disco del servidor**.
Es una decisión de seguridad: si aceptara rutas, cualquiera con acceso a la
API podría hacerla leer archivos del servidor. Por eso el escaneo del
historial de Git solo está en la terminal.

## ¿Qué detecta?

| Regla | Gravedad | Qué busca |
|---|---|---|
| `aws-access-key` | alta | Claves de acceso de AWS (`AKIA...`, `ASIA...`) |
| `aws-secret-key` | media | Clave secreta de AWS asignada a `aws_secret_access_key` |
| `github-token` | alta | Tokens de GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) |
| `slack-token` | alta | Tokens de Slack (`xoxb-`, `xoxp-`, etc.) |
| `stripe-secret-key` | alta | Claves secretas de Stripe de producción (`sk_live_`, `rk_live_`) |
| `private-key` | alta | Encabezado de una clave privada (RSA, EC, DSA, OpenSSH, PGP) |
| `database-url` | media | URL de base de datos con contraseña (PostgreSQL, MySQL, MongoDB, Redis, etc.) |
| `jwt` | media | Tokens JWT |
| `high-entropy-string` | baja | Cadenas de aspecto aleatorio (ver abajo) |

**Detector de entropía.** Mide cuán "aleatoria" es una cadena (entropía de
Shannon). Sirve para encontrar secretos de formatos que ninguna regla
conoce, pero es una **suposición**, por eso su gravedad es baja. Analiza
cadenas de al menos 20 caracteres, con umbral 4,5 en general y 3,0 en
hexadecimal, y descarta los largos típicos de un hash (32, 40, 56, 64, 96 y
128 caracteres). Si una línea ya tiene un hallazgo de gravedad media o alta,
el de entropía de esa misma línea se descarta por redundante.

**Qué se saltea.** Carpetas `.git`, `node_modules`, `venv`, `.venv`,
`__pycache__` y cachés de herramientas, enlaces simbólicos, archivos
binarios y archivos de más de 1 MB.

## Excluir falsos positivos: `.secretsignore`

Un archivo `.secretsignore` en la carpeta escaneada (o en la raíz del
repositorio, para el historial) puede contener, una por línea:

```
# comentario
docs/                           # un patrón de ruta
rule:slack-token                # ignora todos los hallazgos de una regla
value:ghp_********71fT          # ignora un valor ya enmascarado
```

Los valores de ejemplo de la documentación de AWS (`AKIAIOSFODNN7EXAMPLE` y
su clave secreta) se ignoran siempre: no son credenciales reales y aparecen
en miles de repositorios.

## Cómo está construido

```
src/secretscan/
├── masking.py        enmascara un secreto (primeros 4 y últimos 4 caracteres)
├── models.py         Finding y Severity (modelos pydantic inmutables)
├── detectors/
│   ├── base.py       interfaz común de los detectores
│   ├── regex.py      reglas por expresión regular
│   └── entropy.py    detector por entropía de Shannon
├── ignore.py         exclusiones (.secretsignore)
├── scanners/
│   ├── text.py       analiza un texto con todos los detectores
│   ├── files.py      recorre carpetas y archivos
│   └── git_history.py  recorre el historial de Git
├── report.py         reportes en texto y en JSON
├── cli.py            línea de comandos (Typer)
└── api.py            API HTTP (FastAPI)
```

Las capas solo dependen de las que están más arriba en la lista. La CLI y la
API son capas finas: no tienen lógica de detección propia.

Decisiones de diseño:

- **El secreto completo nunca se guarda.** Un `Finding` solo tiene el valor
  enmascarado, así que ningún reporte, log o respuesta de la API puede
  filtrarlo. Los errores de validación de la API tampoco repiten el
  contenido recibido.
- **Un detector, una responsabilidad.** Agregar una regla es agregar una
  entrada a una lista; agregar un detector nuevo es implementar una
  interfaz de un método.
- **El historial se lee una sola vez**, en streaming y con las opciones de
  formato de Git fijadas, para que el resultado no dependa de la
  configuración personal de cada usuario. Cada secreto se informa una vez,
  en el commit donde apareció por primera vez.
- **Sin dependencias pesadas ni aprendizaje automático** en esta versión:
  el comportamiento es predecible y explicable.

## Evaluación

Los tests incluyen un **corpus etiquetado a mano**: 13 archivos con 14
secretos falsos esperados y 10 archivos "trampa" que no deben marcarse
(hashes, UUID, placeholders como `${DB_PASSWORD}`, la clave de ejemplo de
AWS, un binario, una carpeta `node_modules`). Para verlo:

```bash
pytest tests/test_evaluation.py -s
```

| Medida | Resultado |
|---|---|
| Precisión | 100 % |
| Recall | 100 % |
| Secretos en un repo con 4 claves subidas y 3 borradas: escaneo de archivos | 1 |
| Los mismos, escaneo del historial | 4 |

**Cómo leer estos números.** El corpus lo escribió el mismo autor de las
reglas, así que un 100 % es esperable y **no prueba que la herramienta
funcione igual de bien en repositorios reales**. Sirve como red de
seguridad: si un cambio rompe una regla, el test falla. Medirla en
repositorios ajenos, con secretos reales ya revocados, es trabajo pendiente.

El proyecto además tiene más de 280 tests, formato y estilo verificados con
`ruff`, docstrings en español y un test de rendimiento que recorre un
historial sintético de 500 commits.

## Limitaciones conocidas

- **Pocas reglas.** Son 8 formatos más la entropía. No hay detectores para
  la mayoría de los servicios (Google, Azure, Twilio, etc.).
- **Falsos positivos de la entropía.** Los hashes de integridad de un
  `package-lock.json` (`sha512-...`) se marcan como posibles secretos. Se
  puede excluir el archivo con `.secretsignore`.
- **Contraseñas de ejemplo con palabras.** Una URL de base de datos cuya
  contraseña es una palabra de ejemplo (por ejemplo, la propia palabra
  "password") se marca igual, porque la regla solo reconoce como
  placeholders los valores como `${VAR}`, `{VAR}`, `<valor>` o `%(valor)s`.
- **No verifica si la credencial sigue activa.** Un hallazgo puede ser una
  clave ya revocada.
- **Enmascarado parcial.** Para secretos de 16 caracteres o más, el reporte
  muestra los 4 primeros y los 4 últimos. Para los más cortos, se oculta todo.
- **Historial:** analiza solo las líneas agregadas por cada commit, de un
  solo punto de partida (`--rev`), y usa el `.secretsignore` actual. El
  número de línea es el que tenía el archivo en el commit que lo agregó y
  puede no coincidir con el actual.
- **No decodifica ni descomprime.** No busca secretos dentro de valores en
  base64 ni de archivos comprimidos.
- **La API no tiene autenticación ni límite de pedidos por usuario.** Tiene
  límites de tamaño, pero está pensada para uso local o detrás de otra
  capa. No conviene exponerla tal cual a internet.
- **Probado en macOS y Linux.** No se probó en Windows.

## Comparación con otras herramientas

Existen herramientas maduras que resuelven este problema, y para uso real
conviene usarlas:

| | secretscan | gitleaks | trufflehog |
|---|---|---|---|
| Lenguaje | Python | Go | Go |
| Escanea archivos e historial de Git | Sí | Sí | Sí |
| Cantidad de reglas o detectores | 8 + entropía | Más de cien | Cientos |
| Verifica si la credencial está activa | No | No | Sí, contra las APIs de cada servicio |
| Hook de pre-commit y Action de GitHub | No (pendiente) | Sí | Sí |
| Línea base de hallazgos conocidos | No (pendiente) | Sí | Sí |
| API HTTP | Sí | No | No |
| Reglas personalizadas | Pendiente | Sí, por archivo de configuración | Sí |

*Las cifras salen de la documentación pública de cada proyecto y pueden haber
cambiado; verificalas en sus repositorios oficiales.*

El valor de `secretscan` no es competir con ellas en cobertura: es un
proyecto pequeño, legible y completamente testeado, pensado para entender
cómo funciona un escáner de secretos (reglas, entropía, lectura del
historial de Git) y como base para extenderlo.

## Próximos pasos

- Hook de **pre-commit** y **GitHub Action**.
- **Verificación de vigencia**: comprobar contra la API del servicio si la
  credencial sigue activa.
- **Aprendizaje automático** para reducir los falsos positivos de la
  entropía, entrenado con un corpus real y revocado.
- **Línea base** (`baseline`) para ignorar los hallazgos ya conocidos de un
  repositorio y avisar solo de los nuevos.
- Más reglas (Google, Azure, Twilio, etc.) y reglas definidas por el usuario
  en un archivo de configuración.
- Reconocer placeholders escritos con palabras (`password`, `changeme`).
- Salida en formato SARIF, para integrarlo con GitHub Code Scanning.
- Webhook y panel web para monitorear repositorios.
- Un test que compruebe que `Finding.masked_value` nunca contiene el secreto
  completo.
- Autenticación y límite de pedidos en la API.

## Desarrollo

```bash
pip install -e ".[dev]"
ruff format .             # formato
ruff check .              # estilo (PEP 8), docstrings y errores comunes
pytest --cov=secretscan   # tests y cobertura
```

Los secretos de los tests son falsos y se arman con fragmentos
(`"AKIA" + "..."`) para que el repositorio no contenga claves completas.