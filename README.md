# Herramienta CLI de auditoría ofensiva — OWASP Web Top 10 (2021)

Ciberseguridad Ofensiva · UCAB · semestre 202715 · Equipo 12 · Profesora: Francis Ferrer

## Descripción

Herramienta de línea de comandos en Python 3 (solo biblioteca estándar) que automatiza reconocimiento, escaneo y explotación controlada sobre aplicaciones web, y genera evidencia por módulo.

## Vulnerabilidades cubiertas

| OWASP 2021 | Módulo | Responsable |
|---|---|---|
| A03:2021 Injection (SQLi) | src/exploit/sqli | Manuel Negrón (manu-neg) |
| A07:2021 Identification and Authentication Failures | src/exploit/auth | Carmelo Moschella (CarmeloMoschella) |
| A01:2021 Broken Access Control | src/exploit/access | Carmelo Moschella (CarmeloMoschella) |

## Roles

| Integrante | GitHub | Rol y módulo técnico | Rama |
|---|---|---|---|
| Manuel Negrón | manu-neg | Líder técnico · explotación SQLi (A03) · salvaguardas éticas | integrante1 |
| José Gomez | josegg29 | Reconocimiento y escaneo · entradas de la CLI | integrante2 |
| Carmelo Moschella | CarmeloMoschella | Autenticación (A07) y control de acceso / IDOR (A01) | integrante3 |
| Stefano Libertella | Thiun | Reporte, documentación y entorno Docker | integrante4 |

El módulo `core` (banner, validación de objetivos, evidencia) es compartido por el equipo.

## Estructura

```
docs/        anteproyecto, diagramas, mapeo ATT&CK/CWE, código de ética
lab/         entorno vulnerable y despliegue
src/core/    banner, aceptación, objetivos permitidos, evidencias
src/recon/   reconocimiento
src/scan/    escaneo
src/exploit/ explotación controlada
evidence/    salidas y capturas por módulo
```

## Salvaguardas éticas

- Lista fija de objetivos permitidos (127.0.0.1 y laboratorio). Cualquier otro se rechaza.
- Banner de descargo con aceptación explícita antes de cualquier módulo de ataque.

## Despliegue del laboratorio

Ver [lab/README.md](lab/README.md). Resumen: `cd lab && docker compose up -d --build`, luego http://127.0.0.1:4280/setup.php.

## Uso

Requiere Python 3.9 o superior. Sin dependencias externas. Ejecutar desde la raíz del repo.

```
python3 -m src recon --target http://127.0.0.1:4280
python3 -m src scan --target http://127.0.0.1:4280
python3 -m src exploit sqli --target http://127.0.0.1:4280
python3 -m src exploit auth --target http://127.0.0.1:4280
python3 -m src exploit access --target http://127.0.0.1:4280
```

Códigos de salida: 0 correcto, 2 bloqueado (objetivo no permitido o descargo no aceptado), 3 módulo pendiente.

## Flujo de trabajo

Una rama por módulo, PR hacia main revisado por otro integrante, commits pequeños con el correo de GitHub de cada quien.

## Avances del Integrante 2 (rama integrante2)

- Módulo de **reconocimiento** (`src/recon/recon.py`, MITRE **T1595**): descubre endpoints a partir de una wordlist acotada (descubrimiento dirigido, no fuerza bruta).
- Módulo de **escaneo** (`src/scan/scan.py`, MITRE **T1046**): identifica el servicio web (cabecera `Server`, marca DVWA, `PHPSESSID`).
- Pruebas stdlib con servidor falso offline (`tests/test_recon_scan.py`, 12 pruebas) y documentación en [`docs/recon-scan.md`](docs/recon-scan.md).
- Reutiliza el núcleo compartido `src/core/` (objetivos, evidencia). No modifica otros módulos.

## Avances del Integrante 1 (rama integrante1)

- Módulo de **Inyección SQL (A03:2021)** implementado y probado en `src/exploit/sqli.py` (3 vectores: booleano, UNION y temporal).
- **Saludo ASCII de bienvenida** (5 diseños originales) y descargo ético con aceptación obligatoria.
- Mapa de conocimiento del trabajo en [`info_map/`](info_map/index.md).
- Documentación: [módulo SQLi](docs/modulo-sqli.md) y [banner de bienvenida](docs/banner-bienvenida.md).

## Avances del Integrante 3 (rama integrante3)

- Módulo **A07:2021 — Identification and Authentication Failures** (`src/exploit/auth.py`): ausencia de bloqueo por intentos (lista fija de baja intensidad), flags ausentes en la cookie de sesión y enumeración de usuarios. CWE-307 / CWE-1004 / CWE-204; ATT&CK **T1110** / T1539 / T1087.
- Módulo **A01:2021 — Broken Access Control** (`src/exploit/access.py`): con sesión **propia y válida** de un usuario no administrador, el endpoint `authbypass/get_user_data.php` de DVWA expone datos de otros usuarios sin verificar autorización (falla la autorización, no la identidad). Incluye **control negativo** (Security=high → *Access denied*). CWE-284/CWE-285; ATT&CK **T1190**. Ver nota sobre el cambio respecto al IDOR del anteproyecto en [`docs/access-a01.md`](docs/access-a01.md).
- Pruebas stdlib con servidor falso offline (`tests/test_auth.py` + `tests/test_access.py`, 25 pruebas) y docs: [`docs/auth-a07.md`](docs/auth-a07.md), [`docs/access-a01.md`](docs/access-a01.md).
- Credenciales y datos de terceros se redactan antes de registrar la evidencia. Reutiliza `src/core/`.

## Avances del Integrante 4 (rama integrante4)

- Módulo de **reporte** (`src/report/report.py`): consolida la evidencia de `evidence/` en un informe `evidence/report.json` + resumen en texto (conteos por módulo y por categoría OWASP, hallazgos vulnerables).
- Nuevo subcomando `python3 -m src report` (solo lectura local: no requiere `--target` ni aceptación del banner).
- Pruebas stdlib (`tests/test_report.py`, 7 pruebas) y documentación en [`docs/reporte.md`](docs/reporte.md).
- Reutiliza el formato de `src/core/evidence.py`. No modifica otros módulos.
