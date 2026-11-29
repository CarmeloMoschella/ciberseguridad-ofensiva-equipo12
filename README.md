# Herramienta CLI de auditoría ofensiva — OWASP Web Top 10 (2021)

Ciberseguridad Ofensiva · UCAB · semestre 202715 · Equipo 12 · Profesora: Francis Ferrer

## Descripción

Herramienta de línea de comandos en Python 3 (solo biblioteca estándar) que automatiza reconocimiento, escaneo y explotación controlada sobre aplicaciones web, y genera evidencia por módulo.

## Vulnerabilidades cubiertas

| OWASP 2021 | Módulo | Responsable |
|---|---|---|
| A03:2021 Injection (SQLi) | src/exploit/sqli | Carmelo |
| A07:2021 Identification and Authentication Failures | src/exploit/auth | Por asignar |
| A01:2021 Broken Access Control | src/exploit/access | Por asignar |

## Roles

| Integrante | Rol | Rama |
|---|---|---|
| Carmelo | Líder técnico, explotación SQLi | feat/exploit-sqli |
| Manuel | Por asignar | |
| Stefano | Por asignar | |
| José | Por asignar | |

Módulos pendientes de asignar: core (banner, objetivos, evidencias), recon, scan, autenticación, control de acceso, reporte.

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

## Avances del Integrante 3 (rama integrante3)

- Módulo **A07:2021 — Identification and Authentication Failures** (`src/exploit/auth.py`): ausencia de bloqueo por intentos (lista fija de baja intensidad), flags ausentes en la cookie de sesión y enumeración de usuarios. CWE-307 / CWE-1004 / CWE-204; ATT&CK **T1110** / T1539 / T1087.
- Módulo **A01:2021 — Broken Access Control / IDOR** (`src/exploit/access.py`): acceso a recursos ajenos con sesión **propia y válida** (falla la verificación de propiedad, no la identidad). CWE-639; ATT&CK **T1190**.
- Pruebas stdlib con servidor falso offline (`tests/test_auth.py` + `tests/test_access.py`, 25 pruebas) y docs: [`docs/auth-a07.md`](docs/auth-a07.md), [`docs/access-a01.md`](docs/access-a01.md).
- Credenciales y datos de terceros se redactan antes de registrar la evidencia. Reutiliza `src/core/`.
