# Módulo SQLi (A03:2021 Injection)

Explotación controlada de **Inyección SQL** en el laboratorio DVWA local.
Mapeo: **OWASP A03:2021 Injection**, **CWE-89**, **ATT&CK T1190**.
Implementado en `src/exploit/sqli.py` usando **solo la biblioteca estándar** de Python 3.

## Qué hace

Contra el endpoint `GET /vulnerabilities/sqli/` de DVWA en `http://127.0.0.1:4280`,
detecta y evidencia la SQLi con tres vectores (booleano, UNION y temporal), generando
un JSON de evidencia por vector. No reimplementa el núcleo: reutiliza la validación de
objetivo, el banner de aceptación y el registro de evidencia.

## Cómo ejecutarlo

```bash
python3 -m src exploit sqli --target http://127.0.0.1:4280
```

Al arrancar se muestra el banner de descargo ético: hay que escribir **ACEPTO** para continuar.

## Secuencia interna

1. **Login:** `GET /login.php` → se extrae el `user_token` (CSRF) → `POST /login.php` con
   `admin` / `password` + token. Se verifica que la sesión quedó establecida.
2. **Nivel de seguridad:** se fija `security=low` en la cookie y se refuerza con
   `POST /security.php` (token fresco).
3. **Baseline:** `GET` con `id=1` (payload benigno) para medir filas y tiempo de referencia.
4. **Tres vectores** sobre ese baseline.

## Los tres vectores

Payloads fijos y documentados (constantes en `sqli.py`):

- **Booleano/error** (`boolean_or`): `1' OR '1'='1' -- `
  Vulnerable si devuelve más filas que el baseline.
- **UNION** (`union_dump`): `1' UNION SELECT user, password FROM users -- `
  Extrae pares (usuario, hash) y los **redacta** (`usuario hash[:6]…`) antes de registrar;
  nunca guarda el hash completo en claro.
- **Temporal/ciego** (`time_based`): `1' AND SLEEP(3) -- `
  Decide por tiempo: `baseline + (SLEEP - margen)`. Con `SLEEP=3` y `margen=2.0` el umbral
  es +1.0 s, y exige **una confirmación** adicional para evitar falsos positivos por jitter.

## Evidencia generada

Cada vector llama una vez a `evidence.record(...)`, que escribe un JSON en
`evidence/sqli/<timestamp>-<test>.json` con:

- marca de tiempo UTC, `module`, `test`, `target`;
- `owasp=A03:2021`, `cwe=CWE-89`, `attack=T1190`;
- `vulnerable` (bool);
- `request` y extracto de `response` **sanitizados** (se redactan `password`, `token`,
  `cookie`, `phpsessid`, etc.);
- `response_sha256` y `file_sha256` (integridad).

Credenciales y hashes quedan redactados (el volcado UNION se redacta en el módulo antes
de llegar a `record`).

## Salvaguardas

- Objetivo validado por el núcleo (solo `127.0.0.1` / laboratorio); el módulo además
  rechaza redirecciones que salgan del host autorizado.
- Banner de aceptación obligatorio (**ACEPTO**) antes de explotar.
- Solo biblioteca estándar, sin dependencias externas.
- Payloads de solo lectura (`SELECT` / `OR` / `SLEEP`), número de peticiones acotado,
  sin fuerza bruta masiva ni persistencia (solo se escribe en `evidence/`).

## Cómo probar

Sin Docker (arnés offline con servidor falso, 14 pruebas en total con el resto):

```bash
env -C <raíz_repo> python3 -m unittest tests.test_sqli -v
```

Con Docker/DVWA (resumen): `cd lab && docker compose up -d --build`, inicializar la DB en
`http://127.0.0.1:4280/setup.php`, fijar DVWA Security en *Low*, ejecutar
`python3 -m src exploit sqli --target http://127.0.0.1:4280` (escribiendo **ACEPTO**) y
revisar los JSON en `evidence/sqli/`.
