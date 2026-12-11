---
titulo: Plan de implementación — Módulo SQLi (A03:2021)
tipo: nodo
---

# Plan de implementación — Módulo SQLi (A03:2021)

Plan técnico para convertir `src/exploit/sqli.py` (hoy un stub que lanza
`NotImplementedError`) en un módulo funcional que detecte y explote de forma
controlada la Inyección SQL del laboratorio DVWA, usando **solo la biblioteca
estándar de Python 3.12** y reutilizando el núcleo ya implementado.

---

## 1. Objetivo y entregable

**Objetivo:** demostrar y evidenciar la vulnerabilidad A03:2021 (Injection / SQLi,
CWE-89, ATT&CK T1190) en el endpoint `GET /vulnerabilities/sqli/` de DVWA 2.5
(http://127.0.0.1:4280), con tres vectores: booleano/error, UNION y temporal/ciego.

**Entregables:**
1. `src/exploit/sqli.py` funcional, que respeta el contrato de módulo
   (`NAME`, `DESCRIPTION`, `run(target, options)`) y añade inyección de
   dependencia del transporte HTTP: `run(target, options, http=None)`.
2. Generación de evidencia estructurada por vector mediante
   `src/core/evidence.record(...)`.
3. Suite de pruebas: unitarias (funciones puras) + integración offline contra un
   servidor falso que emula el contrato de DVWA (ver §5). Ubicación sugerida:
   `tests/test_sqli.py`.

**No se reimplementa** nada del núcleo: `validate_target`, `require_acceptance`,
`record` y la orquestación del CLI ya existen y se reutilizan tal cual.

---

## 2. Diseño del módulo

### 2.1 Cliente HTTP (solo stdlib)

- `http.cookiejar.CookieJar` para mantener la sesión (PHPSESSID) y la cookie
  `security`.
- `urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))` como
  transporte. Se encapsula en una clase ligera, p. ej. `HttpClient`, con métodos
  `get(url, timeout)` y `post(url, data, timeout)` que devuelven
  `(status, headers, body_bytes, elapsed_seconds)`.
- **Timeouts explícitos** en toda petición (p. ej. `TIMEOUT = 10` s; para el
  vector temporal, un timeout mayor que el SLEEP, p. ej. `TIMEOUT_SLEEP = 15` s).
- **Inyección de dependencia:** `run(target, options, http=None)`. Si `http` es
  `None`, el módulo construye un `HttpClient` real; en pruebas se pasa un stub que
  implementa la misma interfaz, permitiendo verificar la lógica sin red.
- **Medición de tiempo:** `time.monotonic()` alrededor de cada petición para el
  umbral temporal.

### 2.2 Funciones puras (testeables sin red)

Se aíslan para poder probarlas con fixtures de HTML:

- `parse_user_token(html: str) -> str | None`: extrae el campo oculto CSRF con
  regex, p. ej. `name=['"]user_token['"]\s+value=['"]([0-9a-f]+)['"]`
  (tolerante al orden de atributos; si falla, devuelve `None`).
- `build_sqli_url(base: str, payload: str) -> str`: compone la URL del endpoint
  con `urllib.parse.urlencode({"id": payload, "Submit": "Submit"})`
  (codificación correcta de comillas y espacios; no concatenar a mano).
- `count_result_rows(html: str) -> int`: cuenta coincidencias de las filas que
  DVWA refleja en "low" (patrón `First name:` / `Surname:`) para distinguir
  baseline (1 fila) de inyección booleana (múltiples filas).
- `exceeds_time_threshold(elapsed: float, baseline: float, sleep_s: float,
  margin: float = 2.0) -> bool`: decide el vector temporal como
  `elapsed > baseline + (sleep_s - margin)` o, de forma más conservadora,
  `elapsed >= baseline + margin` con `sleep_s = 3`. Función pura, sin efectos.
- `looks_like_login(html: str, url: str) -> bool`: detecta que la respuesta sigue
  siendo `login.php` (sesión no establecida).
- `redact_dump(rows: list[tuple[str, str]]) -> str`: redacta credenciales antes
  de pasarlas a evidencia: `usuario + " " + hash[:6] + "…"` (nunca el hash
  completo en claro). Ver §4.

### 2.3 Secuencia de `run(target, options, http=None)`

1. **Preparar transporte:** instanciar `HttpClient` si `http is None`.
2. **Login:**
   a. `GET /login.php` → extraer `user_token` con `parse_user_token`; la cookie
      PHPSESSID queda en el `CookieJar`.
   b. `POST /login.php` con `username=admin`, `password=password`,
      `user_token=<token>`, `Login=Login`.
   c. Verificar con `looks_like_login` que ya no estamos en la página de login.
3. **Fijar nivel de seguridad bajo:** inyectar la cookie `security=low` en el
   `CookieJar` y, como refuerzo, `POST /security.php` con `security=low` +
   `user_token` fresco (re-extraído de la página de seguridad).
4. **Baseline:** `GET` del endpoint con `id=1` (payload benigno) → medir
   `baseline_elapsed` y registrar `count_result_rows` (debe ser 1).
5. **Ejecutar los 3 vectores** (payloads fijos y documentados):
   - (a) Booleano/error: `1' OR '1'='1' -- ` → vulnerable si
     `count_result_rows(resp) > baseline_rows`.
   - (b) UNION: `1' UNION SELECT user, password FROM users -- ` → vulnerable si
     aparecen filas con credenciales; extraer pares (usuario, hash) y **redactar**.
   - (c) Temporal/ciego: `1' AND SLEEP(3) -- ` → medir `elapsed` y decidir con
     `exceeds_time_threshold`; **una** confirmación adicional para reducir falsos
     positivos.
6. **Registrar evidencia** por cada vector con `evidence.record(...)` usando
   `module="sqli"`, `owasp="A03:2021"`, `cwe="CWE-89"`, `attack="T1190"`.
7. **Resumen por stdout** (texto plano) y retorno limpio (sin excepciones no
   controladas — ver §4). El CLI solo captura `NotImplementedError`, así que
   cualquier otro error debe gestionarse dentro del módulo.

---

## 3. Formato de evidencia por vector

Por cada vector se invoca una vez `evidence.record(...)`. La función ya produce
un JSON en `evidence/sqli/<timestamp>-<test>.json` con sanitización y SHA-256.
Mapa de argumentos:

| Argumento        | Valor por vector |
|------------------|------------------|
| `module`         | `"sqli"` |
| `test`           | `"boolean_or"`, `"union_dump"`, `"time_based"` |
| `target`         | URL completa del endpoint invocado (con el payload) |
| `owasp`          | `"A03:2021"` |
| `cwe`            | `"CWE-89"` |
| `attack`         | `"T1190"` |
| `vulnerable`     | `bool` según la heurística del vector |
| `request`        | método + URL + cuerpo del POST relevante (sanitizado por `record`) |
| `response_body`  | HTML de la respuesta (de ahí sale el extracto de 500 chars) |
| `notes`          | contexto legible del hallazgo |

Contenido de `notes` por vector:
- **boolean_or:** `baseline_rows=1, filas_inyeccion=N` → múltiples filas confirman
  inyección booleana.
- **union_dump:** volcado **ya redactado** (`admin 5f4dcc…`, etc.); se indica
  número de cuentas recuperadas, nunca hashes completos.
- **time_based:** `baseline=<s>, elapsed=<s>, umbral=baseline+margen, SLEEP=3,
  confirmado=si/no`.

> **Importante (redacción):** `record` sanitiza `password=`, `token=`, `cookie=`,
> `set-cookie`, `authorization`, `phpsessid`, pero **no** redacta un hash suelto
> dentro de una tabla HTML (p. ej. `admin  5f4dcc3b...`). Por eso el módulo debe
> redactar el volcado UNION **antes** de pasarlo a `record` (ver §4).

---

## 4. Casos borde y mitigaciones

**Laboratorio no accesible / conexión rechazada (`urllib.error.URLError`,
`ConnectionRefusedError`, `socket.timeout`).**
Envolver las peticiones en `try/except`. Al fallar: imprimir
`[ERROR] laboratorio no accesible` por stdout, registrar (si procede) una nota y
**terminar de forma limpia** con un retorno controlado. No propagar la excepción:
el CLI solo atrapa `NotImplementedError`, por lo que una excepción no controlada
produciría un traceback en lugar de una salida ordenada.

**Login fallido o token ausente/cambiado.**
Re-extraer `user_token` en **cada** POST (login y security.php), porque DVWA
regenera el token. Si `parse_user_token` devuelve `None`, abortar con mensaje
claro. Tras el POST de login, usar `looks_like_login` para confirmar sesión; si
sigue en `login.php`, no continuar con los vectores.

**Nivel de seguridad distinto de "low".**
Fijar `security=low` en el `CookieJar` y reenviarlo en cada petición (la cookie
viaja automáticamente con el opener); reforzar con `POST /security.php`. Así se
garantiza el reflejo de filas que requiere la detección.

**Falsos positivos en el vector temporal (jitter de red).**
Medir `baseline_elapsed` antes; exigir margen (`elapsed > baseline + 2 s` con
`SLEEP(3)`); repetir **una** confirmación y exigir que ambas superen el umbral;
sleeps acotados (SLEEP de 3 s) y número de peticiones **limitado** (baseline +
3 vectores + 1 confirmación). Sin bucles agresivos ni barridos: se evita cualquier
efecto tipo DoS sobre el laboratorio.

**Credenciales/hashes recuperados en la evidencia.**
`redact_dump` transforma cada par en `usuario + hash[:6] + "…"` antes de llegar a
`record`. Nunca se almacena el hash completo en claro en el JSON de evidencia ni
se imprime por stdout. Esto cubre el hueco conocido de `record` con hashes sueltos
en tablas HTML.

**Redirecciones de `urllib` que pudieran salir del host.**
Defensa en profundidad: aunque el objetivo ya es `127.0.0.1` (validado por el
núcleo), revalidar que el host de cualquier URL final tras redirección siga siendo
el objetivo autorizado (comparar con `urllib.parse.urlparse(...).hostname`). Si no,
abortar la petición. (Opcionalmente, un `HTTPRedirectHandler` que compruebe el
destino.)

**Respuestas no UTF-8.**
`record` ya decodifica con `errors="replace"`. El módulo mantiene coherencia
bytes/str: trabaja con `bytes` del cuerpo y decodifica con
`body.decode("utf-8", "replace")` solo para parseo/regex; a `record` se le pasa el
cuerpo tal como espera su contrato.

**Reproducibilidad.**
Payloads fijos y documentados como constantes al inicio del módulo; timeouts
explícitos; sin aleatoriedad en la lógica de decisión; umbral temporal con
constantes nombradas (`SLEEP_SECONDS = 3`, `TIME_MARGIN = 2.0`).

---

## 5. Estrategia de pruebas sin Docker

En este entorno **no hay Docker**, por lo que la verificación principal es un arnés
offline con stdlib.

### 5.1 Pruebas unitarias de funciones puras

Con `unittest` y fixtures de HTML de ejemplo (recortes reales de DVWA guardados
como strings/archivos en `tests/fixtures/`):
- `parse_user_token`: token presente, ausente, con atributos en distinto orden.
- `build_sqli_url`: codificación correcta de comillas/espacios del payload.
- `count_result_rows`: 0, 1 y múltiples filas.
- `exceeds_time_threshold`: por debajo del umbral, justo en el margen, por encima.
- `looks_like_login` y `redact_dump`: casos positivos/negativos y redacción.

### 5.2 Integración offline (método de verificación principal)

Servidor **falso** que emula el contrato de DVWA, levantado con
`http.server.HTTPServer` + `BaseHTTPRequestHandler` en `127.0.0.1` (dentro de la
lista blanca), en un hilo (`threading.Thread`) durante la prueba:
- `GET /login.php`: devuelve HTML con un `user_token` y fija cookie PHPSESSID.
- `POST /login.php`: valida `admin/password` + `user_token`; responde con sesión
  (redirección o página distinta de login).
- `POST /security.php` y cookie `security=low`: acepta el nivel bajo.
- `GET /vulnerabilities/sqli/`:
  - `id=1` → una fila (`First name: ... Surname: ...`).
  - payload booleano → **múltiples** filas.
  - payload UNION → filas con `usuario` + `hash` de ejemplo.
  - payload con `SLEEP(3)` → el handler **duerme** ~3 s antes de responder.

Se ejecuta el **módulo real** (`run(target, options)` apuntando a
`http://127.0.0.1:<puerto>`) contra este servidor y se verifica: evidencia creada
por vector, `vulnerable=True` donde corresponde, redacción del volcado y detección
temporal. El objetivo sigue siendo `127.0.0.1`, por lo que respeta la lista blanca
del núcleo.

### 5.3 Integración real contra DVWA (cuando haya Docker)

Procedimiento documentado para el entorno con Docker:
`cd lab && docker compose up -d --build`; inicializar DB en
http://127.0.0.1:4280/setup.php; fijar DVWA Security en Low; ejecutar
`python3 -m src exploit sqli --target http://127.0.0.1:4280` (escribiendo
`ACEPTO` en el banner) y revisar los JSON en `evidence/sqli/`.

---

## 6. Encaje con las salvaguardas y el enunciado

- **Solo biblioteca estándar:** `urllib`, `http.cookiejar`, `http.server`
  (pruebas), `re`, `time`, `json`, `threading`, `unittest`. Sin dependencias
  externas.
- **Objetivo validado por el núcleo:** `validate_target` se ejecuta en el CLI
  **antes** del módulo; el módulo no evade ni duplica esa validación, y refuerza
  el control de host en redirecciones (defensa en profundidad).
- **Banner ético:** `require_acceptance()` exige "ACEPTO" antes de explotar; el
  módulo asume que ya se aceptó.
- **Sin persistencia agresiva:** no se escribe nada fuera de `evidence/`; no se
  modifican datos del objetivo (payloads de solo lectura: `SELECT`/`OR`/`SLEEP`).
- **Sin fuerza bruta masiva:** número de peticiones acotado, sleeps limitados, sin
  bucles de barrido; se evita cualquier impacto tipo DoS.
- **Confidencialidad:** credenciales/hashes redactados antes de la evidencia.

---

## 7. Checklist de "terminado" (Definition of Done)

- [ ] `src/exploit/sqli.py` implementa `run(target, options, http=None)` y
      conserva `NAME="sqli"` y `DESCRIPTION="A03:2021 Injection (SQLi)"`.
- [ ] Secuencia completa: login (token→POST) → security=low → baseline →
      3 vectores → evidencia por vector.
- [ ] Funciones puras implementadas y aisladas (`parse_user_token`,
      `build_sqli_url`, `count_result_rows`, `exceeds_time_threshold`,
      `looks_like_login`, `redact_dump`).
- [ ] Evidencia generada por vector con `owasp="A03:2021"`, `cwe="CWE-89"`,
      `attack="T1190"` y `vulnerable` correcto.
- [ ] Volcado UNION redactado antes de `record` (sin hashes completos en claro).
- [ ] Vector temporal con baseline + margen + 1 confirmación (sin falsos positivos
      triviales).
- [ ] Manejo de laboratorio no accesible: `[ERROR] laboratorio no accesible`, sin
      excepción no controlada.
- [ ] Timeouts explícitos y payloads fijos documentados (reproducibilidad).
- [ ] Pruebas unitarias de funciones puras (verdes).
- [ ] Prueba de integración offline contra el servidor falso (verde), ejecutando
      el módulo real.
- [ ] Revalidación de host en redirecciones (host = objetivo autorizado).
- [ ] Solo biblioteca estándar; sin dependencias nuevas.
- [ ] Procedimiento de integración real contra DVWA documentado.

---

## Relacionado
- [[vuln-a03-sqli]] — descripción de la vulnerabilidad A03 a explotar
- [[entorno-lab-dvwa]] — laboratorio DVWA donde se ejecuta la prueba
- [[estado-repo]] — estado actual del código del repositorio
- [[integrante1-alcance]] — alcance asignado al líder técnico
- [[arquitectura]] — estructura de módulos y núcleo de la herramienta
