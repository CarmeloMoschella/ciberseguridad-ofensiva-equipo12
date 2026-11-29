# Reconocimiento y Escaneo (Integrante 2)

Dos modulos de la fase previa a la explotacion, escritos **solo con la biblioteca
estandar de Python 3** y dirigidos a un laboratorio DVWA **propio en localhost**.
Ninguno explota nada: solo descubren e identifican.

## Que hacen

### `recon` — Reconocimiento (MITRE ATT&CK T1595 Active Scanning)
- `src/recon/recon.py`.
- Recorre una **wordlist pequena y fija** (`recon.WORDLIST`, p. ej. `login.php`,
  `index.php`, `setup.php`, `vulnerabilities/sqli/`, `robots.txt`, ...) haciendo
  un GET a cada ruta. El numero de peticiones esta **acotado** a la wordlist: es
  descubrimiento dirigido (T1595.003 Wordlist Scanning), no fuerza bruta masiva.
- Clasifica cada ruta como **descubierta** si el status es `200/301/302/403`, y
  como **ausente** si es `404` o hay error de red.
- Cliente HTTP minimo (urllib + cookiejar + guardia de host). No sigue
  redirecciones: necesita ver el `301/302` literal para clasificarlo.

### `scan` — Identificacion de servicio (MITRE ATT&CK T1046)
- `src/scan/scan.py`.
- Hace una peticion (`/login.php`) y extrae:
  - la cabecera **`Server`** (`parse_server_header`),
  - la marca **`DVWA`** en el HTML (`looks_like_dvwa`),
  - la cookie **`PHPSESSID`** en `Set-Cookie`, pista de PHP (`has_php_session`).
- Cliente HTTP minimo con cookiejar y guardia de host (rechaza redirecciones a
  otro host).

## Como ejecutarlos

Desde la raiz del worktree (`/root/cybersecurity/wt-int2`), con el laboratorio
DVWA escuchando (ejemplo en el puerto 4280):

```
python3 -m src recon --target http://127.0.0.1:4280
python3 -m src scan  --target http://127.0.0.1:4280
```

El objetivo se valida contra la lista permitida (`src/core/targets.py`): solo
`127.0.0.1` / `localhost`.

## Evidencia generada

Cada ejecucion escribe **un** fichero JSON de evidencia via
`src/core/evidence.record(...)` bajo `evidence/<modulo>/`:

| Campo    | `recon`            | `scan`           |
|----------|--------------------|------------------|
| `test`   | `recon_endpoints`  | `scan_service`   |
| `owasp`  | `N/A`              | `N/A`            |
| `cwe`    | `N/A`              | `N/A`            |
| `attack` | `T1595`            | `T1046`          |
| `vulnerable` | `false` (descubrimiento, no vulnerabilidad) | `false` (identificacion, no vulnerabilidad) |
| `notes`  | rutas descubiertas y sus codigos | servicio/version y tecnologia detectada |

## Mapeo ATT&CK

- **T1595 Active Scanning** (y T1595.003 Wordlist Scanning) — `recon`.
- **T1046 Network Service Discovery** — `scan`.

## Manejo de errores

Si el laboratorio no es accesible (conexion rechazada, timeout, `URLError`), cada
modulo imprime un mensaje `[ERROR] ...` claro y retorna una lista vacia **sin
propagar excepcion**. El CLI solo captura `NotImplementedError`, por eso todo
otro fallo se gestiona dentro del modulo.

## Como probar

Pruebas con `unittest` de la stdlib (NO pytest). Levantan un servidor FALSO
(`http.server`) en `127.0.0.1` con puerto efimero y ejecutan los `run(...)`
reales; la evidencia va a un directorio temporal que se limpia al terminar.

```
env -C /root/cybersecurity/wt-int2 python3 -m unittest tests.test_recon_scan -v
```
