# Modulo `auth` — A07:2021 Identification and Authentication Failures

Modulo de explotacion controlada del Integrante 3 (UCAB, Equipo 12). Solo usa la
biblioteca estandar de Python 3 y se ejecuta **unicamente** contra el laboratorio
local DVWA autorizado (`127.0.0.1` / `localhost`).

## Que prueba

Tres comprobaciones de **baja intensidad** sobre el login (`/login.php`):

| Comprobacion | `test` | OWASP | CWE | ATT&CK | Significado |
|---|---|---|---|---|---|
| Ausencia de bloqueo por intentos | `no_lockout` | A07:2021 | CWE-307 | T1110 | Prueba una lista FIJA y pequena de pares usuario/contrasena de laboratorio (max. 5) y cuenta cuantos intentos se admiten sin que se active ningun bloqueo. |
| Atributos de la cookie de sesion | `cookie_flags` | A07:2021 | CWE-1004 / CWE-614 | T1539 | Parsea la cabecera `Set-Cookie` y detecta ausencia de `HttpOnly`, `Secure` y `SameSite`. |
| Enumeracion de usuarios | `user_enum` | A07:2021 | CWE-204 | T1087 | Compara (normalizando el token CSRF) la respuesta para un usuario valido y uno inexistente con la misma contrasena incorrecta. |

## Como ejecutarlo

Desde la raiz del proyecto. El CLI pide escribir `ACEPTO` (descargo de uso academico):

```
python3 -m src exploit auth --target http://127.0.0.1:4280
```

El objetivo se valida contra la lista blanca de hosts (`127.0.0.1` / `localhost`):
cualquier otro host se bloquea. Si el laboratorio no responde, el modulo termina de
forma limpia con un mensaje de error, **sin propagar excepciones**.

## Evidencia

Cada comprobacion genera un registro JSON via `src.core.evidence.record` en
`evidence/auth/`, con: `timestamp_utc`, `module`, `test`, `target`, `owasp`, `cwe`,
`attack`, `vulnerable` (bool), `request`, `response_excerpt`, `response_sha256`,
`notes` y hash del fichero.

**Redaccion:** nunca se escribe una contrasena en claro. Las contrasenas de la lista
se sustituyen por `[REDACTADO len=N]` (solo longitud) y el valor de la cookie de
sesion se sustituye por `[REDACTADO]` conservando sus atributos.

## Etica y alcance

- Intensidad **baja**: la lista de credenciales es fija, documentada y de 5 pares
  como maximo; no es fuerza bruta masiva, solo verifica si existe control de bloqueo.
- Solo contra el laboratorio propio y autorizado en `localhost`.
- Toda accion queda registrada como evidencia reproducible (sin aleatoriedad).

## Como probar (offline, sin Docker)

Pruebas con `unittest` de la stdlib y un servidor `http.server` falso en `127.0.0.1`
(puerto efimero, en un hilo) que emula un login sin bloqueo, con `Set-Cookie`
inseguro y respuestas distinguibles por usuario:

```
env -C /root/cybersecurity/wt-int3 python3 -m unittest tests.test_auth -v
```
