# A01:2021 - Broken Access Control — modulo `access`

Modulo del INTEGRANTE 3 (Equipo 12, UCAB). Herramienta CLI educativa en Python 3
(solo biblioteca estandar) contra el laboratorio propio DVWA 2.5 en `localhost`.

## Que prueba

- **OWASP:** A01:2021 - Broken Access Control
- **CWE:** CWE-284 (Improper Access Control); a nivel de autorizacion, CWE-285
  (Improper Authorization).
- **ATT&CK:** T1190 (Exploit Public-Facing Application)
- **Tests:** `broken_access_low` (caso vulnerable) y `control_high` (control negativo)

## Escenario (DVWA 2.5 — "Authorisation Bypass")

Autenticados como un usuario **NO administrador** con una sesion **propia y
valida** (`gordonb`, `user_id=2`), se solicita el endpoint de datos de usuarios:

```
GET /vulnerabilities/authbypass/get_user_data.php
```

- Con **DVWA Security = low**, el servidor devuelve los registros de **todos**
  los usuarios (incluido el administrador, `user_id=1`) sin comprobar que el
  sujeto tenga autorizacion para leerlos. Un usuario de bajo privilegio accede
  asi a datos ajenos → **Broken Access Control** (falta de verificacion de
  autorizacion a nivel de funcion).
- Con **DVWA Security = high/impossible**, el mismo endpoint responde
  `{"result":"fail","error":"Access denied"}` a un usuario no administrador.

El modulo es `vulnerable` cuando, con la sesion no-admin, la respuesta `200`
incluye registros de **otros** usuarios (`user_id != own_id`) y el servidor no
niega el acceso. La decision es pura: `is_broken_access(status, body, own_id)`.

## Control negativo integrado

El modulo tambien ejecuta el caso con **Security = high** y comprueba que recibe
`Access denied`. Asi demuestra que **no reporta un falso positivo** cuando el
control de acceso SI esta presente (`test="control_high"`, `vulnerable=False`).
Al terminar restaura `Security = low` (estado de la demostracion).

## Frontera A07 / A01 (importante)

La sesion usada es **propia y valida**: no hay suplantacion de identidad ni robo
de credenciales (eso seria **A07:2021**). Lo que falla aqui es, exclusivamente,
la **verificacion de autorizacion** sobre el recurso en el servidor: el backend
autentica la sesion pero no comprueba que el sujeto tenga permiso para leer esos
datos. Por eso el hallazgo es A01:2021 / CWE-284.

## Nota sobre el anteproyecto (cambio justificable en la defensa)

El anteproyecto (seccion 3.4) planteaba el A01 como **IDOR** sobre una API REST
(`GET /api/user/{id}`, `GET /api/order/{id}`). DVWA 2.5 **incluye** ese modulo
API con exactamente esas rutas, pero requiere dependencias PHP vía Composer
(`vulnerabilities/api/vendor/`) que **no vienen** en la imagen oficial del
contenedor, por lo que responde `HTTP 500` y **no es reproducible** en la
demostracion. Para no depender de una instalacion fragil, se demuestra el
**mismo A01:2021** sobre el modulo nativo **"Authorisation Bypass"** de DVWA,
que es reproducible sin dependencias. El vector cambia de IDOR puro (CWE-639) a
fallo de autorizacion a nivel de funcion (CWE-284/CWE-285); ambos son
**A01:2021 Broken Access Control**.

## Evidencia

Dos evidencias (`broken_access_low` y `control_high`) con
`src/core/evidence.record` en `evidence/access/`:

- `owasp="A01:2021"`, `cwe="CWE-284"`, `attack="T1190"`, `vulnerable=bool`.
- `notes` incluye la **tabla** `user_id vs acceso` (propio vs ajeno accesible)
  y la nota de frontera A07/A01.
- Los **apellidos** y cualquier campo sensible de terceros se **REDACTAN** con
  `redact_user(...)` ANTES de pasar los datos a `record` (se conservan solo
  `user_id` y nombre de pila para demostrar que el recurso es de otro usuario).

## Como ejecutarlo

Requiere aceptar el aviso de uso autorizado (pide escribir `ACEPTO`):

```
python3 -m src exploit access --target http://127.0.0.1:4280
```

Solo se permiten objetivos en `127.0.0.1` / `localhost` (ver
`src/core/targets.py`). Si el laboratorio es inaccesible o el login del usuario
falla, el modulo termina de forma **limpia** (mensaje claro, sin excepciones).

## Como probar (offline, sin Docker ni red externa)

```
python3 -m unittest tests.test_access -v
```

Las pruebas levantan un servidor FALSO (`http.server`) en `127.0.0.1` (puerto
efimero) que hace login del usuario no-admin y emula `get_user_data.php`
devolviendo todos los usuarios en `low` y `Access denied` en `high`. Se ejecuta
el `access.run` REAL y se verifica: `broken_access_low vulnerable=True`,
`control_high vulnerable=False`, que los ids ajenos (1,3,4,5) son accesibles, el
id propio (2) no cuenta como ajeno, y que los apellidos de terceros aparecen
**redactados**. Incluye unitarias de las funciones puras y los caminos de error.
