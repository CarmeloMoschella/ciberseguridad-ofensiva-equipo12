# A01:2021 - Broken Access Control (IDOR) — modulo `access`

Modulo del INTEGRANTE 3 (Equipo 12, UCAB). Herramienta CLI educativa en Python 3
(solo biblioteca estandar) contra el laboratorio propio en `localhost`.

## Que prueba

- **OWASP:** A01:2021 - Broken Access Control
- **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR); a
  nivel general tambien CWE-284 (Improper Access Control)
- **ATT&CK:** T1190 (Exploit Public-Facing Application)
- **Test:** `idor`

## Escenario (IDOR) y contrato

Autenticados como el **usuario A** con una sesion **propia y valida**, se
solicitan identificadores que pertenecen a **otros usuarios** en un endpoint de
tipo:

```
GET /api/user/{id}
```

Se prueba un rango **pequeño y acotado** de identificadores, constante y
documentada en el codigo:

```
ID_RANGE = (1, 2, 3, 4, 5)   # ids 1..5
OWN_ID   = 1                 # el usuario A es duenno del recurso id=1
```

Un recurso se considera **accesible indebidamente** cuando el servidor responde
`200` con datos de **otro** usuario alli donde se esperaba `403`/`404`. La
decision es pura y esta en `is_unauthorized_access(status, body, own_id, req_id)`:

- recurso **propio** (`req_id == own_id`) con `200` -> acceso **legitimo** (no IDOR);
- `401`/`403`/`404` sobre recurso ajeno -> **denegacion correcta** (no IDOR);
- `200` sobre recurso ajeno con datos de otro usuario -> **IDOR**.

El modulo es `vulnerable` si al menos un recurso ajeno resulto accesible.

## Frontera A07 / A01 (importante)

La sesion usada es **propia y valida**: no hay suplantacion de identidad ni robo
de credenciales (eso seria **A07:2021 Identification and Authentication
Failures**). Lo que falla aqui es, exclusivamente, la **verificacion de
propiedad del recurso** en el servidor: el backend autentica la sesion pero no
comprueba que el objeto solicitado pertenezca a quien lo pide. Por eso el
hallazgo es A01:2021 / CWE-639.

## Evidencia

Se genera **una** evidencia (`test="idor"`) con `src/core/evidence.record`:

- `owasp="A01:2021"`, `cwe="CWE-639"`, `attack="T1190"`, `vulnerable=bool`.
- `notes` incluye una **tabla** `identificador vs accesible` con el codigo de
  estado y el propietario de cada id probado, mas la lista de ids ajenos
  accesibles y la nota de frontera A07/A01.
- Los **datos sensibles de otros usuarios** (email, password, telefono, token,
  direccion, etc.) se **REDACTAN** con `redact_user(...)` ANTES de pasarlos a
  `record` (se conservan solo `id` y `username` para demostrar que el recurso es
  de otro usuario). `evidence.record` ademas sanea el excerpt.

Las evidencias se guardan como JSON en `evidence/access/` (o en la raiz indicada
por `options.evidence_root`).

## Como ejecutarlo

Requiere aceptar el aviso de uso autorizado (pide escribir `ACEPTO`):

```
python3 -m src exploit access --target http://127.0.0.1:4280
```

Solo se permiten objetivos en `127.0.0.1` / `localhost` (ver
`src/core/targets.py`). Si el laboratorio es inaccesible o el login del usuario A
falla, el modulo termina de forma **limpia** (mensaje claro, sin excepciones) y
no genera evidencia.

## Como probar (offline, sin Docker ni red externa)

```
env -C /root/cybersecurity/wt-int3 python3 -m unittest tests.test_access -v
```

Las pruebas levantan un servidor FALSO (`http.server`) en `127.0.0.1` (puerto
efimero) que hace login del usuario A y expone `GET /api/user/{id}` devolviendo
`200` con los datos de **cualquier** id sin verificar propiedad (vulnerable a
IDOR). Se ejecuta el `access.run` REAL y se verifica: `idor vulnerable=True`,
que los ids ajenos (2..5) son accesibles, el id propio (1) no se marca como
indebido, y que los datos sensibles de terceros aparecen **redactados**. Incluye
unitarias de las funciones puras y los caminos de error (laboratorio inaccesible
y login fallido -> retorno limpio).
