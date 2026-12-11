# Arquitectura de la herramienta

CLI en Python 3, solo biblioteca estándar. Punto de entrada: `python -m src <comando>`.

> **Estado de implementación:** `core`, `recon` y `scan` están implementados y probados
> contra el laboratorio. Los módulos `exploit` (`sqli`, `auth`, `access`) y `report` están
> en desarrollo (una rama por integrante); este documento describe la **arquitectura objetivo**
> del proyecto completo.

## Estructura

```
src/
├── __main__.py      punto de entrada
├── cli.py           argparse, validación y despacho a módulos
├── core/
│   ├── banner.py    descargo y aceptación (ACEPTO)
│   ├── targets.py   lista blanca de objetivos
│   └── evidence.py  registro de evidencia JSON (saneado + SHA-256)
├── recon/recon.py   reconocimiento (T1595)
├── scan/scan.py     identificación de servicio (T1046)
├── exploit/
│   ├── sqli.py      A03 Injection
│   ├── auth.py      A07 Authentication Failures
│   └── access.py    A01 Broken Access Control (DVWA authbypass)
└── report/report.py consolidación de evidencia
```

## Flujo de ejecución

```mermaid
flowchart TD
    A[python -m src comando] --> B{¿comando = report?}
    B -- sí --> R[report: lee evidence/] --> RJ[evidence/report.json + resumen]
    B -- no --> C{¿objetivo permitido?<br/>targets.py}
    C -- no --> X1[BLOQUEADO<br/>código 2]
    C -- sí --> D{¿comando = exploit?}
    D -- sí --> E{¿escribe ACEPTO?<br/>banner.py}
    E -- no --> X2[BLOQUEADO<br/>código 2]
    E -- sí --> M[módulo exploit:<br/>sqli / auth / access]
    D -- no --> N[módulo recon / scan]
    M --> V[evidence.record]
    N --> V
    V --> F[evidence/&lt;módulo&gt;/*.json]
```

## Flujo de una auditoría completa

```mermaid
flowchart LR
    recon --> scan --> sqli & auth & access --> report
```

## Códigos de salida

| Código | Significado |
|---|---|
| 0 | Ejecución correcta |
| 1 | Error |
| 2 | Bloqueado (objetivo no permitido o descargo no aceptado) |
| 3 | Módulo pendiente de implementar |

## Formato de la evidencia

Cada prueba escribe un JSON en `evidence/<módulo>/` con: `timestamp_utc`, `module`,
`test`, `target`, `owasp`, `cwe`, `attack`, `vulnerable`, `request` y
`response_excerpt` (saneados), `response_sha256` y `notes`.
