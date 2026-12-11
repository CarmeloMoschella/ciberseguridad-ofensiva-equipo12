# Módulo de reporte (Integrante 4)

Consolida la evidencia que generan los demás módulos en un informe único.
Es de **solo lectura local**: no ataca nada, no requiere `--target` ni el banner
de aceptación. Solo biblioteca estándar.

## Qué hace

Recorre `evidence/<módulo>/*.json` (el formato que produce `src/core/evidence.py`),
los agrega y genera:

- `evidence/report.json`: resumen consolidado (total de hallazgos, conteo por
  módulo y por categoría OWASP, número de hallazgos vulnerables y una lista
  compacta con módulo/test/owasp/cwe/attack/vulnerable/timestamp).
- Un **resumen en texto** por salida estándar.

Si no hay evidencia, informa "sin evidencia" y termina con código 0 (sin error).

## Cómo ejecutarlo

```bash
python3 -m src report
```

## Cómo probar

```bash
env -C <raíz_repo> python3 -m unittest tests.test_report -v
```

Las pruebas usan un directorio de evidencia sintético temporal (incluye un JSON
corrupto para comprobar que se omite sin romper el informe).

## Notas

- `load_evidence` lee solo `evidence/*/*.json`, por lo que `evidence/report.json`
  no se cuenta a sí mismo; los JSON ilegibles se omiten.
- Funciones puras testeables: `load_evidence`, `summarize`, `format_text`.
