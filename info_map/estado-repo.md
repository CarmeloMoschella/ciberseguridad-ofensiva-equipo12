---
titulo: Estado actual del repositorio
tipo: nodo
---

# Estado actual del repositorio

Repositorio: github.com/CarmeloMoschella/ciberseguridad-ofensiva-equipo12. Commit inicial: "Estructura inicial, lab DVWA, core y esqueleto del CLI".

**Implementado:**
- `src/core/banner.py`: banner y aceptación "ACEPTO".
- `src/core/targets.py`: lista blanca 127.0.0.1 / localhost.
- `src/core/evidence.py`: evidencia estructurada en JSON con marca de tiempo, sanitización de datos sensibles y SHA-256.
- `src/cli.py`: orquestación con argparse y códigos de salida.
- `lab/`: Docker Compose con DVWA 2.5 + MariaDB.

**Pendientes (stubs que lanzan `NotImplementedError`):**
- `src/recon/recon.py`
- `src/scan/scan.py`
- `src/exploit/sqli.py` (A03)
- `src/exploit/auth.py` (A07)
- `src/exploit/access.py` (A01)

**Uso:** `python3 -m src exploit sqli --target http://127.0.0.1:4280`

## Relacionado
- [[arquitectura]] — estructura de módulos y núcleo
- [[plan-sqli]] — plan para completar el módulo de inyección SQL
- [[integrante1-alcance]] — pieza pendiente asignada al líder técnico
- [[etica-legal]] — salvaguardas y marco legal del laboratorio
