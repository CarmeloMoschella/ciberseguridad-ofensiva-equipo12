---
titulo: Alcance del Integrante 1 (líder técnico)
tipo: nodo
---

# Alcance del Integrante 1 (líder técnico)

Según el anteproyecto (§9), el Integrante 1 coordina la arquitectura general, implementa el módulo de explotación de inyección SQL (A03:2021) e integra las salvaguardas éticas.

**Estado:** las salvaguardas (banner, lista blanca de objetivos, evidencia) y el esqueleto del CLI ya existen en el núcleo. La pieza técnica pendiente es `src/exploit/sqli.py`, hoy un stub.

**Trabajo a completar:** implementar detección y explotación controlada de SQLi contra el laboratorio DVWA, con al menos un vector basado en error y otro basado en tiempo. Debe generar evidencia estructurada por hallazgo mediante `src/core/evidence.py` y usar solo la biblioteca estándar.

## Relacionado
- [[vuln-a03-sqli]] — descripción de la vulnerabilidad A03 a explotar
- [[plan-sqli]] — plan detallado del módulo de inyección SQL
- [[etica-legal]] — marco ético y legal que deben cumplir las pruebas
- [[estado-repo]] — estado actual del código del repositorio
- [[equipo-roles]] — rol del Integrante 1 dentro del equipo
