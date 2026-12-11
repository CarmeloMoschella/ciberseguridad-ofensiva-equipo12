---
titulo: Arquitectura de la herramienta
tipo: nodo
---

# Arquitectura de la herramienta

Módulos desacoplados orquestados por un núcleo CLI. Flujo secuencial: el núcleo valida el objetivo contra la lista de destinos permitidos, muestra el banner ético y, tras la aceptación, invoca en orden los módulos de reconocimiento, escaneo y explotación controlada; cada módulo entrega resultados al módulo de evidencia/reporte. El submódulo de explotación agrupa A03 (SQLi), A07 (autenticación) y A01 (IDOR).

- **Stack:** Python 3.12, solo biblioteca estándar (sockets, http.client/urllib, argparse, json, re).
- **Interfaz:** CLI con argparse.
- **Salida:** reportes JSON + texto plano.
- **Entorno objetivo:** Docker.
- **Decisión clave:** la validación del objetivo está centralizada en el núcleo y se ejecuta antes que cualquier módulo.
- **Códigos de salida:** 0 correcto, 2 bloqueado (objetivo no permitido o descargo no aceptado), 3 módulo pendiente.

## Relacionado
- [[entorno-lab-dvwa]] — laboratorio Docker donde se ejecutan las pruebas.
- [[etica-legal]] — salvaguardas implementadas en el núcleo.
- [[estado-repo]] — situación actual de los módulos en el repositorio.
- [[vuln-a03-sqli]] — módulo de explotación de inyección SQL.
