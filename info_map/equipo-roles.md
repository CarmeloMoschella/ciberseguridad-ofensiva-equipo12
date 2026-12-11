---
titulo: Organización del equipo y roles
tipo: nodo
---

# Organización del equipo y roles

Roles del equipo vinculados a módulos técnicos, verificables por commits del repositorio privado.

| Integrante | Rol | Responsabilidades |
|---|---|---|
| Integrante 1 | Líder técnico y módulo de explotación controlada | Coordina la arquitectura general; implementa el módulo de inyección SQL (A03) e integra las salvaguardas éticas. |
| Integrante 2 | Reconocimiento y escaneo | Descubrimiento de endpoints e identificación del servicio; define las entradas de la CLI. |
| Integrante 3 | Autenticación y control de acceso | Implementa A07 (fallos de autenticación) y A01 (control de acceso roto / IDOR). |
| Integrante 4 | Reporte, documentación y entorno | Módulo de evidencias/reportes, mantiene el entorno Docker y la documentación. |

**Metodología:** Git sobre repositorio privado; una rama por módulo (recon, injection, auth, access-control, report); integración por pull request con revisión entre pares; acceso restringido a los 4 integrantes y al docente.

**Estado en el repositorio:** según el README, el líder técnico / SQLi es Carmelo (rama `feat/exploit-sqli`); los demás integrantes figuran "por asignar".

## Relacionado
- [[integrante1-alcance]] — responsabilidades detalladas del líder técnico (Integrante 1)
- [[estado-repo]] — avance real del código por módulo
- [[arquitectura]] — estructura general que coordina el líder técnico
