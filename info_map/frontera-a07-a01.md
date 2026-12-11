---
titulo: Frontera conceptual A07 vs. A01
tipo: nodo
---

# Frontera conceptual A07 vs. A01

Distinción pedida por la cátedra (zona gris). La autenticación responde "¿quién eres?"; el control de acceso (autorización) responde "¿qué te está permitido hacer una vez verificado quién eres?".

- A07: fallo al confirmar identidad o gestionar la sesión (contraseñas débiles, sin bloqueo, sesiones predecibles, fijación de sesión).
- A01: fallo al decidir qué puede hacer un usuario ya autenticado como sí mismo (IDOR, elevación de privilegios).

Caso gris: la fijación o secuestro de sesión parece acceso indebido, pero su causa raíz es la gestión de sesión, por lo que se clasifica como A07.

Criterio operativo del equipo:
- Si el defecto permite hacerse pasar por otro o eludir el login, es A07.
- Si un usuario correctamente autenticado como sí mismo alcanza datos o funciones ajenas, es A01.

## Relacionado
- [[vuln-a07-auth]] — caso de fallos de autenticación
- [[vuln-a01-idor]] — caso de fallos de autorización
