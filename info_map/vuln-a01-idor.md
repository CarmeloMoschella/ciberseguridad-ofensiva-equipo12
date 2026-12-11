---
titulo: A01:2021 — Broken Access Control (IDOR)
tipo: nodo
---

# A01:2021 — Broken Access Control (IDOR)

Referencia directa insegura a objetos (IDOR): un usuario autenticado accede a recursos de otro manipulando un identificador, por ausencia de verificación de propiedad del recurso en el servidor.

Escenario: autenticado como usuario A se solicitan identificadores del usuario B en `GET /api/order/{id}` y `GET /api/user/{id}/profile`.

Evidencia: tabla de identificadores probados frente a accesibles, cuerpo de respuesta con datos ajenos, código 200 donde se esperaba 403, y sesión usada.

La sesión es propia y válida; lo que falla es la autorización.

## Relacionado
- [[frontera-a07-a01]] — criterio para distinguir autenticación de autorización
- [[vuln-a07-auth]] — categoría contigua, de autenticación
- [[mitre-attack]] — referencia de técnicas ATT&CK
