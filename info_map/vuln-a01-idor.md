---
titulo: A01:2021 — Broken Access Control (IDOR)
tipo: nodo
---

# A01:2021 — Broken Access Control (IDOR)

Referencia directa insegura a objetos (IDOR): un usuario autenticado accede a recursos de otro manipulando un identificador, por ausencia de verificación de propiedad del recurso en el servidor.

Escenario del anteproyecto: autenticado como usuario A se solicitan identificadores del usuario B en `GET /api/order/{id}` y `GET /api/user/{id}/profile`.

> **Implementado (ver `docs/access-a01.md`):** DVWA 2.5 trae ese módulo API con esas rutas, pero necesita dependencias Composer ausentes en la imagen (responde HTTP 500), así que no es reproducible en la demo. El módulo `access` demuestra el **mismo A01:2021** sobre el endpoint nativo `vulnerabilities/authbypass/get_user_data.php`: un usuario no administrador lee datos de otros usuarios por falta de verificación de autorización (CWE-284/CWE-285), con control negativo en Security=high.

Evidencia: tabla de identificadores probados frente a accesibles, cuerpo de respuesta con datos ajenos, código 200 donde se esperaba 403, y sesión usada.

La sesión es propia y válida; lo que falla es la autorización.

## Relacionado
- [[frontera-a07-a01]] — criterio para distinguir autenticación de autorización
- [[vuln-a07-auth]] — categoría contigua, de autenticación
- [[mitre-attack]] — referencia de técnicas ATT&CK
