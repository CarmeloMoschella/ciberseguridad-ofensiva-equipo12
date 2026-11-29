---
titulo: A07:2021 — Identification and Authentication Failures
tipo: nodo
---

# A07:2021 — Identification and Authentication Failures

Fallos en la verificación de identidad y en la gestión de sesión: ausencia de bloqueo tras intentos fallidos, contraseñas débiles o por defecto, enumeración de usuarios, tokens de sesión predecibles o expuestos, y cookies de sesión sin atributos de seguridad.

Escenario:
- `POST /login` sin límite de intentos.
- Endpoint de recuperación que confirma si un usuario existe.
- Cookie de sesión sin `HttpOnly`, `Secure` o `SameSite`.

Evidencia: número de intentos admitidos sin bloqueo, par usuario/contraseña validado desde una lista controlada de laboratorio, y atributos ausentes de la cookie.

Técnica ATT&CK: T1110 (Brute Force). La frontera con A01 se detalla aparte.

## Relacionado
- [[frontera-a07-a01]] — límite conceptual con el control de acceso
- [[vuln-a01-idor]] — categoría contigua, de autorización
- [[mitre-attack]] — mapeo de la técnica T1110
