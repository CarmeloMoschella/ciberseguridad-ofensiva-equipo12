---
titulo: A03:2021 — Injection (Inyección SQL)
tipo: nodo
---

# A03:2021 — Injection (Inyección SQL)

Vector: concatenación insegura de la entrada del usuario en la consulta SQL.

Escenario de prueba en DVWA: `GET /vulnerabilities/sqli/?id=<payload>&Submit=Submit`. Requiere sesión autenticada y nivel de seguridad "low".

Vectores a demostrar:
1. Basado en error/booleano: `1' OR '1'='1' -- ` (devuelve múltiples filas).
2. UNION para volcar credenciales: `1' UNION SELECT user,password FROM users -- `.
3. Basado en tiempo/ciego: `1' AND SLEEP(3) -- ` (se mide la latencia).

Evidencia: consulta vulnerable registrada, diferencia de tiempos, filas o volcado recuperado (credenciales redactadas), marca de tiempo y código HTTP.

Debilidad asociada: CWE-89. Técnica ATT&CK: T1190.

## Relacionado
- [[mitre-attack]] — mapeo de la técnica T1190
- [[arquitectura]] — componentes del laboratorio y flujo de la aplicación
- [[plan-sqli]] — plan de pruebas de inyección SQL
- [[entorno-lab-dvwa]] — entorno donde se ejecuta la prueba
- [[integrante1-alcance]] — alcance asignado al integrante
