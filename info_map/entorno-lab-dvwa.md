---
titulo: Entorno de pruebas — Laboratorio DVWA
tipo: nodo
---

# Entorno de pruebas — Laboratorio DVWA

Contenedor Docker con DVWA 2.5 (build desde GitHub tag 2.5) y MariaDB 10.11, sobre base PHP/Apache (php:8-apache).

- **Red:** puerto publicado solo en 127.0.0.1:4280; la base de datos está en una red interna sin acceso externo.
- **Despliegue:** `cd lab && docker compose up -d --build`.
- **Inicialización:** abrir http://127.0.0.1:4280/setup.php y pulsar "Create / Reset Database"; iniciar sesión con admin/password; fijar DVWA Security en Low.
- **Verificación:** `curl -sI http://127.0.0.1:4280/login.php` debe responder HTTP 200.
- **Recursos mínimos:** Docker Engine, 2 vCPU, 2 GB RAM.

## Relacionado
- [[arquitectura]] — cómo la herramienta invoca este entorno.
- [[plan-sqli]] — plan de pruebas de inyección SQL sobre este laboratorio.
- [[vuln-a03-sqli]] — vulnerabilidad objetivo desplegada en DVWA.
