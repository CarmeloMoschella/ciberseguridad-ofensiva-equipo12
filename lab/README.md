# Laboratorio vulnerable

| Componente | Versión |
|---|---|
| DVWA | 2.5 (tag oficial, build desde GitHub) |
| MariaDB | 10.11 |
| PHP/Apache | php:8-apache (base del Dockerfile de DVWA 2.5) |
| Docker Engine | 29.4.3 (probado) |

El puerto se publica solo en 127.0.0.1:4280. La base de datos está en una red interna sin acceso externo.

## Despliegue

```
cd lab
docker compose up -d --build
```

1. Abrir http://127.0.0.1:4280/setup.php
2. Pulsar "Create / Reset Database".
3. Iniciar sesión en http://127.0.0.1:4280/login.php con admin / password.
4. En DVWA Security, fijar el nivel en Low.

## Verificación

```
curl -sI http://127.0.0.1:4280/login.php
```

Debe responder HTTP 200.

## Reinicio y limpieza

```
docker compose down
docker compose down -v
```

La segunda opción borra la base de datos.
