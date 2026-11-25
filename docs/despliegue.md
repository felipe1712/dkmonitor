# Guía de Despliegue (`publico` vs `aislado`)

## 1. Servidor Público (`--profile publico`)
Contiene únicamente `api` (Rust/Axum), `postgres` (o conexión TLS a PostgreSQL) y `listmonk` (boletín con Amazon SES).
```bash
docker compose -f deploy/docker-compose.yml --profile publico up -d
```
- **Puertos:** solo `127.0.0.1:8080` (detrás de Caddy/Nginx con TLS).
- **Rol de BD:** `rol_api_publica` (mínimos privilegios).

## 2. Servidor Aislado (`--profile aislado`)
Contiene `tor`, `headlessx`, `newsloom`, `worker-senales`, `extractor`, `correlacion` y `darkweb/`.
```bash
docker compose -f deploy/docker-compose.yml --profile aislado up -d
```
- **Regla dura:** Ningún servicio del perfil `aislado` tiene sección `ports:` hacia `0.0.0.0` ni está expuesto a internet.
- **Comunicación:** Exclusivamente mediante PostgreSQL 16 (`LISTEN/NOTIFY` + tablas de cola).
