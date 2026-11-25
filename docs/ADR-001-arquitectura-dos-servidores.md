# ADR-001: Arquitectura de Dos Servidores y Comunicación por PostgreSQL 16

## Decisión
Separar el despliegue en dos perfiles independientes (`publico` y `aislado`) comunicados exclusivamente mediante PostgreSQL 16 (tablas de cola + `LISTEN/NOTIFY`).

## Consecuencias
- Ningún servicio en Python (`darkweb/`) ni Node 22 (`newsloom/`) ni Tor/HeadlessX queda expuesto a internet.
- El servidor `publico` solo ejecuta `api` (Rust/Axum) y `listmonk`, con rol `rol_api_publica` de mínimos privilegios.
- `rastreador.incidente_version` es inmutable mediante trigger `BEFORE UPDATE OR DELETE`.
