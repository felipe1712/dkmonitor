# Guía de Despliegue — `secureradar.sentineliq.com.mx`

## 1. DNS y Requisitos Previos
1. Crear registro DNS `A` apuntando `secureradar.sentineliq.com.mx` a la IP pública del servidor.
2. Abrir únicamente los puertos `80/tcp` y `443/tcp` en el firewall hacia internet (para `caddy`).
3. Generar `.env` en la raíz del proyecto a partir de `.env.example` con llaves reales:
   ```bash
   cp .env.example .env
   # Generar SESSION_SECRET y EVIDENCE_MASTER_KEY_HEX (64 hex)
   openssl rand -hex 32
   ```
   Asegúrate de usar `DATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD}@postgres:5432/monitor_brechas`.

## 2. Servidor Público (`--profile publico`)
Levanta `postgres`, `api` (Rust/Axum), `caddy` (HTTPS automático Let's Encrypt) y `listmonk`:
```bash
docker compose -f deploy/docker-compose.yml --profile publico up -d --build
```
Verificar salud:
```bash
curl -fsS https://secureradar.sentineliq.com.mx/healthz
```

## 3. Servidor Aislado (`--profile aislado`)
Levanta `tor`, `headlessx` y `newsloom` sin ningún puerto publicado hacia `0.0.0.0`:
```bash
docker compose -f deploy/docker-compose.yml --profile aislado up -d --build
```
