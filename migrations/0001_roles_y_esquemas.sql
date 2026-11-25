-- 0001_roles_y_esquemas.sql
-- Esquemas separados con roles de minimo privilegio (PostgreSQL 16+)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS noticias;
CREATE SCHEMA IF NOT EXISTS senales;
CREATE SCHEMA IF NOT EXISTS rastreador;
CREATE SCHEMA IF NOT EXISTS clientes;
CREATE SCHEMA IF NOT EXISTS auditoria;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rol_noticias_rw') THEN
        CREATE ROLE rol_noticias_rw NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rol_senales_rw') THEN
        CREATE ROLE rol_senales_rw NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rol_rastreador_rw') THEN
        CREATE ROLE rol_rastreador_rw NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rol_clientes_rw') THEN
        CREATE ROLE rol_clientes_rw NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rol_api_publica') THEN
        CREATE ROLE rol_api_publica NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA noticias TO rol_noticias_rw, rol_rastreador_rw, rol_api_publica;
GRANT USAGE ON SCHEMA senales TO rol_senales_rw, rol_rastreador_rw, rol_api_publica;
GRANT USAGE ON SCHEMA rastreador TO rol_rastreador_rw, rol_api_publica;
GRANT USAGE ON SCHEMA clientes TO rol_clientes_rw, rol_senales_rw, rol_api_publica;
GRANT USAGE ON SCHEMA auditoria TO rol_api_publica, rol_rastreador_rw, rol_senales_rw;
