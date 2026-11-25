-- 0005_esquema_clientes_y_auditoria.sql
-- Clientes, listas de vigilancia, usuarios (Argon2id + TOTP) y auditoria

CREATE TYPE clientes.tipo_selector AS ENUM ('dominio', 'marca', 'rfc', 'proveedor');
CREATE TYPE clientes.rol_usuario AS ENUM ('publico', 'cliente', 'revisor', 'admin');

CREATE TABLE IF NOT EXISTS clientes.cliente (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    razon_social TEXT NOT NULL,
    rfc TEXT,
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS clientes.usuario (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cliente_id UUID REFERENCES clientes.cliente(id) ON DELETE SET NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, -- Argon2id
    totp_secret_cifrado TEXT,    -- Obligatorio para revisor y admin
    totp_habilitado BOOLEAN NOT NULL DEFAULT FALSE,
    rol clientes.rol_usuario NOT NULL DEFAULT 'cliente',
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS clientes.lista_vigilancia (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cliente_id UUID NOT NULL REFERENCES clientes.cliente(id) ON DELETE CASCADE,
    tipo clientes.tipo_selector NOT NULL,
    valor TEXT NOT NULL,
    autorizacion_firmada_en TIMESTAMPTZ, -- Regla 6: obligatorio no nulo para IntelX
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_vigilancia_cliente_tipo_valor UNIQUE (cliente_id, tipo, valor)
);

CREATE INDEX IF NOT EXISTS idx_lista_vigilancia_activos
    ON clientes.lista_vigilancia (activo, tipo) WHERE activo = TRUE;

CREATE TABLE IF NOT EXISTS clientes.alerta (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cliente_id UUID NOT NULL REFERENCES clientes.cliente(id) ON DELETE CASCADE,
    lista_vigilancia_id UUID NOT NULL REFERENCES clientes.lista_vigilancia(id) ON DELETE CASCADE,
    incidente_id UUID REFERENCES rastreador.incidente(id) ON DELETE SET NULL,
    senal_id UUID REFERENCES senales.senal(id) ON DELETE SET NULL,
    revision_id UUID REFERENCES rastreador.cola_revision(id) ON DELETE RESTRICT,
    estado TEXT NOT NULL DEFAULT 'pendiente_revision', -- Regla 8: no se envia sin revision aprobada
    resumen TEXT NOT NULL,
    creada_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    enviada_en TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_alerta_cliente
    ON clientes.alerta (cliente_id, creada_en DESC);

CREATE TABLE IF NOT EXISTS auditoria.registro_evento (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    usuario_id UUID,
    accion TEXT NOT NULL,
    recurso TEXT NOT NULL,
    recurso_id UUID,
    detalle JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_origen TEXT,
    registrado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION clientes.notificar_cambio_vigilancia()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('canal_vigilancia', COALESCE(NEW.id, OLD.id)::text);
    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notificar_cambio_vigilancia ON clientes.lista_vigilancia;
CREATE TRIGGER trg_notificar_cambio_vigilancia
    AFTER INSERT OR UPDATE OR DELETE ON clientes.lista_vigilancia
    FOR EACH ROW EXECUTE FUNCTION clientes.notificar_cambio_vigilancia();

GRANT SELECT, INSERT, UPDATE ON clientes.cliente, clientes.usuario, clientes.lista_vigilancia, clientes.alerta TO rol_clientes_rw, rol_api_publica;
GRANT SELECT ON clientes.lista_vigilancia TO rol_senales_rw;
GRANT INSERT, SELECT ON auditoria.registro_evento TO rol_api_publica, rol_rastreador_rw, rol_senales_rw;
