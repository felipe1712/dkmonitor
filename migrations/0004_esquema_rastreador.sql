-- 0004_esquema_rastreador.sql
-- Rastreador publico con versionado inmutable y cola de revision humana obligatoria

CREATE TYPE rastreador.estatus_incidente AS ENUM (
    'reportado_sin_confirmar',
    'confirmado',
    'en_disputa',
    'desmentido'
);

CREATE TYPE rastreador.tipo_entidad AS ENUM (
    'organizacion',
    'grupo_amenaza',
    'sector'
);

CREATE TYPE rastreador.estado_revision AS ENUM (
    'pendiente',
    'aprobado',
    'rechazado',
    'fusionado'
);

CREATE TABLE IF NOT EXISTS rastreador.entidad (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tipo rastreador.tipo_entidad NOT NULL,
    nombre TEXT NOT NULL,
    slug TEXT NOT NULL,
    pais TEXT DEFAULT 'MX',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    creada_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_entidad_tipo_slug UNIQUE (tipo, slug)
);

CREATE TABLE IF NOT EXISTS rastreador.incidente (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    victima_id UUID NOT NULL REFERENCES rastreador.entidad(id),
    sector_id UUID NOT NULL REFERENCES rastreador.entidad(id),
    grupo_amenaza_id UUID REFERENCES rastreador.entidad(id),
    fecha_incidente TIMESTAMPTZ NOT NULL,
    volumen_declarado TEXT,
    tipo_dato_expuesto TEXT[] NOT NULL DEFAULT '{}',
    estatus rastreador.estatus_incidente NOT NULL DEFAULT 'reportado_sin_confirmar',
    publicado BOOLEAN NOT NULL DEFAULT FALSE, -- Regla 8: FALSE hasta aprobacion en cola_revision
    resumen_publico TEXT NOT NULL,
    cronologia JSONB NOT NULL DEFAULT '[]'::jsonb,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actualizado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidente_publico_fecha
    ON rastreador.incidente (publicado, fecha_incidente DESC);
CREATE INDEX IF NOT EXISTS idx_incidente_estatus
    ON rastreador.incidente (estatus) WHERE publicado = TRUE;
CREATE INDEX IF NOT EXISTS idx_incidente_sector
    ON rastreador.incidente (sector_id) WHERE publicado = TRUE;
CREATE INDEX IF NOT EXISTS idx_incidente_grupo
    ON rastreador.incidente (grupo_amenaza_id) WHERE publicado = TRUE;

-- Tabla inmutable: solo INSERT permitido
CREATE TABLE IF NOT EXISTS rastreador.incidente_version (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incidente_id UUID NOT NULL REFERENCES rastreador.incidente(id) ON DELETE RESTRICT,
    version_num INTEGER NOT NULL,
    snapshot JSONB NOT NULL,
    motivo_cambio TEXT NOT NULL,
    creado_por UUID,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_incidente_version UNIQUE (incidente_id, version_num)
);

CREATE OR REPLACE FUNCTION rastreador.bloquear_mutacion_version()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'rastreador.incidente_version es inmutable: no se permite %', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_incidente_version_inmutable ON rastreador.incidente_version;
CREATE TRIGGER trg_incidente_version_inmutable
    BEFORE UPDATE OR DELETE ON rastreador.incidente_version
    FOR EACH ROW EXECUTE FUNCTION rastreador.bloquear_mutacion_version();

CREATE TABLE IF NOT EXISTS rastreador.fuente_incidente (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incidente_id UUID NOT NULL REFERENCES rastreador.incidente(id) ON DELETE CASCADE,
    tipo_fuente TEXT NOT NULL, -- noticia | comunicado_oficial | senal_darkweb
    referencia_id UUID, -- historia.id o senal.id
    url_publica TEXT, -- Regla 9: nunca almacenar .onion aqui
    es_independiente BOOLEAN NOT NULL DEFAULT TRUE,
    registrada_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rastreador.cola_revision (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tipo_item TEXT NOT NULL, -- incidente | senal | alerta
    incidente_id UUID REFERENCES rastreador.incidente(id) ON DELETE CASCADE,
    senal_id UUID REFERENCES senales.senal(id) ON DELETE CASCADE,
    estado rastreador.estado_revision NOT NULL DEFAULT 'pendiente',
    revisor UUID,
    decision TEXT,
    motivo TEXT,
    decidido_en TIMESTAMPTZ,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cola_revision_estado
    ON rastreador.cola_revision (estado, creado_en ASC);

CREATE OR REPLACE FUNCTION rastreador.notificar_cola_revision()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('canal_revision', NEW.id::text);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notificar_cola_revision ON rastreador.cola_revision;
CREATE TRIGGER trg_notificar_cola_revision
    AFTER INSERT OR UPDATE ON rastreador.cola_revision
    FOR EACH ROW EXECUTE FUNCTION rastreador.notificar_cola_revision();

GRANT SELECT, INSERT, UPDATE ON rastreador.entidad, rastreador.incidente, rastreador.fuente_incidente, rastreador.cola_revision TO rol_rastreador_rw;
GRANT SELECT, INSERT ON rastreador.incidente_version TO rol_rastreador_rw;
GRANT SELECT ON rastreador.entidad, rastreador.incidente, rastreador.incidente_version, rastreador.fuente_incidente TO rol_api_publica;
GRANT SELECT, UPDATE ON rastreador.cola_revision TO rol_api_publica;
