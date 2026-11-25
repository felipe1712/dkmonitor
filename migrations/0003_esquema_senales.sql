-- 0003_esquema_senales.sql
-- Senales de dark web y evidencia cifrada con retencion configurable (90 dias)

CREATE TABLE IF NOT EXISTS senales.evidencia (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hash_sha256 CHAR(64) NOT NULL,
    ruta_cifrada TEXT NOT NULL,
    algoritmo TEXT NOT NULL DEFAULT 'aes-256-gcm',
    capturada_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expira_en TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '90 days'),
    cadena_custodia JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_senales_evidencia_expira
    ON senales.evidencia (expira_en);

CREATE TABLE IF NOT EXISTS senales.senal (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    fuente TEXT NOT NULL, -- ransomware_live | ahmia | intelx | headlessx | telegram_ro
    url_onion_hash CHAR(64) NOT NULL,
    titulo TEXT NOT NULL,
    vendedor TEXT,
    victima_mencionada TEXT,
    volumen_declarado TEXT,
    precio TEXT,
    conteo_hallazgos INTEGER, -- Regla 6: IntelX solo guarda conteo, fecha y fuente
    estado_acceso TEXT NOT NULL DEFAULT 'ok', -- ok | inaccesible | bloqueado_regla
    detectada_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evidencia_id UUID REFERENCES senales.evidencia(id) ON DELETE SET NULL,
    CONSTRAINT uq_senal_fuente_hash UNIQUE (fuente, url_onion_hash, titulo)
);

CREATE INDEX IF NOT EXISTS idx_senales_senal_detectada
    ON senales.senal (detectada_en DESC);

CREATE OR REPLACE FUNCTION senales.notificar_nueva_senal()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('canal_senales', NEW.id::text);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notificar_nueva_senal ON senales.senal;
CREATE TRIGGER trg_notificar_nueva_senal
    AFTER INSERT ON senales.senal
    FOR EACH ROW EXECUTE FUNCTION senales.notificar_nueva_senal();

GRANT SELECT, INSERT, UPDATE, DELETE ON senales.evidencia TO rol_senales_rw;
GRANT SELECT, INSERT, UPDATE ON senales.senal TO rol_senales_rw;
GRANT SELECT ON senales.evidencia, senales.senal TO rol_rastreador_rw, rol_api_publica;
