-- 0002_esquema_noticias.sql
-- Copia de solo lectura de lo que publica Newsloom

CREATE TABLE IF NOT EXISTS noticias.historia (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    newsloom_id TEXT NOT NULL UNIQUE,
    titulo TEXT NOT NULL,
    resumen TEXT,
    cuerpo TEXT NOT NULL,
    fuente_nombre TEXT NOT NULL,
    fuente_url TEXT NOT NULL,
    idioma TEXT NOT NULL DEFAULT 'es-MX',
    pais TEXT NOT NULL DEFAULT 'MX',
    publicada_en TIMESTAMPTZ NOT NULL,
    importada_en TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    procesada_extractor BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_noticias_historia_pendiente
    ON noticias.historia (procesada_extractor, publicada_en DESC);

GRANT SELECT, INSERT, UPDATE ON noticias.historia TO rol_noticias_rw;
GRANT SELECT ON noticias.historia TO rol_rastreador_rw, rol_api_publica;
