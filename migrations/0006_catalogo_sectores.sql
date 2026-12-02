-- 0006_catalogo_sectores.sql
-- Catalogo base de sectores para curaduria en /panel

INSERT INTO rastreador.entidad (tipo, nombre, slug, metadata) VALUES
    ('sector', 'Gobierno', 'gobierno', '{"orden": 1}'::jsonb),
    ('sector', 'Financiero', 'financiero', '{"orden": 2}'::jsonb),
    ('sector', 'Salud', 'salud', '{"orden": 3}'::jsonb),
    ('sector', 'Energía', 'energia', '{"orden": 4}'::jsonb),
    ('sector', 'Telecomunicaciones', 'telecomunicaciones', '{"orden": 5}'::jsonb),
    ('sector', 'Educación', 'educacion', '{"orden": 6}'::jsonb),
    ('sector', 'Retail y Comercio', 'retail', '{"orden": 7}'::jsonb),
    ('sector', 'Manufactura', 'manufactura', '{"orden": 8}'::jsonb),
    ('sector', 'Transporte y Logística', 'transporte', '{"orden": 9}'::jsonb),
    ('sector', 'Tecnología', 'tecnologia', '{"orden": 10}'::jsonb),
    ('sector', 'Servicios Profesionales', 'servicios-profesionales', '{"orden": 11}'::jsonb),
    ('sector', 'Otro', 'otro', '{"orden": 99}'::jsonb)
ON CONFLICT (tipo, slug) DO NOTHING;
