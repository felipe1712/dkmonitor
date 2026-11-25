# Reglas de Actuación (Implementadas en Código)

1. **Sin descargas ni muestras:** `worker-senales` y `darkweb/` rechazan `Content-Disposition: attachment` y tipos binarios.
2. **Sin interacción con vendedores:** Sin login, formularios, compras ni resolución de captchas.
3. **Sin probar credenciales:** Prohibido validar credenciales filtradas contra sistemas externos.
4. **Proveedores bloqueados:** `DeHashed`, `Snusbase`, `LeakCheck`, `BreachDirectory` y `Breach × Identity` bloqueados en `config/blocklist.toml` y `comun::config`.
5. **Temática excluida:** Prohibidas búsquedas de cárteles, extorsión o plazas.
6. **IntelX condicionado:** Solo selectores en `clientes.lista_vigilancia` con `autorizacion_firmada_en IS NOT NULL`; solo guarda conteo, fecha y fuente.
7. **Evidencia cifrada y retención:** Cifrado `AES-256-GCM` con llave fuera del repo; retención por defecto de 90 días.
8. **Compuerta humana obligatoria:** Nada se publica ni alerta sin aprobación en `rastreador.cola_revision`.
9. **Sanitización pública:** Sin enlaces `.onion`, muestras ni PII en fichas públicas.
