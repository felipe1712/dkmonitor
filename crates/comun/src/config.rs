use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

/// Lista de bloqueo dura (Reglas de Actuacion 4 y 5).
#[derive(Debug, Clone, Deserialize)]
pub struct BlocklistConfig {
    pub proveedores_bloqueados: ProveedoresBloqueados,
    pub terminos_excluidos: TerminosExcluidos,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProveedoresBloqueados {
    pub nombres: Vec<String>,
    pub motivo: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TerminosExcluidos {
    pub palabras: Vec<String>,
    pub motivo: String,
}

impl BlocklistConfig {
    /// Carga la lista de bloqueo desde TOML o usa la lista minima garantizada.
    pub fn cargar(ruta: impl AsRef<Path>) -> Result<Self> {
        let contenido = std::fs::read_to_string(ruta.as_ref())
            .with_context(|| format!("No se pudo leer {}", ruta.as_ref().display()))?;
        let cfg: Self = toml::from_str(&contenido)
            .with_context(|| "Formato invalido en config/blocklist.toml")?;
        cfg.verificar_integridad_minima()?;
        Ok(cfg)
    }

    pub fn por_defecto() -> Self {
        Self {
            proveedores_bloqueados: ProveedoresBloqueados {
                nombres: vec![
                    "dehashed".into(),
                    "snusbase".into(),
                    "leakcheck".into(),
                    "breachdirectory".into(),
                    "breach_x_identity".into(),
                    "breachxidentity".into(),
                ],
                motivo: "Regla de actuacion #4: Prohibida la integracion de bases de credenciales."
                    .into(),
            },
            terminos_excluidos: TerminosExcluidos {
                palabras: vec![
                    "cartel".into(),
                    "cjng".into(),
                    "sinaloa".into(),
                    "union tepito".into(),
                    "cobro de piso".into(),
                    "extorsion".into(),
                    "plaza criminal".into(),
                    "narcomenudeo".into(),
                ],
                motivo: "Regla de actuacion #5: Tematica excluida de este proyecto.".into(),
            },
        }
    }

    fn verificar_integridad_minima(&self) -> Result<()> {
        let requeridos = ["dehashed", "snusbase", "leakcheck", "breachdirectory"];
        let actuales: Vec<String> = self
            .proveedores_bloqueados
            .nombres
            .iter()
            .map(|s| s.to_lowercase())
            .collect();
        for req in requeridos {
            if !actuales.iter().any(|a| a == req) {
                bail!("La lista de bloqueo debe incluir obligatoriamente a '{req}' (Regla 4)");
            }
        }
        Ok(())
    }

    /// Valida que un proveedor solicitado no este en la lista de bloqueo (Regla 4).
    pub fn validar_proveedor(&self, nombre: &str) -> Result<()> {
        let norm = nombre.trim().to_lowercase();
        if self
            .proveedores_bloqueados
            .nombres
            .iter()
            .any(|b| norm.contains(&b.to_lowercase()))
        {
            bail!(
                "Proveedor '{}' bloqueado: {}",
                nombre,
                self.proveedores_bloqueados.motivo
            );
        }
        Ok(())
    }

    /// Valida que una consulta no contenga terminos de delincuencia organizada/plazas (Regla 5).
    pub fn validar_consulta(&self, consulta: &str) -> Result<()> {
        let norm = consulta.trim().to_lowercase();
        for palabra in &self.terminos_excluidos.palabras {
            if norm.contains(&palabra.to_lowercase()) {
                bail!(
                    "Consulta rechazada por termino excluido '{}': {}",
                    palabra,
                    self.terminos_excluidos.motivo
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ConfiguracionApp {
    pub database_url: String,
    pub api_host: String,
    pub api_port: u16,
    pub session_secret: String,
    pub totp_issuer: String,
    pub evidence_retencion_dias: i64,
    pub blocklist: BlocklistConfig,
}

impl ConfiguracionApp {
    pub fn desde_env() -> Result<Self> {
        let _ = dotenvy::dotenv();
        let database_url = std::env::var("API_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .context("Falta DATABASE_URL o API_DATABASE_URL")?;
        let api_host = std::env::var("API_HOST").unwrap_or_else(|_| "127.0.0.1".into());
        let api_port: u16 = std::env::var("API_PORT")
            .unwrap_or_else(|_| "8080".into())
            .parse()
            .context("API_PORT invalido")?;
        let session_secret = std::env::var("SESSION_SECRET")
            .unwrap_or_else(|_| "dev_session_secret_32_bytes_minimo_cambiar_en_prod_2026".into());
        let totp_issuer = std::env::var("TOTP_ISSUER").unwrap_or_else(|_| "MonitorBrechasMX".into());
        let evidence_retencion_dias: i64 = std::env::var("EVIDENCE_RETENTION_DAYS")
            .unwrap_or_else(|_| "90".into())
            .parse()
            .unwrap_or(90);

        let blocklist = if Path::new("config/blocklist.toml").exists() {
            BlocklistConfig::cargar("config/blocklist.toml")?
        } else {
            BlocklistConfig::por_defecto()
        };

        // Regla 4: verificar que ningun proveedor habilitado por entorno este bloqueado
        if let Ok(extra) = std::env::var("ENABLED_SIGNAL_PROVIDERS") {
            for prov in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                blocklist.validar_proveedor(prov)?;
            }
        }

        Ok(Self {
            database_url,
            api_host,
            api_port,
            session_secret,
            totp_issuer,
            evidence_retencion_dias,
            blocklist,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloquea_proveedores_prohibidos_regla_4() {
        let bl = BlocklistConfig::por_defecto();
        assert!(bl.validar_proveedor("DeHashed").is_err());
        assert!(bl.validar_proveedor("snusbase").is_err());
        assert!(bl.validar_proveedor("LeakCheck").is_err());
        assert!(bl.validar_proveedor("BreachDirectory").is_err());
        assert!(bl.validar_proveedor("breach_x_identity").is_err());
        assert!(bl.validar_proveedor("ransomware_live").is_ok());
    }

    #[test]
    fn rechaza_terminos_excluidos_regla_5() {
        let bl = BlocklistConfig::por_defecto();
        assert!(bl.validar_consulta("cobro de piso cdmx").is_err());
        assert!(bl.validar_consulta("cjng extorsion").is_err());
        assert!(bl.validar_consulta("ransomware hospital mexico").is_ok());
    }
}
