use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::Result;
use comun::ConfiguracionApp;
use sqlx::{postgres::{PgListener, PgPoolOptions}, PgPool, Row};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SelectorVigilancia {
    pub id: Uuid,
    pub cliente_id: Uuid,
    pub valor_normalizado: String,
}

pub struct MotorCorrelacion {
    automata: AhoCorasick,
    selectores: Vec<SelectorVigilancia>,
}

impl MotorCorrelacion {
    pub fn construir(selectores: Vec<SelectorVigilancia>) -> Result<Self> {
        let patrones: Vec<&str> = selectores
            .iter()
            .map(|s| s.valor_normalizado.as_str())
            .collect();
        let automata = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(patrones)?;
        Ok(Self {
            automata,
            selectores,
        })
    }

    pub fn buscar_coincidencias(&self, texto: &str) -> Vec<&SelectorVigilancia> {
        let mut vistos = std::collections::HashSet::new();
        let mut salida = Vec::new();
        for m in self.automata.find_iter(texto) {
            let sel = &self.selectores[m.pattern().as_usize()];
            if vistos.insert(sel.id) {
                salida.push(sel);
            }
        }
        salida
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cfg = ConfiguracionApp::desde_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&cfg.database_url)
        .await?;

    let mut motor = cargar_motor(&pool).await?;
    let mut listener = PgListener::connect_with(&pool).await?;
    listener.listen_all(["canal_vigilancia", "canal_senales"]).await?;

    tracing::info!("Motor de correlacion Aho-Corasick activo");
    loop {
        let notif = listener.recv().await?;
        match notif.channel() {
            "canal_vigilancia" => {
                motor = cargar_motor(&pool).await?;
                tracing::info!("Automata Aho-Corasick reconstruido");
            }
            "canal_senales" => {
                if let Ok(senal_id) = Uuid::parse_str(notif.payload()) {
                    let _ = correlacionar_senal(&pool, &motor, senal_id).await;
                }
            }
            _ => {}
        }
    }
}

async fn cargar_motor(pool: &PgPool) -> Result<MotorCorrelacion> {
    let rows = sqlx::query(
        "SELECT id, cliente_id, lower(trim(valor)) AS val FROM clientes.lista_vigilancia WHERE activo = TRUE",
    )
    .fetch_all(pool)
    .await?;
    let selectores = rows
        .into_iter()
        .map(|r| SelectorVigilancia {
            id: r.get("id"),
            cliente_id: r.get("cliente_id"),
            valor_normalizado: r.get("val"),
        })
        .collect();
    MotorCorrelacion::construir(selectores)
}

/// Regla 8: Genera alertas en estado `pendiente_revision` y crea entrada en `cola_revision`.
async fn correlacionar_senal(pool: &PgPool, motor: &MotorCorrelacion, senal_id: Uuid) -> Result<()> {
    let row = sqlx::query(
        "SELECT titulo, coalesce(victima_mencionada, '') AS victima FROM senales.senal WHERE id = $1",
    )
    .bind(senal_id)
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(());
    };
    let texto = format!("{} {}", r.get::<String, _>("titulo"), r.get::<String, _>("victima"));
    for sel in motor.buscar_coincidencias(&texto) {
        let rev_id: Uuid = sqlx::query_scalar(
            "INSERT INTO rastreador.cola_revision (tipo_item, senal_id, estado) VALUES ('alerta', $1, 'pendiente') RETURNING id",
        )
        .bind(senal_id)
        .fetch_one(pool)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO clientes.alerta (cliente_id, lista_vigilancia_id, senal_id, revision_id, estado, resumen)
            VALUES ($1, $2, $3, $4, 'pendiente_revision', $5)
            "#,
        )
        .bind(sel.cliente_id)
        .bind(sel.id)
        .bind(senal_id)
        .bind(rev_id)
        .bind(format!("Coincidencia con selector '{}'", sel.valor_normalizado))
        .execute(pool)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aho_corasick_correlaciona_selectores() {
        let selectores = vec![
            SelectorVigilancia {
                id: Uuid::new_v4(),
                cliente_id: Uuid::new_v4(),
                valor_normalizado: "bancomx.com.mx".into(),
            },
            SelectorVigilancia {
                id: Uuid::new_v4(),
                cliente_id: Uuid::new_v4(),
                valor_normalizado: "rfc123456abc".into(),
            },
        ];
        let motor = MotorCorrelacion::construir(selectores).unwrap();
        let hits = motor.buscar_coincidencias("Venta de acceso VPN en BANCOMX.COM.MX y RFC123456ABC");
        assert_eq!(hits.len(), 2);
    }
}
