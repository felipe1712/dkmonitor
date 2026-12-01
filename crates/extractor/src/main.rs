mod parser;

use anyhow::Result;
use comun::ConfiguracionApp;
use parser::{es_relevante_ciberseguridad, extraer_borrador, slugificar, HistoriaEntrada};
use serde_json::json;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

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

    tracing::info!("Extractor iniciado: procesando historias de Newsloom -> cola_revision");
    loop {
        match procesar_lote(&pool).await {
            Ok(n) if n > 0 => tracing::info!("Extractor proceso {n} historias"),
            Ok(_) => {}
            Err(e) => tracing::error!("Error en lote de extractor: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

pub async fn procesar_lote(pool: &PgPool) -> Result<usize> {
    let rows = sqlx::query(
        r#"
        SELECT id, newsloom_id, titulo, resumen, cuerpo, fuente_nombre, fuente_url, publicada_en
        FROM noticias.historia
        WHERE procesada_extractor = FALSE
        ORDER BY publicada_en ASC
        LIMIT 25
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut procesadas = 0usize;
    for r in rows {
        let historia = HistoriaEntrada {
            id: r.get("id"),
            newsloom_id: r.get("newsloom_id"),
            titulo: r.get("titulo"),
            resumen: r.get("resumen"),
            cuerpo: r.get("cuerpo"),
            fuente_nombre: r.get("fuente_nombre"),
            fuente_url: r.get("fuente_url"),
            publicada_en: r.get("publicada_en"),
        };

        if !es_relevante_ciberseguridad(&historia) {
            sqlx::query("UPDATE noticias.historia SET procesada_extractor = TRUE WHERE id = $1")
                .bind(historia.id)
                .execute(pool)
                .await?;
            continue;
        }

        let borrador = extraer_borrador(&historia);
        let mut tx = pool.begin().await?;

        let victima_id = asegurar_entidad(&mut tx, "organizacion", &borrador.victima_nombre).await?;
        let sector_id = asegurar_entidad(&mut tx, "sector", &borrador.sector_nombre).await?;
        let grupo_id = match borrador.grupo_nombre.as_deref() {
            Some(g) => Some(asegurar_entidad(&mut tx, "grupo_amenaza", g).await?),
            None => None,
        };

        let incidente_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO rastreador.incidente (
                slug, victima_id, sector_id, grupo_amenaza_id, fecha_incidente,
                volumen_declarado, tipo_dato_expuesto, estatus, publicado, resumen_publico, cronologia
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, 'reportado_sin_confirmar', FALSE, $8, $9)
            RETURNING id
            "#,
        )
        .bind(&borrador.slug)
        .bind(victima_id)
        .bind(sector_id)
        .bind(grupo_id)
        .bind(borrador.fecha_incidente)
        .bind(&borrador.volumen_declarado)
        .bind(&borrador.tipo_dato_expuesto)
        .bind(&borrador.resumen_publico)
        .bind(json!([{
            "fecha": historia.publicada_en,
            "evento": format!("Nota detectada en {}", historia.fuente_nombre)
        }]))
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO rastreador.incidente_version (incidente_id, version_num, snapshot, motivo_cambio)
            VALUES ($1, 1, $2, 'Extraccion automatica desde Newsloom (borrador)')
            "#,
        )
        .bind(incidente_id)
        .bind(json!({
            "titulo": historia.titulo,
            "sector": borrador.sector_nombre,
            "grupo": borrador.grupo_nombre,
            "estatus": "reportado_sin_confirmar",
            "publicado": false
        }))
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO rastreador.fuente_incidente (incidente_id, tipo_fuente, referencia_id, url_publica, es_independiente)
            VALUES ($1, 'noticia', $2, $3, TRUE)
            "#,
        )
        .bind(incidente_id)
        .bind(historia.id)
        .bind(&historia.fuente_url)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO rastreador.cola_revision (tipo_item, incidente_id, estado)
            VALUES ('incidente', $1, 'pendiente')
            "#,
        )
        .bind(incidente_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE noticias.historia SET procesada_extractor = TRUE WHERE id = $1")
            .bind(historia.id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        procesadas += 1;
    }

    Ok(procesadas)
}

async fn asegurar_entidad(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tipo: &str,
    nombre: &str,
) -> Result<Uuid> {
    let slug = slugificar(nombre);
    let slug_final = if slug.is_empty() {
        format!("entidad-{}", &Uuid::new_v4().to_string()[..8])
    } else {
        slug
    };
    let id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO rastreador.entidad (tipo, nombre, slug)
        VALUES ($1::rastreador.tipo_entidad, $2, $3)
        ON CONFLICT (tipo, slug) DO UPDATE SET nombre = EXCLUDED.nombre
        RETURNING id
        "#,
    )
    .bind(tipo)
    .bind(nombre)
    .bind(&slug_final)
    .fetch_one(&mut **tx)
    .await?;
    Ok(id)
}
