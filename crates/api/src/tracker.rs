use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::EstadoApp;

#[derive(Debug, Deserialize, Default)]
pub struct FiltroIncidentes {
    pub sector: Option<String>,
    pub grupo: Option<String>,
    pub estatus: Option<String>,
    pub desde: Option<String>,
    pub pagina: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidenteResumen {
    pub slug: String,
    pub victima: String,
    pub sector: String,
    pub grupo: String,
    pub estatus: String,
    pub fecha: String,
    pub volumen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionResumen {
    pub version_num: i32,
    pub motivo_cambio: String,
    pub creado_en: String,
}

#[derive(Template)]
#[template(path = "incidentes.html")]
struct IncidentesTemplate {
    incidentes: Vec<IncidenteResumen>,
    sector_filtro: String,
    grupo_filtro: String,
    estatus_filtro: String,
}

#[derive(Template)]
#[template(path = "incidente_detalle.html")]
struct IncidenteDetalleTemplate {
    incidente: IncidenteResumen,
    resumen_publico: String,
    datos_expuestos: Vec<String>,
    cronologia_json: String,
    fuentes_publicas: Vec<String>,
    versiones: Vec<VersionResumen>,
}

#[derive(Template)]
#[template(path = "mapa.html")]
struct MapaTemplate {
    conteo_sectores: Vec<(String, i64)>,
}

/// Regla 9: Sanitiza URLs publicas para garantizar que nunca salga un enlace `.onion`.
pub fn sanitizar_url_publica(url: &str) -> Option<String> {
    let lower = url.to_lowercase();
    if lower.contains(".onion") {
        return None;
    }
    Some(url.to_string())
}

/// Regla 8: Determina estatus inicial segun fuentes independientes o comunicado oficial.
pub fn calcular_estatus_publicacion(
    fuentes_independientes: i64,
    tiene_comunicado_oficial: bool,
) -> &'static str {
    if tiene_comunicado_oficial || fuentes_independientes >= 2 {
        "confirmado"
    } else {
        "reportado_sin_confirmar"
    }
}

pub async fn listar_incidentes(
    State(state): State<EstadoApp>,
    Query(f): Query<FiltroIncidentes>,
) -> impl IntoResponse {
    let items = consultar_incidentes(&state, &f).await.unwrap_or_default();
    let tpl = IncidentesTemplate {
        incidentes: items,
        sector_filtro: f.sector.unwrap_or_default(),
        grupo_filtro: f.grupo.unwrap_or_default(),
        estatus_filtro: f.estatus.unwrap_or_default(),
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn api_listar_incidentes(
    State(state): State<EstadoApp>,
    Query(f): Query<FiltroIncidentes>,
) -> impl IntoResponse {
    match consultar_incidentes(&state, &f).await {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn consultar_incidentes(
    state: &EstadoApp,
    f: &FiltroIncidentes,
) -> anyhow::Result<Vec<IncidenteResumen>> {
    let offset = (f.pagina.unwrap_or(1).max(1) - 1) * 50;
    let rows = sqlx::query(
        r#"
        SELECT
            i.slug,
            v.nombre AS victima,
            s.nombre AS sector,
            coalesce(g.nombre, 'No atribuido') AS grupo,
            i.estatus::text AS estatus,
            i.fecha_incidente,
            coalesce(i.volumen_declarado, 'No declarado') AS volumen
        FROM rastreador.incidente i
        JOIN rastreador.entidad v ON v.id = i.victima_id
        JOIN rastreador.entidad s ON s.id = i.sector_id
        LEFT JOIN rastreador.entidad g ON g.id = i.grupo_amenaza_id
        WHERE i.publicado = TRUE
          AND ($1::text IS NULL OR s.slug = $1)
          AND ($2::text IS NULL OR g.slug = $2)
          AND ($3::text IS NULL OR i.estatus::text = $3)
          AND ($4::text IS NULL OR i.fecha_incidente >= $4::timestamptz)
        ORDER BY i.fecha_incidente DESC
        LIMIT 50 OFFSET $5
        "#,
    )
    .bind(f.sector.as_deref().filter(|s| !s.is_empty()))
    .bind(f.grupo.as_deref().filter(|s| !s.is_empty()))
    .bind(f.estatus.as_deref().filter(|s| !s.is_empty()))
    .bind(f.desde.as_deref().filter(|s| !s.is_empty()))
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let fecha: DateTime<Utc> = r.get("fecha_incidente");
            IncidenteResumen {
                slug: r.get("slug"),
                victima: r.get("victima"),
                sector: r.get("sector"),
                grupo: r.get("grupo"),
                estatus: r.get("estatus"),
                fecha: fecha.format("%Y-%m-%d").to_string(),
                volumen: r.get("volumen"),
            }
        })
        .collect())
}

pub async fn detalle_incidente(
    State(state): State<EstadoApp>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT
            i.id, i.slug, v.nombre AS victima, s.nombre AS sector,
            coalesce(g.nombre, 'No atribuido') AS grupo,
            i.estatus::text AS estatus, i.fecha_incidente,
            coalesce(i.volumen_declarado, 'No declarado') AS volumen,
            i.resumen_publico, i.tipo_dato_expuesto, i.cronologia
        FROM rastreador.incidente i
        JOIN rastreador.entidad v ON v.id = i.victima_id
        JOIN rastreador.entidad s ON s.id = i.sector_id
        LEFT JOIN rastreador.entidad g ON g.id = i.grupo_amenaza_id
        WHERE i.slug = $1 AND i.publicado = TRUE
        "#,
    )
    .bind(&slug)
    .fetch_optional(&state.pool)
    .await;

    let Ok(Some(r)) = row else {
        return (StatusCode::NOT_FOUND, "Incidente no encontrado").into_response();
    };

    let inc_id: uuid::Uuid = r.get("id");
    let fecha: DateTime<Utc> = r.get("fecha_incidente");
    let cronologia: serde_json::Value = r.get("cronologia");

    let fuentes_rows = sqlx::query(
        "SELECT url_publica FROM rastreador.fuente_incidente WHERE incidente_id = $1 AND url_publica IS NOT NULL",
    )
    .bind(inc_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let fuentes_publicas = fuentes_rows
        .into_iter()
        .filter_map(|fr| sanitizar_url_publica(&fr.get::<String, _>("url_publica")))
        .collect();

    let ver_rows = sqlx::query(
        "SELECT version_num, motivo_cambio, creado_en FROM rastreador.incidente_version WHERE incidente_id = $1 ORDER BY version_num DESC",
    )
    .bind(inc_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let versiones = ver_rows
        .into_iter()
        .map(|vr| {
            let ce: DateTime<Utc> = vr.get("creado_en");
            VersionResumen {
                version_num: vr.get("version_num"),
                motivo_cambio: vr.get("motivo_cambio"),
                creado_en: ce.format("%Y-%m-%d %H:%M UTC").to_string(),
            }
        })
        .collect();

    let tpl = IncidenteDetalleTemplate {
        incidente: IncidenteResumen {
            slug: r.get("slug"),
            victima: r.get("victima"),
            sector: r.get("sector"),
            grupo: r.get("grupo"),
            estatus: r.get("estatus"),
            fecha: fecha.format("%Y-%m-%d").to_string(),
            volumen: r.get("volumen"),
        },
        resumen_publico: r.get("resumen_publico"),
        datos_expuestos: r.get("tipo_dato_expuesto"),
        cronologia_json: serde_json::to_string_pretty(&cronologia).unwrap_or_default(),
        fuentes_publicas,
        versiones,
    };

    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn mapa_incidentes(State(state): State<EstadoApp>) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT s.nombre AS sector, COUNT(*) AS total
        FROM rastreador.incidente i
        JOIN rastreador.entidad s ON s.id = i.sector_id
        WHERE i.publicado = TRUE
        GROUP BY s.nombre
        ORDER BY total DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let conteo_sectores = rows
        .into_iter()
        .map(|r| (r.get("sector"), r.get("total")))
        .collect();

    let tpl = MapaTemplate { conteo_sectores };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regla_9_filtra_enlaces_onion() {
        assert!(sanitizar_url_publica("http://lockbit3753.onion/post").is_none());
        assert_eq!(
            sanitizar_url_publica("https://www.cert.org.mx/aviso").as_deref(),
            Some("https://www.cert.org.mx/aviso")
        );
    }

    #[test]
    fn regla_8_estatus_segun_fuentes() {
        assert_eq!(calcular_estatus_publicacion(1, false), "reportado_sin_confirmar");
        assert_eq!(calcular_estatus_publicacion(2, false), "confirmado");
        assert_eq!(calcular_estatus_publicacion(1, true), "confirmado");
    }
}
