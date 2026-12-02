use askama::Template;
use axum::{
    extract::{Form, Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::{verificar_acceso_cliente, AuthCliente, AuthRevisor},
    tracker::{calcular_estatus_publicacion, sanitizar_url_publica},
    EstadoApp,
};

#[derive(Debug, Clone)]
pub struct ItemRevisionView {
    pub id: String,
    pub tipo_item: String,
    pub fuente: String,
    pub titulo: String,
    pub victima: String,
    pub sector: String,
    pub grupo: String,
    pub detalle: String,
    pub fecha: String,
    pub url_publica: String,
    pub evidencia_hash: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct FiltroPanel {
    pub region: Option<String>, // mx | latam
    pub fuente: Option<String>,
    pub sector: Option<String>,
    pub q: Option<String>,
}

#[derive(Template)]
#[template(path = "panel.html")]
struct PanelTemplate {
    usuario_email: String,
    pendientes: Vec<ItemRevisionView>,
    sectores: Vec<(String, String)>,
    region_filtro: String,
    fuente_filtro: String,
    sector_filtro: String,
    q_filtro: String,
    boletin_html: String,
}

#[derive(Template)]
#[template(path = "cliente_portal.html")]
struct ClientePortalTemplate {
    email: String,
    alertas: Vec<(String, String, String)>,
}

pub async fn panel_revision(
    AuthRevisor(sesion): AuthRevisor,
    State(state): State<EstadoApp>,
    Query(f): Query<FiltroPanel>,
) -> impl IntoResponse {
    let region_regex = match f.region.as_deref() {
        Some("mx") => Some(
            r"(mexico|méxico|cdmx|\.gob\.mx|\.com\.mx|\.edu\.mx|pemex|imss|cfe|banxico|sat\.gob)",
        ),
        Some("latam") => Some(
            r"(mexico|méxico|cdmx|\.mx|brasil|brazil|\.br|argentina|\.ar|colombia|\.co|chile|\.cl|peru|perú|\.pe|ecuador|\.ec|guatemala|costa rica|panama|panamá|uruguay|paraguay|bolivia|salvador|honduras|nicaragua|dominicana|latam)",
        ),
        _ => None,
    };
    let fuente_filtro = f.fuente.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let sector_filtro = f.sector.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let q_filtro = f.q.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let rows = sqlx::query(
        r#"
        SELECT
            cr.id,
            cr.tipo_item,
            cr.creado_en,
            coalesce(s.fuente, 'noticia') AS fuente,
            coalesce(s.titulo, v_inc.nombre, 'Sin titulo') AS titulo,
            coalesce(s.victima_mencionada, v_inc.nombre, 'No especificada') AS victima,
            coalesce(sec_inc.nombre, 'otro') AS sector,
            coalesce(s.vendedor, grp_inc.nombre, 'No atribuido') AS grupo,
            coalesce(
                NULLIF(concat_ws(' | ',
                    CASE WHEN s.volumen_declarado IS NOT NULL THEN 'Vol: ' || s.volumen_declarado END,
                    CASE WHEN s.conteo_hallazgos IS NOT NULL THEN 'Hallazgos: ' || s.conteo_hallazgos::text END,
                    CASE WHEN s.estado_acceso IS NOT NULL AND s.estado_acceso <> 'ok' THEN 'Acceso: ' || s.estado_acceso END
                ), ''),
                inc.resumen_publico,
                'Sin detalle adicional'
            ) AS detalle,
            coalesce(
                (SELECT fi.url_publica FROM rastreador.fuente_incidente fi
                 WHERE fi.incidente_id = cr.incidente_id AND fi.url_publica IS NOT NULL LIMIT 1),
                ''
            ) AS url_publica,
            coalesce(ev.hash_sha256, '') AS evidencia_hash
        FROM rastreador.cola_revision cr
        LEFT JOIN senales.senal s ON s.id = cr.senal_id
        LEFT JOIN senales.evidencia ev ON ev.id = s.evidencia_id
        LEFT JOIN rastreador.incidente inc ON inc.id = cr.incidente_id
        LEFT JOIN rastreador.entidad v_inc ON v_inc.id = inc.victima_id
        LEFT JOIN rastreador.entidad sec_inc ON sec_inc.id = inc.sector_id
        LEFT JOIN rastreador.entidad grp_inc ON grp_inc.id = inc.grupo_amenaza_id
        WHERE cr.estado = 'pendiente'
          AND ($1::text IS NULL OR coalesce(s.fuente, 'noticia') = $1)
          AND ($2::text IS NULL OR coalesce(sec_inc.slug, 'otro') = $2)
          AND ($3::text IS NULL OR (
                coalesce(s.titulo, '') ~* $3
                OR coalesce(s.victima_mencionada, '') ~* $3
                OR coalesce(v_inc.nombre, '') ~* $3
                OR coalesce(inc.resumen_publico, '') ~* $3
              ))
          AND ($4::text IS NULL OR (
                coalesce(s.titulo, '') ILIKE '%' || $4 || '%'
                OR coalesce(s.victima_mencionada, '') ILIKE '%' || $4 || '%'
                OR coalesce(s.vendedor, '') ILIKE '%' || $4 || '%'
                OR coalesce(v_inc.nombre, '') ILIKE '%' || $4 || '%'
                OR coalesce(grp_inc.nombre, '') ILIKE '%' || $4 || '%'
              ))
        ORDER BY cr.creado_en DESC
        LIMIT 50
        "#,
    )
    .bind(fuente_filtro)
    .bind(sector_filtro)
    .bind(region_regex)
    .bind(q_filtro)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let pendientes = rows
        .into_iter()
        .map(|r| {
            let fecha: DateTime<Utc> = r.get("creado_en");
            let url_raw: String = r.get("url_publica");
            ItemRevisionView {
                id: r.get::<Uuid, _>("id").to_string(),
                tipo_item: r.get("tipo_item"),
                fuente: r.get("fuente"),
                titulo: r.get("titulo"),
                victima: r.get("victima"),
                sector: r.get("sector"),
                grupo: r.get("grupo"),
                detalle: r.get("detalle"),
                fecha: fecha.format("%Y-%m-%d %H:%M UTC").to_string(),
                url_publica: sanitizar_url_publica(&url_raw).unwrap_or_default(),
                evidencia_hash: r.get("evidencia_hash"),
            }
        })
        .collect();

    let sec_rows = sqlx::query(
        "SELECT slug, nombre FROM rastreador.entidad WHERE tipo = 'sector' ORDER BY coalesce((metadata->>'orden')::int, 50), nombre ASC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let sectores: Vec<(String, String)> = sec_rows
        .into_iter()
        .map(|r| (r.get("slug"), r.get("nombre")))
        .collect();

    let boletin_html = generar_boletin_semanal(&state).await.unwrap_or_default();

    let tpl = PanelTemplate {
        usuario_email: sesion.email,
        pendientes,
        sectores,
        region_filtro: f.region.unwrap_or_default(),
        fuente_filtro: f.fuente.unwrap_or_default(),
        sector_filtro: f.sector.unwrap_or_default(),
        q_filtro: f.q.unwrap_or_default(),
        boletin_html,
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct DecisionForm {
    pub accion: String, // aprobar | rechazar | fusionar | aviso_previo
    pub motivo: Option<String>,
    pub victima_editada: Option<String>,
    pub sector_editado: Option<String>,
    pub grupo_editado: Option<String>,
    pub fusionar_con_id: Option<String>,
}

pub async fn decidir_revision(
    AuthRevisor(sesion): AuthRevisor,
    State(state): State<EstadoApp>,
    Path(rev_id): Path<Uuid>,
    Form(form): Form<DecisionForm>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT cr.tipo_item, cr.incidente_id, cr.senal_id,
               coalesce(s.titulo, 'Incidente sin titulo') AS senal_titulo,
               coalesce(s.victima_mencionada, s.titulo, 'Organizacion no especificada') AS senal_victima,
               s.vendedor AS senal_grupo,
               s.volumen_declarado AS senal_volumen,
               s.fuente AS senal_fuente,
               s.detectada_en AS senal_fecha
        FROM rastreador.cola_revision cr
        LEFT JOIN senales.senal s ON s.id = cr.senal_id
        WHERE cr.id = $1
        "#,
    )
    .bind(rev_id)
    .fetch_optional(&state.pool)
    .await;

    let Ok(Some(r)) = row else {
        return (StatusCode::NOT_FOUND, "Elemento de revision no encontrado").into_response();
    };

    let tipo_item: String = r.get("tipo_item");
    let incidente_id: Option<Uuid> = r.get("incidente_id");
    let senal_id: Option<Uuid> = r.get("senal_id");
    let motivo = form
        .motivo
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Decision '{}' por revisor", form.accion));

    if form.accion == "aviso_previo" {
        let _ = sqlx::query(
            "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, recurso_id, detalle) VALUES ($1, 'aviso_previo_victima', 'cola_revision', $2, $3)",
        )
        .bind(sesion.usuario_id)
        .bind(rev_id)
        .bind(serde_json::json!({ "motivo": motivo }))
        .execute(&state.pool)
        .await;
        return Redirect::to("/panel").into_response();
    }

    let nuevo_estado = match form.accion.as_str() {
        "aprobar" => "aprobado",
        "rechazar" => "rechazado",
        "fusionar" => "fusionado",
        _ => "aprobado",
    };

    let _ = sqlx::query(
        r#"
        UPDATE rastreador.cola_revision
        SET estado = $1::rastreador.estado_revision,
            revisor = $2,
            decision = $3,
            motivo = $4,
            decidido_en = NOW()
        WHERE id = $5
        "#,
    )
    .bind(nuevo_estado)
    .bind(sesion.usuario_id)
    .bind(&form.accion)
    .bind(&motivo)
    .bind(rev_id)
    .execute(&state.pool)
    .await;

    if form.accion == "aprobar" && tipo_item == "incidente" {
        if let Some(inc_id) = incidente_id {
            publicar_incidente_existente(&state, inc_id, sesion.usuario_id, &motivo).await;
        }
    } else if form.accion == "aprobar" && tipo_item == "senal" {
        let victima = form
            .victima_editada
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| r.get("senal_victima"));
        let sector = form
            .sector_editado
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("otro")
            .to_lowercase();
        let grupo = form
            .grupo_editado
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| r.get("senal_grupo"));
        let resumen: String = r.get("senal_titulo");
        let volumen: Option<String> = r.get("senal_volumen");
        let fuente: Option<String> = r.get("senal_fuente");
        let fecha: DateTime<Utc> = r
            .get::<Option<DateTime<Utc>>, _>("senal_fecha")
            .unwrap_or_else(Utc::now);

        if let Ok(inc_id) = crear_y_publicar_desde_senal(
            &state,
            rev_id,
            senal_id,
            &victima,
            &sector,
            grupo.as_deref(),
            volumen.as_deref(),
            fuente.as_deref().unwrap_or("darkweb"),
            &resumen,
            fecha,
            sesion.usuario_id,
            &motivo,
        )
        .await
        {
            let _ = sqlx::query("UPDATE rastreador.cola_revision SET incidente_id = $1 WHERE id = $2")
                .bind(inc_id)
                .bind(rev_id)
                .execute(&state.pool)
                .await;
        }
    } else if form.accion == "aprobar" && tipo_item == "alerta" {
        if let Some(sid) = senal_id {
            let _ = sqlx::query(
                "UPDATE clientes.alerta SET estado = 'aprobada_para_envio', enviada_en = NOW() WHERE senal_id = $1 AND revision_id = $2",
            )
            .bind(sid)
            .bind(rev_id)
            .execute(&state.pool)
            .await;
        }
    } else if form.accion == "fusionar" {
        if let (Some(origen), Some(destino_str)) = (incidente_id, form.fusionar_con_id.as_deref()) {
            if let Ok(destino) = Uuid::parse_str(destino_str.trim()) {
                let _ = sqlx::query(
                    "UPDATE rastreador.fuente_incidente SET incidente_id = $1 WHERE incidente_id = $2",
                )
                .bind(destino)
                .bind(origen)
                .execute(&state.pool)
                .await;
            }
        }
    }

    let _ = sqlx::query(
        "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, recurso_id, detalle) VALUES ($1, $2, 'cola_revision', $3, $4)",
    )
    .bind(sesion.usuario_id)
    .bind(&form.accion)
    .bind(rev_id)
    .bind(serde_json::json!({ "motivo": motivo }))
    .execute(&state.pool)
    .await;

    Redirect::to("/panel").into_response()
}

async fn publicar_incidente_existente(
    state: &EstadoApp,
    inc_id: Uuid,
    revisor_id: Uuid,
    motivo: &str,
) {
    let fuentes_ind: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rastreador.fuente_incidente WHERE incidente_id = $1 AND es_independiente = TRUE",
    )
    .bind(inc_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(1);

    let tiene_oficial: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM rastreador.fuente_incidente WHERE incidente_id = $1 AND tipo_fuente = 'comunicado_oficial')",
    )
    .bind(inc_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);

    let estatus_pub = calcular_estatus_publicacion(fuentes_ind, tiene_oficial);

    let _ = sqlx::query(
        r#"
        UPDATE rastreador.incidente
        SET publicado = TRUE, estatus = $1::rastreador.estatus_incidente, actualizado_en = NOW()
        WHERE id = $2
        "#,
    )
    .bind(estatus_pub)
    .bind(inc_id)
    .execute(&state.pool)
    .await;

    let next_ver: i32 = sqlx::query_scalar(
        "SELECT coalesce(MAX(version_num), 0) + 1 FROM rastreador.incidente_version WHERE incidente_id = $1",
    )
    .bind(inc_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(2);

    let _ = sqlx::query(
        r#"
        INSERT INTO rastreador.incidente_version (incidente_id, version_num, snapshot, motivo_cambio, creado_por)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(inc_id)
    .bind(next_ver)
    .bind(serde_json::json!({ "estatus": estatus_pub, "publicado": true }))
    .bind(motivo)
    .bind(revisor_id)
    .execute(&state.pool)
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn crear_y_publicar_desde_senal(
    state: &EstadoApp,
    rev_id: Uuid,
    senal_id: Option<Uuid>,
    victima: &str,
    sector: &str,
    grupo: Option<&str>,
    volumen: Option<&str>,
    fuente: &str,
    resumen: &str,
    fecha: DateTime<Utc>,
    revisor_id: Uuid,
    motivo: &str,
) -> anyhow::Result<Uuid> {
    let mut tx = state.pool.begin().await?;
    let victima_id = asegurar_entidad(&mut tx, "organizacion", victima).await?;
    let sector_id = asegurar_entidad(&mut tx, "sector", sector).await?;
    let grupo_id = match grupo {
        Some(g) if !g.trim().is_empty() => Some(asegurar_entidad(&mut tx, "grupo_amenaza", g).await?),
        _ => None,
    };

    let slug = format!("{}-{}", slugificar(victima), &rev_id.to_string()[..8]);
    let inc_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO rastreador.incidente (
            slug, victima_id, sector_id, grupo_amenaza_id, fecha_incidente,
            volumen_declarado, tipo_dato_expuesto, estatus, publicado, resumen_publico, cronologia
        )
        VALUES ($1, $2, $3, $4, $5, $6, ARRAY['por_determinar'], 'reportado_sin_confirmar', TRUE, $7, $8)
        RETURNING id
        "#,
    )
    .bind(&slug)
    .bind(victima_id)
    .bind(sector_id)
    .bind(grupo_id)
    .bind(fecha)
    .bind(volumen)
    .bind(resumen)
    .bind(serde_json::json!([{
        "fecha": fecha,
        "evento": format!("Señal aprobada por curador (fuente: {fuente})")
    }]))
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO rastreador.fuente_incidente (incidente_id, tipo_fuente, referencia_id, es_independiente)
        VALUES ($1, 'senal_darkweb', $2, TRUE)
        "#,
    )
    .bind(inc_id)
    .bind(senal_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO rastreador.incidente_version (incidente_id, version_num, snapshot, motivo_cambio, creado_por)
        VALUES ($1, 1, $2, $3, $4)
        "#,
    )
    .bind(inc_id)
    .bind(serde_json::json!({
        "victima": victima,
        "sector": sector,
        "grupo": grupo,
        "estatus": "reportado_sin_confirmar",
        "publicado": true
    }))
    .bind(motivo)
    .bind(revisor_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(inc_id)
}

async fn asegurar_entidad(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tipo: &str,
    nombre: &str,
) -> anyhow::Result<Uuid> {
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

fn slugificar(texto: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in texto.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

pub async fn portal_cliente(
    AuthCliente(sesion): AuthCliente,
    State(state): State<EstadoApp>,
) -> impl IntoResponse {
    let Some(cid) = sesion.cliente_id else {
        return (StatusCode::FORBIDDEN, "Usuario sin cliente asignado").into_response();
    };
    let rows = sqlx::query(
        r#"
        SELECT estado, resumen, creada_en::text AS fecha
        FROM clientes.alerta
        WHERE cliente_id = $1 AND estado = 'aprobada_para_envio'
        ORDER BY creada_en DESC
        LIMIT 50
        "#,
    )
    .bind(cid)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let alertas = rows
        .into_iter()
        .map(|r| (r.get("fecha"), r.get("estado"), r.get("resumen")))
        .collect();

    let tpl = ClientePortalTemplate {
        email: sesion.email,
        alertas,
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Serialize)]
pub struct AlertaClienteApi {
    pub resumen: String,
    pub estado: String,
}

/// Endpoint API protegido contra IDOR: verifica que el `cliente_id` coincida con la sesion.
pub async fn api_alertas_cliente(
    AuthCliente(sesion): AuthCliente,
    State(state): State<EstadoApp>,
    Path(cliente_id): Path<Uuid>,
) -> impl IntoResponse {
    if let Err(code) = verificar_acceso_cliente(&sesion, cliente_id) {
        return (code, "Acceso denegado a datos de otro cliente (IDOR)").into_response();
    }
    let rows = sqlx::query(
        "SELECT resumen, estado FROM clientes.alerta WHERE cliente_id = $1 AND estado = 'aprobada_para_envio' ORDER BY creada_en DESC",
    )
    .bind(cliente_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let salida: Vec<AlertaClienteApi> = rows
        .into_iter()
        .map(|r| AlertaClienteApi {
            resumen: r.get("resumen"),
            estado: r.get("estado"),
        })
        .collect();
    Json(salida).into_response()
}

/// Genera el boletin semanal HTML desde las fichas publicadas de los ultimos 7 dias.
pub async fn generar_boletin_semanal(state: &EstadoApp) -> anyhow::Result<String> {
    let rows = sqlx::query(
        r#"
        SELECT v.nombre AS victima, s.nombre AS sector, i.estatus::text AS estatus, i.slug
        FROM rastreador.incidente i
        JOIN rastreador.entidad v ON v.id = i.victima_id
        JOIN rastreador.entidad s ON s.id = i.sector_id
        WHERE i.publicado = TRUE AND i.fecha_incidente >= NOW() - INTERVAL '7 days'
        ORDER BY i.fecha_incidente DESC
        LIMIT 30
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let mut html = String::from("<h2>Boletín Semanal de Incidentes MX & LatAm</h2><ul>");
    for r in rows {
        let victima: String = r.get("victima");
        let sector: String = r.get("sector");
        let estatus: String = r.get("estatus");
        html.push_str(&format!(
            "<li><strong>{victima}</strong> ({sector}) — <em>{estatus}</em></li>"
        ));
    }
    html.push_str("</ul>");
    Ok(html)
}

/// Envia el boletin semanal usando la API transaccional de Brevo (`BREVO_API_KEY`).
pub async fn enviar_boletin_brevo(
    AuthRevisor(sesion): AuthRevisor,
    State(state): State<EstadoApp>,
) -> impl IntoResponse {
    let Ok(api_key) = std::env::var("BREVO_API_KEY").map(|s| s.trim().to_string()) else {
        return (StatusCode::BAD_REQUEST, "Falta BREVO_API_KEY en .env").into_response();
    };
    if api_key.is_empty() {
        return (StatusCode::BAD_REQUEST, "BREVO_API_KEY esta vacia").into_response();
    }
    let sender_email = std::env::var("BREVO_SENDER_EMAIL")
        .unwrap_or_else(|_| "boletin@sentineliq.com.mx".into());
    let sender_name = std::env::var("BREVO_SENDER_NAME").unwrap_or_else(|_| "SecureRadar".into());
    let recipient = std::env::var("BREVO_RECIPIENT_EMAIL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sesion.email.clone());

    let html = generar_boletin_semanal(&state).await.unwrap_or_default();
    let payload = serde_json::json!({
        "sender": { "name": sender_name, "email": sender_email },
        "to": [{ "email": recipient }],
        "subject": "SecureRadar — Boletín Semanal de Incidentes MX & LatAm",
        "htmlContent": html
    });

    let client = reqwest::Client::new();
    let res = client
        .post("https://api.brevo.com/v3/smtp/email")
        .header("api-key", api_key)
        .json(&payload)
        .send()
        .await;

    match res {
        Ok(r) if r.status().is_success() => {
            let _ = sqlx::query(
                "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, detalle) VALUES ($1, 'enviar_boletin_brevo', 'boletin', $2)",
            )
            .bind(sesion.usuario_id)
            .bind(serde_json::json!({ "destinatario": recipient }))
            .execute(&state.pool)
            .await;
            Redirect::to("/panel").into_response()
        }
        Ok(r) => (
            StatusCode::BAD_GATEWAY,
            format!("Brevo rechazo el envio: HTTP {}", r.status()),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            format!("Error conectando con Brevo: {e}"),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SesionUsuario;
    use comun::models::RolUsuario;

    #[test]
    fn proteccion_idor_entre_clientes() {
        let cliente_a = Uuid::new_v4();
        let cliente_b = Uuid::new_v4();
        let sesion_a = SesionUsuario {
            usuario_id: Uuid::new_v4(),
            cliente_id: Some(cliente_a),
            rol: RolUsuario::Cliente,
            email: "a@empresa.mx".into(),
        };
        assert!(verificar_acceso_cliente(&sesion_a, cliente_a).is_ok());
        assert_eq!(verificar_acceso_cliente(&sesion_a, cliente_b), Err(StatusCode::FORBIDDEN));
    }
}
