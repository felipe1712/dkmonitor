mod guards;

use anyhow::{bail, Result};
use comun::{hash_sha256_hex, BlocklistConfig, ConfiguracionApp};
use guards::{detectar_bloqueo_acceso, validar_respuesta_sin_adjuntos};
use reqwest::{Client, Proxy};
use serde::Deserialize;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

const PAISES_LATAM: &[&str] = &[
    "mx", "mexico", "méxico", "br", "brazil", "brasil", "ar", "argentina", "co", "colombia", "cl",
    "chile", "pe", "peru", "perú", "ec", "ecuador", "gt", "guatemala", "cr", "costa rica", "pa",
    "panama", "panamá", "uy", "uruguay", "py", "paraguay", "bo", "bolivia", "sv", "el salvador",
    "hn", "honduras", "ni", "nicaragua", "do", "dominican", ".gob.mx", ".com.mx", ".edu.mx",
];

const CONSULTAS_DEFAULT_MX: &[&str] = &[
    "mexico breach",
    "mexico database",
    ".gob.mx",
    ".com.mx",
    "cdmx",
    "pemex",
    "imss",
];

#[derive(Debug, Deserialize)]
struct VictimaRansomwareLive {
    #[serde(alias = "post_title")]
    victim: Option<String>,
    group_name: Option<String>,
    group: Option<String>,
    website: Option<String>,
    country: Option<String>,
    description: Option<String>,
    post_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IntelxInitResp {
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IntelxResultResp {
    #[serde(default)]
    records: Vec<serde_json::Value>,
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

    let tor_proxy = std::env::var("TOR_SOCKS_PROXY").ok();
    let http = construir_cliente_tor(tor_proxy.as_deref())?;
    let intelx_key = std::env::var("INTELX_API_KEY").ok().filter(|s| !s.is_empty());

    tracing::info!("worker-senales iniciado (Tor={:?})", tor_proxy);
    loop {
        if let Err(e) = ciclo_senales(&pool, &http, &cfg.blocklist, intelx_key.as_deref()).await {
            tracing::error!("Error en ciclo de senales: {e:#}");
        }
        if let Err(e) = purgar_evidencia_vencida(&pool).await {
            tracing::error!("Error purgando evidencia vencida: {e:#}");
        }
        let dias_rechazados: i32 = std::env::var("REJECTED_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        if let Err(e) = purgar_descartados(&pool, dias_rechazados).await {
            tracing::error!("Error purgando descartados: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
}

pub fn construir_cliente_tor(tor_proxy: Option<&str>) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("MonitorBrechas-Senales/0.1");
    if let Some(proxy_url) = tor_proxy.filter(|s| !s.trim().is_empty()) {
        builder = builder.proxy(Proxy::all(proxy_url)?);
    }
    Ok(builder.build()?)
}

async fn ciclo_senales(
    pool: &PgPool,
    http: &Client,
    blocklist: &BlocklistConfig,
    intelx_key: Option<&str>,
) -> Result<()> {
    recolectar_ransomware_live(pool, http).await?;

    // Consultas base de Mexico en Ahmia (no van a IntelX porque Regla 6 exige autorizacion firmada)
    for consulta in CONSULTAS_DEFAULT_MX {
        if blocklist.validar_consulta(consulta).is_ok() {
            let _ = consultar_ahmia(pool, http, consulta).await;
        }
    }

    let selectores = sqlx::query(
        r#"
        SELECT valor, autorizacion_firmada_en
        FROM clientes.lista_vigilancia
        WHERE activo = TRUE
        "#,
    )
    .fetch_all(pool)
    .await?;

    for row in selectores {
        let valor: String = row.get("valor");
        let autorizacion: Option<chrono::DateTime<chrono::Utc>> = row.get("autorizacion_firmada_en");

        if blocklist.validar_consulta(&valor).is_err() {
            tracing::warn!("Selector omitido por Regla 5: {valor}");
            continue;
        }

        let _ = consultar_ahmia(pool, http, &valor).await;
        if let Some(key) = intelx_key {
            let _ = consultar_intelx_autorizado(pool, http, key, &valor, autorizacion.is_some()).await;
        }
    }
    Ok(())
}

fn es_victima_mx_latam(v: &VictimaRansomwareLive) -> bool {
    let haystack = format!(
        "{} {} {} {}",
        v.country.as_deref().unwrap_or(""),
        v.website.as_deref().unwrap_or(""),
        v.victim.as_deref().unwrap_or(""),
        v.description.as_deref().unwrap_or("")
    )
    .to_lowercase();
    PAISES_LATAM.iter().any(|p| haystack.contains(p))
}

async fn recolectar_ransomware_live(pool: &PgPool, http: &Client) -> Result<()> {
    let resp = http
        .get("https://api.ransomware.live/recentvictims")
        .send()
        .await?;
    validar_respuesta_sin_adjuntos(resp.headers())?;
    let status = resp.status().as_u16();
    let cuerpo = resp.text().await?;
    if let Some(motivo) = detectar_bloqueo_acceso(status, &cuerpo) {
        tracing::warn!("ransomware.live inaccesible: {motivo}");
        return Ok(());
    }
    let victimas: Vec<VictimaRansomwareLive> = serde_json::from_str(&cuerpo)?;
    for v in victimas.into_iter().filter(es_victima_mx_latam) {
        let victima = v.victim.unwrap_or_else(|| "Desconocida".into());
        let grupo = v.group.or(v.group_name).unwrap_or_else(|| "Desconocido".into());
        let url_ref = v.post_url.or(v.website).unwrap_or_else(|| "https://ransomware.live".into());
        let url_hash = hash_sha256_hex(url_ref.as_bytes());
        let titulo = format!("[{grupo}] {victima}");

        let senal_id: Option<uuid::Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO senales.senal (fuente, url_onion_hash, titulo, vendedor, victima_mencionada, estado_acceso)
            VALUES ('ransomware_live', $1, $2, $3, $4, 'ok')
            ON CONFLICT (fuente, url_onion_hash, titulo) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(url_hash)
        .bind(&titulo)
        .bind(&grupo)
        .bind(&victima)
        .fetch_optional(pool)
        .await?;

        if let Some(sid) = senal_id {
            sqlx::query(
                "INSERT INTO rastreador.cola_revision (tipo_item, senal_id, estado) VALUES ('senal', $1, 'pendiente')",
            )
            .bind(sid)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

async fn consultar_ahmia(pool: &PgPool, http: &Client, query: &str) -> Result<()> {
    let resp = http
        .get("https://ahmia.fi/search/")
        .query(&[("q", query)])
        .send()
        .await?;
    validar_respuesta_sin_adjuntos(resp.headers())?;
    let status = resp.status().as_u16();
    let cuerpo = resp.text().await?;
    if let Some(motivo) = detectar_bloqueo_acceso(status, &cuerpo) {
        let url_hash = hash_sha256_hex(format!("ahmia:{query}").as_bytes());
        sqlx::query(
            r#"
            INSERT INTO senales.senal (fuente, url_onion_hash, titulo, estado_acceso)
            VALUES ('ahmia', $1, $2, 'inaccesible')
            ON CONFLICT (fuente, url_onion_hash, titulo) DO NOTHING
            "#,
        )
        .bind(url_hash)
        .bind(format!("Ahmia inaccesible ({motivo}): {query}"))
        .execute(pool)
        .await?;
        return Ok(());
    }

    for (titulo, url) in extraer_resultados_ahmia(&cuerpo).into_iter().take(10) {
        let url_hash = hash_sha256_hex(url.as_bytes());
        let titulo_limpio = format!("[Ahmia: {query}] {titulo}");
        let senal_id: Option<uuid::Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO senales.senal (fuente, url_onion_hash, titulo, victima_mencionada, estado_acceso)
            VALUES ('ahmia', $1, $2, $3, 'ok')
            ON CONFLICT (fuente, url_onion_hash, titulo) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(url_hash)
        .bind(&titulo_limpio)
        .bind(query)
        .fetch_optional(pool)
        .await?;

        if let Some(sid) = senal_id {
            sqlx::query(
                "INSERT INTO rastreador.cola_revision (tipo_item, senal_id, estado) VALUES ('senal', $1, 'pendiente')",
            )
            .bind(sid)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// Extrae pares (titulo, url_onion) desde resultados HTML de Ahmia sin almacenar enlaces .onion en texto claro.
fn extraer_resultados_ahmia(html: &str) -> Vec<(String, String)> {
    let mut salida = Vec::new();
    for bloque in html.split("class=\"result\"").skip(1) {
        let url = bloque
            .split("href=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .trim()
            .to_string();
        let titulo_raw = bloque
            .split("<h4>")
            .nth(1)
            .and_then(|s| s.split("</h4>").next())
            .unwrap_or("Resultado .onion")
            .trim();
        let titulo = limpiar_tags_html(titulo_raw);
        if !url.is_empty() && !titulo.is_empty() {
            salida.push((titulo, url));
        }
    }
    salida
}

fn limpiar_tags_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut inside = false;
    for ch in s.chars() {
        match ch {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Regla 6: Consultas a IntelX solo con `autorizacion_firmada_en` no nula.
/// Solo se guarda conteo, fecha y fuente; nunca contenido ni contraseñas.
pub async fn consultar_intelx_autorizado(
    pool: &PgPool,
    http: &Client,
    api_key: &str,
    selector: &str,
    tiene_autorizacion_firmada: bool,
) -> Result<()> {
    if !tiene_autorizacion_firmada {
        bail!("Regla 6: Consulta a IntelX rechazada porque autorizacion_firmada_en es nula");
    }

    let init: IntelxInitResp = http
        .post("https://2.intelx.io/intelligent/search")
        .header("x-key", api_key)
        .json(&serde_json::json!({
            "term": selector,
            "maxresults": 20,
            "media": 0,
            "sort": 4
        }))
        .send()
        .await?
        .json()
        .await?;

    let Some(search_id) = init.id else {
        return Ok(());
    };

    let res: IntelxResultResp = http
        .get("https://2.intelx.io/intelligent/search/result")
        .header("x-key", api_key)
        .query(&[("id", search_id.as_str()), ("limit", "20")])
        .send()
        .await?
        .json()
        .await?;

    let conteo = res.records.len() as i32;
    let hash_sel = hash_sha256_hex(format!("intelx:{selector}").as_bytes());
    let titulo = format!("IntelX conteo para selector autorizado: {conteo} registros");

    sqlx::query(
        r#"
        INSERT INTO senales.senal (fuente, url_onion_hash, titulo, victima_mencionada, conteo_hallazgos, estado_acceso)
        VALUES ('intelx', $1, $2, $3, $4, 'ok')
        ON CONFLICT (fuente, url_onion_hash, titulo) DO NOTHING
        "#,
    )
    .bind(hash_sel)
    .bind(titulo)
    .bind(selector)
    .bind(conteo)
    .execute(pool)
    .await?;

    Ok(())
}

/// Regla 7: Borra evidencias cifradas vencidas (>90 dias por defecto).
async fn purgar_evidencia_vencida(pool: &PgPool) -> Result<()> {
    let filas = sqlx::query("DELETE FROM senales.evidencia WHERE expira_en < NOW() RETURNING ruta_cifrada")
        .fetch_all(pool)
        .await?;
    for f in filas {
        let ruta: String = f.get("ruta_cifrada");
        let _ = std::fs::remove_file(&ruta);
    }
    Ok(())
}

/// Limpia payloads pesados y filas rechazadas de `cola_revision` despues de `dias` (4 por defecto),
/// conservando las llaves minimas (`newsloom_id`, `url_onion_hash`) para evitar re-importar lo rechazado.
async fn purgar_descartados(pool: &PgPool, dias: i32) -> Result<()> {
    let ev_rows = sqlx::query(
        r#"
        DELETE FROM senales.evidencia ev
        USING senales.senal s, rastreador.cola_revision cr
        WHERE s.evidencia_id = ev.id
          AND cr.senal_id = s.id
          AND cr.estado = 'rechazado'
          AND cr.decidido_en < NOW() - make_interval(days => $1)
        RETURNING ev.ruta_cifrada
        "#,
    )
    .bind(dias)
    .fetch_all(pool)
    .await?;
    for f in ev_rows {
        let ruta: String = f.get("ruta_cifrada");
        let _ = std::fs::remove_file(&ruta);
    }

    sqlx::query(
        r#"
        UPDATE noticias.historia h
        SET cuerpo = '', resumen = NULL
        FROM rastreador.fuente_incidente fi, rastreador.cola_revision cr
        WHERE fi.referencia_id = h.id
          AND cr.incidente_id = fi.incidente_id
          AND cr.estado = 'rechazado'
          AND cr.decidido_en < NOW() - make_interval(days => $1)
          AND h.cuerpo <> ''
        "#,
    )
    .bind(dias)
    .execute(pool)
    .await?;

    let borradas = sqlx::query(
        r#"
        DELETE FROM rastreador.cola_revision
        WHERE estado = 'rechazado'
          AND decidido_en < NOW() - make_interval(days => $1)
        "#,
    )
    .bind(dias)
    .execute(pool)
    .await?;

    if borradas.rows_affected() > 0 {
        tracing::info!("Purgados {} elementos rechazados (>{dias} dias)", borradas.rows_affected());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn regla_6_bloquea_intelx_sin_autorizacion_firmada() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://postgres:postgres@127.0.0.1:5432/monitor_brechas")
            .unwrap();
        let http = Client::new();
        let res = consultar_intelx_autorizado(&pool, &http, "key_test", "empresa.mx", false).await;
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Regla 6"));
    }

    #[test]
    fn extrae_resultados_ahmia_limpios() {
        let html = r#"
        <li class="result">
          <h4><a href="http://ejemplo1234.onion/leak">Base gob.mx filtrada</a></h4>
          <p>Snippet</p>
        </li>"#;
        let res = extraer_resultados_ahmia(html);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].0, "Base gob.mx filtrada");
        assert_eq!(res[0].1, "http://ejemplo1234.onion/leak");
    }
}
