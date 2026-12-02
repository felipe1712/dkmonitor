use askama::Template;
use axum::{
    extract::{Form, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{
    auth::{
        construir_set_cookie, construir_set_cookie_nombre, firmar_cookie_enrolamiento,
        firmar_cookie_sesion, generar_qr_totp_base64, verificar_cookie_enrolamiento,
        verificar_password, verificar_totp, SesionUsuario, TOTP_SETUP_COOKIE_NAME,
    },
    EstadoApp,
};
use comun::models::RolUsuario;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub servicio: &'static str,
    pub db_ok: bool,
}

pub async fn healthz(State(state): State<EstadoApp>) -> (StatusCode, Json<HealthResponse>) {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(HealthResponse {
            status: if db_ok { "ok" } else { "degraded" },
            servicio: "monitor-brechas-api",
            db_ok,
        }),
    )
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    titulo: &'static str,
}

pub async fn inicio() -> impl IntoResponse {
    let tpl = IndexTemplate {
        titulo: "SecureRadar — Monitor de Incidentes MX & LatAm",
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: Option<String>,
}

pub async fn login_form() -> impl IntoResponse {
    let tpl = LoginTemplate { error: None };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct LoginPayload {
    pub email: String,
    pub password: String,
    pub totp: Option<String>,
}

#[derive(sqlx::FromRow)]
struct UsuarioRow {
    id: uuid::Uuid,
    cliente_id: Option<uuid::Uuid>,
    email: String,
    password_hash: String,
    totp_secret_cifrado: Option<String>,
    totp_habilitado: bool,
    rol: RolUsuario,
    activo: bool,
}

pub async fn login_submit(
    State(state): State<EstadoApp>,
    Form(payload): Form<LoginPayload>,
) -> Response {
    let row = sqlx::query_as::<_, UsuarioRow>(
        r#"
        SELECT id, cliente_id, email, password_hash, totp_secret_cifrado, totp_habilitado, rol, activo
        FROM clientes.usuario
        WHERE email = $1
        "#,
    )
    .bind(payload.email.trim().to_lowercase())
    .fetch_optional(&state.pool)
    .await;

    let Ok(Some(usuario)) = row else {
        return render_login_error("Credenciales inválidas.");
    };

    if !usuario.activo || !verificar_password(&payload.password, &usuario.password_hash) {
        return render_login_error("Credenciales inválidas.");
    }

    // Primer inicio de sesion para revisor/admin sin TOTP vinculado: redirigir a enrolamiento con QR
    if matches!(usuario.rol, RolUsuario::Revisor | RolUsuario::Admin) && !usuario.totp_habilitado {
        let secreto = match usuario.totp_secret_cifrado {
            Some(s) if !s.trim().is_empty() => s,
            _ => {
                let nuevo = totp_rs::Secret::generate_secret().to_encoded().to_string();
                let _ = sqlx::query(
                    "UPDATE clientes.usuario SET totp_secret_cifrado = $1 WHERE id = $2",
                )
                .bind(&nuevo)
                .bind(usuario.id)
                .execute(&state.pool)
                .await;
                nuevo
            }
        };
        let _ = secreto;
        let token_setup = firmar_cookie_enrolamiento(usuario.id, &usuario.email, &state.session_secret);
        let mut resp = Redirect::to("/auth/totp-setup").into_response();
        if let Ok(hv) = HeaderValue::from_str(&construir_set_cookie_nombre(
            TOTP_SETUP_COOKIE_NAME,
            &token_setup,
            600,
        )) {
            resp.headers_mut().insert(header::SET_COOKIE, hv);
        }
        return resp;
    }

    // TOTP obligatorio cuando ya esta habilitado para revisor/admin
    if matches!(usuario.rol, RolUsuario::Revisor | RolUsuario::Admin) {
        let codigo = payload.totp.as_deref().unwrap_or("");
        let Some(secreto) = usuario.totp_secret_cifrado.as_deref() else {
            return render_login_error("Cuenta sin TOTP configurado.");
        };
        if !verificar_totp(secreto, codigo, &state.totp_issuer, &usuario.email) {
            return render_login_error("Código TOTP inválido o requerido.");
        }
    }

    let destino = if matches!(usuario.rol, RolUsuario::Cliente) {
        "/cliente"
    } else {
        "/panel"
    };
    let sesion = SesionUsuario {
        usuario_id: usuario.id,
        cliente_id: usuario.cliente_id,
        rol: usuario.rol,
        email: usuario.email,
    };
    let token = firmar_cookie_sesion(&sesion, &state.session_secret, 28_800);
    let mut resp = Redirect::to(destino).into_response();
    if let Ok(hv) = HeaderValue::from_str(&construir_set_cookie(&token, 28_800)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Template)]
#[template(path = "totp_setup.html")]
struct TotpSetupTemplate {
    email: String,
    secreto: String,
    qr_base64: String,
    error: Option<String>,
}

fn extraer_cookie_por_nombre(headers: &HeaderMap, nombre: &str) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for par in cookie_header.split(';').map(str::trim) {
        if let Some(val) = par.strip_prefix(&format!("{nombre}=")) {
            return Some(val.to_string());
        }
    }
    None
}

pub async fn totp_setup_form(
    State(state): State<EstadoApp>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = extraer_cookie_por_nombre(&headers, TOTP_SETUP_COOKIE_NAME) else {
        return Redirect::to("/login").into_response();
    };
    let Ok((uid, email)) = verificar_cookie_enrolamiento(&token, &state.session_secret) else {
        return Redirect::to("/login").into_response();
    };

    let row = sqlx::query("SELECT totp_secret_cifrado, totp_habilitado FROM clientes.usuario WHERE id = $1")
        .bind(uid)
        .fetch_optional(&state.pool)
        .await;
    let Ok(Some(r)) = row else {
        return Redirect::to("/login").into_response();
    };
    if r.get::<bool, _>("totp_habilitado") {
        return Redirect::to("/login").into_response();
    }
    let secreto: String = r.get::<Option<String>, _>("totp_secret_cifrado").unwrap_or_default();
    let qr_base64 = generar_qr_totp_base64(&secreto, &state.totp_issuer, &email).unwrap_or_default();

    let tpl = TotpSetupTemplate {
        email,
        secreto,
        qr_base64,
        error: None,
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct TotpSetupPayload {
    pub codigo: String,
}

pub async fn totp_setup_submit(
    State(state): State<EstadoApp>,
    headers: HeaderMap,
    Form(payload): Form<TotpSetupPayload>,
) -> Response {
    let Some(token) = extraer_cookie_por_nombre(&headers, TOTP_SETUP_COOKIE_NAME) else {
        return Redirect::to("/login").into_response();
    };
    let Ok((uid, email)) = verificar_cookie_enrolamiento(&token, &state.session_secret) else {
        return Redirect::to("/login").into_response();
    };

    let row = sqlx::query_as::<_, UsuarioRow>(
        "SELECT id, cliente_id, email, password_hash, totp_secret_cifrado, totp_habilitado, rol, activo FROM clientes.usuario WHERE id = $1",
    )
    .bind(uid)
    .fetch_optional(&state.pool)
    .await;
    let Ok(Some(usuario)) = row else {
        return Redirect::to("/login").into_response();
    };

    let secreto = usuario.totp_secret_cifrado.as_deref().unwrap_or("");
    if !verificar_totp(secreto, &payload.codigo, &state.totp_issuer, &email) {
        let qr_base64 = generar_qr_totp_base64(secreto, &state.totp_issuer, &email).unwrap_or_default();
        let tpl = TotpSetupTemplate {
            email,
            secreto: secreto.to_string(),
            qr_base64,
            error: Some("Código inválido. Verifica el código de 6 dígitos en tu app autenticadora.".into()),
        };
        return match tpl.render() {
            Ok(html) => (StatusCode::UNAUTHORIZED, Html(html)).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
    }

    let _ = sqlx::query("UPDATE clientes.usuario SET totp_habilitado = TRUE WHERE id = $1")
        .bind(usuario.id)
        .execute(&state.pool)
        .await;
    let _ = sqlx::query(
        "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, recurso_id) VALUES ($1, 'activar_totp', 'usuario', $1)",
    )
    .bind(usuario.id)
    .execute(&state.pool)
    .await;

    let sesion = SesionUsuario {
        usuario_id: usuario.id,
        cliente_id: usuario.cliente_id,
        rol: usuario.rol,
        email: usuario.email,
    };
    let session_tok = firmar_cookie_sesion(&sesion, &state.session_secret, 28_800);
    let mut resp = Redirect::to("/panel").into_response();
    if let Ok(hv) = HeaderValue::from_str(&construir_set_cookie(&session_tok, 28_800)) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    if let Ok(clear) = HeaderValue::from_str(&construir_set_cookie_nombre(TOTP_SETUP_COOKIE_NAME, "", 0)) {
        resp.headers_mut().append(header::SET_COOKIE, clear);
    }
    resp
}

fn render_login_error(msg: &str) -> Response {
    let tpl = LoginTemplate {
        error: Some(msg.to_string()),
    };
    match tpl.render() {
        Ok(html) => (StatusCode::UNAUTHORIZED, Html(html)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
