use askama::Template;
use axum::{
    extract::{Form, State},
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::{
        construir_set_cookie, firmar_cookie_sesion, verificar_password, verificar_totp,
        AuthRevisor, SesionUsuario,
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
        titulo: "Monitor de Incidentes de Ciberseguridad — MX & LatAm",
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

    // TOTP obligatorio para revisor y admin
    if matches!(usuario.rol, RolUsuario::Revisor | RolUsuario::Admin) {
        let codigo = payload.totp.as_deref().unwrap_or("");
        let Some(secreto) = usuario.totp_secret_cifrado.as_deref() else {
            return render_login_error("Cuenta sin TOTP configurado.");
        };
        if !usuario.totp_habilitado
            || !verificar_totp(secreto, codigo, &state.totp_issuer, &usuario.email)
        {
            return render_login_error("Código TOTP inválido o requerido.");
        }
    }

    let sesion = SesionUsuario {
        usuario_id: usuario.id,
        cliente_id: usuario.cliente_id,
        rol: usuario.rol,
        email: usuario.email,
    };
    let token = firmar_cookie_sesion(&sesion, &state.session_secret, 28_800);
    let mut resp = Redirect::to("/panel").into_response();
    if let Ok(hv) = HeaderValue::from_str(&construir_set_cookie(&token, 28_800)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn panel_revision(AuthRevisor(sesion): AuthRevisor) -> impl IntoResponse {
    Html(format!(
        "<h1>Panel de Revisión</h1><p>Sesión activa: {}</p>",
        sesion.email
    ))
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
