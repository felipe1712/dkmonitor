use askama::Template;
use axum::{
    extract::{Form, Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::{hash_password, AuthAdmin},
    EstadoApp,
};

#[derive(Debug, Clone)]
pub struct ClienteView {
    pub id: String,
    pub razon_social: String,
    pub rfc: String,
    pub activo: bool,
}

#[derive(Debug, Clone)]
pub struct UsuarioView {
    pub id: String,
    pub email: String,
    pub rol: String,
    pub cliente_nombre: String,
    pub totp_habilitado: bool,
    pub activo: bool,
}

#[derive(Template)]
#[template(path = "admin.html")]
struct AdminTemplate {
    usuario_email: String,
    clientes: Vec<ClienteView>,
    usuarios: Vec<UsuarioView>,
}

pub async fn admin_home(
    AuthAdmin(sesion): AuthAdmin,
    State(state): State<EstadoApp>,
) -> impl IntoResponse {
    let cli_rows = sqlx::query(
        "SELECT id, razon_social, coalesce(rfc, '') AS rfc, activo FROM clientes.cliente ORDER BY creado_en DESC",
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let clientes: Vec<ClienteView> = cli_rows
        .into_iter()
        .map(|r| ClienteView {
            id: r.get::<Uuid, _>("id").to_string(),
            razon_social: r.get("razon_social"),
            rfc: r.get("rfc"),
            activo: r.get("activo"),
        })
        .collect();

    let usr_rows = sqlx::query(
        r#"
        SELECT u.id, u.email, u.rol::text AS rol,
               coalesce(c.razon_social, 'Sin cliente') AS cliente_nombre,
               u.totp_habilitado, u.activo
        FROM clientes.usuario u
        LEFT JOIN clientes.cliente c ON c.id = u.cliente_id
        ORDER BY u.creado_en DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let usuarios: Vec<UsuarioView> = usr_rows
        .into_iter()
        .map(|r| UsuarioView {
            id: r.get::<Uuid, _>("id").to_string(),
            email: r.get("email"),
            rol: r.get("rol"),
            cliente_nombre: r.get("cliente_nombre"),
            totp_habilitado: r.get("totp_habilitado"),
            activo: r.get("activo"),
        })
        .collect();

    let tpl = AdminTemplate {
        usuario_email: sesion.email,
        clientes,
        usuarios,
    };
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct NuevoClienteForm {
    pub razon_social: String,
    pub rfc: Option<String>,
}

pub async fn crear_cliente(
    AuthAdmin(sesion): AuthAdmin,
    State(state): State<EstadoApp>,
    Form(form): Form<NuevoClienteForm>,
) -> impl IntoResponse {
    let razon = form.razon_social.trim();
    if razon.is_empty() {
        return Redirect::to("/admin").into_response();
    }
    let rfc = form.rfc.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let _ = sqlx::query("INSERT INTO clientes.cliente (razon_social, rfc) VALUES ($1, $2)")
        .bind(razon)
        .bind(rfc)
        .execute(&state.pool)
        .await;
    let _ = sqlx::query(
        "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, detalle) VALUES ($1, 'crear_cliente', 'cliente', $2)",
    )
    .bind(sesion.usuario_id)
    .bind(serde_json::json!({ "razon_social": razon }))
    .execute(&state.pool)
    .await;
    Redirect::to("/admin").into_response()
}

#[derive(Deserialize)]
pub struct AccionClienteForm {
    pub accion: String, // toggle | editar
    pub razon_social: Option<String>,
    pub rfc: Option<String>,
}

pub async fn actualizar_cliente(
    AuthAdmin(_sesion): AuthAdmin,
    State(state): State<EstadoApp>,
    Path(id): Path<Uuid>,
    Form(form): Form<AccionClienteForm>,
) -> impl IntoResponse {
    if form.accion == "toggle" {
        let _ = sqlx::query("UPDATE clientes.cliente SET activo = NOT activo WHERE id = $1")
            .bind(id)
            .execute(&state.pool)
            .await;
    } else if form.accion == "editar" {
        if let Some(razon) = form.razon_social.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let rfc = form.rfc.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let _ = sqlx::query("UPDATE clientes.cliente SET razon_social = $1, rfc = $2 WHERE id = $3")
                .bind(razon)
                .bind(rfc)
                .bind(id)
                .execute(&state.pool)
                .await;
        }
    }
    Redirect::to("/admin").into_response()
}

#[derive(Deserialize)]
pub struct NuevoUsuarioForm {
    pub email: String,
    pub password: String,
    pub rol: String,
    pub cliente_id: Option<String>,
}

/// Crea el usuario SIN vinculacion TOTP (`totp_habilitado = FALSE`).
/// El QR de vinculacion se mostrara automaticamente en su primer inicio de sesion.
pub async fn crear_usuario(
    AuthAdmin(sesion): AuthAdmin,
    State(state): State<EstadoApp>,
    Form(form): Form<NuevoUsuarioForm>,
) -> impl IntoResponse {
    let email = form.email.trim().to_lowercase();
    if email.is_empty() || form.password.len() < 8 {
        return (StatusCode::BAD_REQUEST, "Email valido y clave de al menos 8 caracteres requeridos").into_response();
    }
    let Ok(hash) = hash_password(&form.password) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Error generando hash").into_response();
    };
    let rol = match form.rol.as_str() {
        "admin" => "admin",
        "revisor" => "revisor",
        _ => "cliente",
    };
    let cliente_id = form
        .cliente_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| Uuid::parse_str(s).ok());

    let _ = sqlx::query(
        r#"
        INSERT INTO clientes.usuario (email, password_hash, cliente_id, rol, totp_habilitado, totp_secret_cifrado, activo)
        VALUES ($1, $2, $3, $4::clientes.rol_usuario, FALSE, NULL, TRUE)
        "#,
    )
    .bind(&email)
    .bind(&hash)
    .bind(cliente_id)
    .bind(rol)
    .execute(&state.pool)
    .await;

    let _ = sqlx::query(
        "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, detalle) VALUES ($1, 'crear_usuario', 'usuario', $2)",
    )
    .bind(sesion.usuario_id)
    .bind(serde_json::json!({ "email": email, "rol": rol }))
    .execute(&state.pool)
    .await;

    Redirect::to("/admin").into_response()
}

#[derive(Deserialize)]
pub struct AccionUsuarioForm {
    pub accion: String, // toggle | reset_totp | cambiar_rol
    pub rol: Option<String>,
}

pub async fn actualizar_usuario(
    AuthAdmin(sesion): AuthAdmin,
    State(state): State<EstadoApp>,
    Path(id): Path<Uuid>,
    Form(form): Form<AccionUsuarioForm>,
) -> impl IntoResponse {
    match form.accion.as_str() {
        "toggle" => {
            let _ = sqlx::query("UPDATE clientes.usuario SET activo = NOT activo WHERE id = $1")
                .bind(id)
                .execute(&state.pool)
                .await;
        }
        "reset_totp" => {
            let _ = sqlx::query(
                "UPDATE clientes.usuario SET totp_habilitado = FALSE, totp_secret_cifrado = NULL WHERE id = $1",
            )
            .bind(id)
            .execute(&state.pool)
            .await;
        }
        "cambiar_rol" => {
            if let Some(rol) = form.rol.as_deref() {
                if matches!(rol, "cliente" | "revisor" | "admin") {
                    let _ = sqlx::query(
                        "UPDATE clientes.usuario SET rol = $1::clientes.rol_usuario WHERE id = $2",
                    )
                    .bind(rol)
                    .bind(id)
                    .execute(&state.pool)
                    .await;
                }
            }
        }
        _ => {}
    }

    let _ = sqlx::query(
        "INSERT INTO auditoria.registro_evento (usuario_id, accion, recurso, recurso_id) VALUES ($1, $2, 'usuario', $3)",
    )
    .bind(sesion.usuario_id)
    .bind(&form.accion)
    .bind(id)
    .execute(&state.pool)
    .await;

    Redirect::to("/admin").into_response()
}
