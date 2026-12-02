use anyhow::{bail, Context, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, StatusCode},
    response::{IntoResponse, Response},
};
use comun::models::RolUsuario;
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

pub const SESSION_COOKIE_NAME: &str = "mb_session";
pub const TOTP_SETUP_COOKIE_NAME: &str = "mb_totp_setup";

#[derive(Debug, Clone)]
pub struct SesionUsuario {
    pub usuario_id: Uuid,
    pub cliente_id: Option<Uuid>,
    pub rol: RolUsuario,
    pub email: String,
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut rand::thread_rng());
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Error Argon2id: {e}"))?;
    Ok(hash.to_string())
}

pub fn verificar_password(password: &str, hash_guardado: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash_guardado) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn verificar_totp(secreto_base32: &str, codigo: &str, issuer: &str, email: &str) -> bool {
    let secret = match Secret::Encoded(secreto_base32.trim().to_string()).to_bytes() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("Error decodificando secreto TOTP: {e:?}");
            return false;
        }
    };
    let totp = match TOTP::new(
        Algorithm::SHA1,
        6,
        2, // tolerancia +-60s ante ligero desfase de reloj
        30,
        secret,
        Some(issuer.to_string()),
        email.to_string(),
    ) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Error construyendo TOTP: {e:?}");
            return false;
        }
    };
    let ok = totp.check_current(codigo.trim()).unwrap_or(false);
    if !ok {
        tracing::warn!("Codigo TOTP rechazado para {email} (revisar hora UTC del servidor)");
    }
    ok
}

pub fn generar_qr_totp_base64(secreto_base32: &str, issuer: &str, email: &str) -> Result<String> {
    let secret = Secret::Encoded(secreto_base32.trim().to_string())
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("Error secreto TOTP: {e:?}"))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        2,
        30,
        secret,
        Some(issuer.to_string()),
        email.to_string(),
    )
    .map_err(|e| anyhow::anyhow!("Error TOTP: {e:?}"))?;
    totp.get_qr_base64()
        .map_err(|e| anyhow::anyhow!("Error generando QR: {e}"))
}

pub fn firmar_cookie_enrolamiento(usuario_id: Uuid, email: &str, secret: &str) -> String {
    let exp = chrono::Utc::now().timestamp() + 600; // 10 minutos
    let payload = format!("setup|{}|{}|{}", usuario_id, email, exp);
    let sig = calcular_firma(&payload, secret);
    format!("{payload}|{sig}")
}

pub fn verificar_cookie_enrolamiento(cookie_val: &str, secret: &str) -> Result<(Uuid, String)> {
    let partes: Vec<&str> = cookie_val.split('|').collect();
    if partes.len() != 5 || partes[0] != "setup" {
        bail!("Token de enrolamiento invalido");
    }
    let payload = partes[..4].join("|");
    if !constant_time_eq(partes[4].as_bytes(), calcular_firma(&payload, secret).as_bytes()) {
        bail!("Firma de enrolamiento invalida");
    }
    let exp: i64 = partes[3].parse().context("Expiracion invalida")?;
    if chrono::Utc::now().timestamp() > exp {
        bail!("Enrolamiento TOTP expirado");
    }
    Ok((Uuid::parse_str(partes[1])?, partes[2].to_string()))
}

pub fn construir_set_cookie_nombre(nombre: &str, valor: &str, max_age_secs: i64) -> String {
    format!("{nombre}={valor}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}")
}

/// Firma un token de sesion simple HMAC-SHA256: `uid|cid|rol|exp|sig`
pub fn firmar_cookie_sesion(sesion: &SesionUsuario, secret: &str, ttl_secs: i64) -> String {
    let exp = chrono::Utc::now().timestamp() + ttl_secs;
    let cid = sesion
        .cliente_id
        .map(|u| u.to_string())
        .unwrap_or_else(|| "none".into());
    let rol = match sesion.rol {
        RolUsuario::Publico => "publico",
        RolUsuario::Cliente => "cliente",
        RolUsuario::Revisor => "revisor",
        RolUsuario::Admin => "admin",
    };
    let payload = format!("{}|{}|{}|{}|{}", sesion.usuario_id, cid, rol, sesion.email, exp);
    let sig = calcular_firma(&payload, secret);
    format!("{payload}|{sig}")
}

pub fn verificar_cookie_sesion(cookie_val: &str, secret: &str) -> Result<SesionUsuario> {
    let partes: Vec<&str> = cookie_val.split('|').collect();
    if partes.len() != 6 {
        bail!("Token de sesion invalido");
    }
    let payload = partes[..5].join("|");
    let sig_recibida = partes[5];
    let sig_esperada = calcular_firma(&payload, secret);
    if !constant_time_eq(sig_recibida.as_bytes(), sig_esperada.as_bytes()) {
        bail!("Firma de sesion invalida");
    }
    let exp: i64 = partes[4].parse().context("Expiracion invalida")?;
    if chrono::Utc::now().timestamp() > exp {
        bail!("Sesion expirada");
    }
    let usuario_id = Uuid::parse_str(partes[0])?;
    let cliente_id = if partes[1] == "none" {
        None
    } else {
        Some(Uuid::parse_str(partes[1])?)
    };
    let rol = match partes[2] {
        "cliente" => RolUsuario::Cliente,
        "revisor" => RolUsuario::Revisor,
        "admin" => RolUsuario::Admin,
        _ => RolUsuario::Publico,
    };
    Ok(SesionUsuario {
        usuario_id,
        cliente_id,
        rol,
        email: partes[3].to_string(),
    })
}

fn calcular_firma(payload: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.update(b":");
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn construir_set_cookie(valor: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={valor}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}"
    )
}

pub struct AuthRevisor(pub SesionUsuario);

pub struct AuthAdmin(pub SesionUsuario);

pub struct AuthCliente(pub SesionUsuario);

/// Verifica proteccion contra IDOR: un cliente solo accede a su propio `cliente_id`.
pub fn verificar_acceso_cliente(sesion: &SesionUsuario, target_cliente_id: Uuid) -> Result<(), StatusCode> {
    if matches!(sesion.rol, RolUsuario::Revisor | RolUsuario::Admin) {
        return Ok(());
    }
    match sesion.cliente_id {
        Some(cid) if cid == target_cliente_id => Ok(()),
        _ => Err(StatusCode::FORBIDDEN),
    }
}

async fn extraer_sesion<S>(parts: &mut Parts, state: &S) -> Option<SesionUsuario>
where
    S: Send + Sync,
    crate::EstadoApp: FromRef<S>,
{
    let app_state = crate::EstadoApp::from_ref(state);
    let cookie_header = parts
        .headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    for par in cookie_header.split(';').map(str::trim) {
        if let Some(val) = par.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            if let Ok(sesion) = verificar_cookie_sesion(val, &app_state.session_secret) {
                return Some(sesion);
            }
        }
    }
    None
}

impl<S> FromRequestParts<S> for AuthRevisor
where
    S: Send + Sync,
    crate::EstadoApp: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Some(sesion) = extraer_sesion(parts, state).await else {
            return Err((StatusCode::UNAUTHORIZED, "Autenticacion requerida").into_response());
        };
        if matches!(sesion.rol, RolUsuario::Revisor | RolUsuario::Admin) {
            return Ok(AuthRevisor(sesion));
        }
        Err((StatusCode::FORBIDDEN, "Rol insuficiente").into_response())
    }
}

impl<S> FromRequestParts<S> for AuthAdmin
where
    S: Send + Sync,
    crate::EstadoApp: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Some(sesion) = extraer_sesion(parts, state).await else {
            return Err((StatusCode::UNAUTHORIZED, "Autenticacion requerida").into_response());
        };
        if matches!(sesion.rol, RolUsuario::Admin) {
            return Ok(AuthAdmin(sesion));
        }
        Err((StatusCode::FORBIDDEN, "Solo administradores").into_response())
    }
}

impl<S> FromRequestParts<S> for AuthCliente
where
    S: Send + Sync,
    crate::EstadoApp: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Some(sesion) = extraer_sesion(parts, state).await else {
            return Err((StatusCode::UNAUTHORIZED, "Autenticacion requerida").into_response());
        };
        if matches!(sesion.rol, RolUsuario::Cliente | RolUsuario::Revisor | RolUsuario::Admin) {
            return Ok(AuthCliente(sesion));
        }
        Err((StatusCode::FORBIDDEN, "Rol insuficiente").into_response())
    }
}

pub trait FromRef<T> {
    fn from_ref(input: &T) -> Self;
}

impl FromRef<crate::EstadoApp> for crate::EstadoApp {
    fn from_ref(input: &crate::EstadoApp) -> Self {
        input.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_y_cookie_sesion() {
        let hash = hash_password("ClaveSegura#2026").unwrap();
        assert!(verificar_password("ClaveSegura#2026", &hash));
        assert!(!verificar_password("otra_clave", &hash));

        let sesion = SesionUsuario {
            usuario_id: Uuid::new_v4(),
            cliente_id: None,
            rol: RolUsuario::Revisor,
            email: "revisor@monitor.mx".into(),
        };
        let token = firmar_cookie_sesion(&sesion, "secreto_de_prueba", 3600);
        let verificada = verificar_cookie_sesion(&token, "secreto_de_prueba").unwrap();
        assert_eq!(verificada.usuario_id, sesion.usuario_id);
        assert_eq!(verificada.rol, RolUsuario::Revisor);

        let sec = Secret::generate_secret().to_encoded().to_string();
        let bytes = Secret::Encoded(sec.clone()).to_bytes().unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            2,
            30,
            bytes,
            Some("SecureRadar".into()),
            "admin@sentineliq.com.mx".into(),
        )
        .unwrap();
        let code = totp.generate_current().unwrap();
        assert!(verificar_totp(&sec, &code, "SecureRadar", "admin@sentineliq.com.mx"));
    }
}
