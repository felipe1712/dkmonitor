use anyhow::{bail, Result};
use reqwest::header::HeaderMap;

/// Regla 1: Nunca descargar archivos, bases ni muestras.
/// Rechaza respuestas con `Content-Disposition: attachment` o tipos binarios.
pub fn validar_respuesta_sin_adjuntos(headers: &HeaderMap) -> Result<()> {
    if let Some(cd) = headers.get(reqwest::header::CONTENT_DISPOSITION) {
        let val = cd.to_str().unwrap_or("").to_lowercase();
        if val.contains("attachment") || val.contains("filename=") {
            bail!("Regla 1: Respuesta rechazada por Content-Disposition con adjunto ({val})");
        }
    }
    if let Some(ct) = headers.get(reqwest::header::CONTENT_TYPE) {
        let val = ct.to_str().unwrap_or("").to_lowercase();
        let permitido = val.starts_with("text/")
            || val.contains("application/json")
            || val.contains("application/xhtml+xml")
            || val.contains("application/xml");
        if !permitido {
            bail!("Regla 1: Tipo de contenido binario/no permitido ({val})");
        }
    }
    Ok(())
}

/// Regla 2: Nunca comprar, registrarse, iniciar sesion ni resolver captchas.
/// Si una pagina pide login o captcha, se marca como `inaccesible` y se sigue.
pub fn detectar_bloqueo_acceso(status: u16, cuerpo: &str) -> Option<&'static str> {
    if status == 401 || status == 403 {
        return Some("http_auth_required");
    }
    let lower = cuerpo.to_lowercase();
    let pistas_captcha = [
        "captcha",
        "g-recaptcha",
        "hcaptcha",
        "cf-turnstile",
        "verify you are human",
        "ddos-guard",
    ];
    if pistas_captcha.iter().any(|p| lower.contains(p)) {
        return Some("captcha_o_antibot");
    }
    let pistas_login = [
        "type=\"password\"",
        "type='password'",
        "iniciar sesion",
        "sign in to continue",
        "login required",
    ];
    if pistas_login.iter().any(|p| lower.contains(p)) {
        return Some("login_requerido");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderValue, CONTENT_DISPOSITION, CONTENT_TYPE};

    #[test]
    fn regla_1_rechaza_attachment_y_binarios() {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"dump.sql.gz\""),
        );
        assert!(validar_respuesta_sin_adjuntos(&h).is_err());

        let mut h2 = HeaderMap::new();
        h2.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert!(validar_respuesta_sin_adjuntos(&h2).is_err());

        let mut h3 = HeaderMap::new();
        h3.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(validar_respuesta_sin_adjuntos(&h3).is_ok());
    }

    #[test]
    fn regla_2_detecta_login_y_captcha() {
        assert_eq!(detectar_bloqueo_acceso(403, ""), Some("http_auth_required"));
        assert_eq!(
            detectar_bloqueo_acceso(200, "<div class='hcaptcha'>Verify you are human</div>"),
            Some("captcha_o_antibot")
        );
        assert_eq!(
            detectar_bloqueo_acceso(200, "<form><input type=\"password\" name=\"p\"></form>"),
            Some("login_requerido")
        );
        assert_eq!(detectar_bloqueo_acceso(200, "<html><body>OK</body></html>"), None);
    }
}
