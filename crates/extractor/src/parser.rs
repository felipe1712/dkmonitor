use chrono::{DateTime, Utc};
use comun::models::EstatusIncidente;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoriaEntrada {
    pub id: uuid::Uuid,
    pub newsloom_id: String,
    pub titulo: String,
    pub resumen: Option<String>,
    pub cuerpo: String,
    pub fuente_nombre: String,
    pub fuente_url: String,
    pub publicada_en: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BorradorIncidente {
    pub slug: String,
    pub victima_nombre: String,
    pub sector_nombre: String,
    pub grupo_nombre: Option<String>,
    pub fecha_incidente: DateTime<Utc>,
    pub volumen_declarado: Option<String>,
    pub tipo_dato_expuesto: Vec<String>,
    pub estatus: EstatusIncidente,
    pub resumen_publico: String,
}

const GRUPOS_CONOCIDOS: &[&str] = &[
    "lockbit",
    "alphv",
    "blackcat",
    "clop",
    "play",
    "akira",
    "ransomhub",
    "medusa",
    "bianlian",
    "8base",
    "qilin",
    "hunters",
    "inc ransom",
];

/// Extrae un borrador estructurado desde una historia de Newsloom.
/// Regla 8: Siempre nace como `reportado_sin_confirmar` (salvo >=2 fuentes o comunicado oficial al aprobarse)
/// y `publicado = FALSE` en `cola_revision`.
pub fn extraer_borrador(historia: &HistoriaEntrada) -> BorradorIncidente {
    let texto = format!(
        "{} {} {}",
        historia.titulo,
        historia.resumen.as_deref().unwrap_or(""),
        historia.cuerpo
    );
    let lower = texto.to_lowercase();

    let grupo_nombre = GRUPOS_CONOCIDOS
        .iter()
        .find(|g| lower.contains(*g))
        .map(|g| capitalizar(g));

    let sector_nombre = detectar_sector(&lower);
    let tipo_dato_expuesto = detectar_datos_expuestos(&lower);
    let victima_nombre = detectar_victima(&historia.titulo);
    let slug = format!(
        "{}-{}",
        slugificar(&victima_nombre),
        &historia.id.to_string()[..8]
    );
    let resumen_publico = historia
        .resumen
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| historia.cuerpo.chars().take(400).collect());

    BorradorIncidente {
        slug,
        victima_nombre,
        sector_nombre,
        grupo_nombre,
        fecha_incidente: historia.publicada_en,
        volumen_declarado: detectar_volumen(&lower),
        tipo_dato_expuesto,
        estatus: EstatusIncidente::ReportadoSinConfirmar,
        resumen_publico,
    }
}

const PALABRAS_CIBERSEGURIDAD: &[&str] = &[
    "ransomware",
    "breach",
    "brecha",
    "filtracion",
    "filtración",
    "fuga de datos",
    "ciberataque",
    "cyberattack",
    "ciberseguridad",
    "cybersecurity",
    "malware",
    "phishing",
    "vulnerabilidad",
    "cve-",
    "zero-day",
    "data leak",
    "infosec",
    "hackeo",
    "hacked",
    "ddos",
    "credenciales",
    "lockbit",
    "akira",
    "ransomhub",
    "exploit",
];

/// Verifica que la historia trate realmente de ciberseguridad/brechas antes de crear ficha.
pub fn es_relevante_ciberseguridad(historia: &HistoriaEntrada) -> bool {
    let texto = format!(
        "{} {} {}",
        historia.titulo,
        historia.resumen.as_deref().unwrap_or(""),
        historia.cuerpo
    )
    .to_lowercase();
    PALABRAS_CIBERSEGURIDAD.iter().any(|p| texto.contains(p))
}

fn contiene_palabra(lower: &str, pista: &str) -> bool {
    if pista.contains(' ') || pista.contains('.') {
        return lower.contains(pista);
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| tok == pista)
}

fn detectar_sector(lower: &str) -> String {
    let mapa = [
        ("gobierno", &["gob.mx", "secretaria", "municipio", "ayuntamiento", "gobierno", "sat", "imss"][..]),
        ("financiero", &["banco", "fintech", "spei", "financiera", "seguros", "cnbv"]),
        ("salud", &["hospital", "clinica", "salud", "farmacia", "issste"]),
        ("energia", &["pemex", "cfe", "energia", "electrica", "petroleo"]),
        ("telecomunicaciones", &["telecom", "telcel", "telmex", "at&t", "movistar", "isp"]),
        ("educacion", &["universidad", "unam", "ipn", "educacion", "escuela"]),
        ("retail", &["tienda", "retail", "comercio", "ecommerce", "supermercado"]),
    ];
    for (sector, pistas) in mapa {
        if pistas.iter().any(|p| contiene_palabra(lower, p)) {
            return sector.to_string();
        }
    }
    "otro".to_string()
}

fn detectar_datos_expuestos(lower: &str) -> Vec<String> {
    let mut tipos = Vec::new();
    let catalogo = [
        ("datos_personales", &["curp", "rfc", "datos personales", "pii", "ine", "domicilio"][..]),
        ("financieros", &["tarjeta", "cuenta bancaria", "clabe", "facturacion", "nomina"]),
        ("credenciales", &["contrasena", "password", "token", "llave", "vpn", "acceso"]),
        ("salud", &["expediente clinico", "historial medico", "paciente"]),
        ("corporativos", &["contrato", "documento interno", "codigo fuente", "base de datos"]),
    ];
    for (etiqueta, pistas) in catalogo {
        if pistas.iter().any(|p| lower.contains(p)) {
            tipos.push(etiqueta.to_string());
        }
    }
    if tipos.is_empty() {
        tipos.push("por_determinar".to_string());
    }
    tipos
}

fn detectar_volumen(lower: &str) -> Option<String> {
    for unidad in [" tb", " gb", " registros", " usuarios", " archivos"] {
        if let Some(pos) = lower.find(unidad) {
            let inicio = lower[..pos]
                .rfind(|c: char| !c.is_ascii_digit() && c != '.' && c != ',')
                .map(|i| i + 1)
                .unwrap_or(0);
            let num = lower[inicio..pos].trim();
            if !num.is_empty() {
                return Some(format!("{num}{}", unidad.to_uppercase()));
            }
        }
    }
    None
}

fn detectar_victima(titulo: &str) -> String {
    let limpio = titulo.trim();
    if limpio.is_empty() {
        return "Organizacion no especificada".to_string();
    }
    limpio.chars().take(120).collect()
}

pub fn slugificar(texto: &str) -> String {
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

fn capitalizar(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extrae_borrador_con_sector_grupo_y_volumen() {
        let h = HistoriaEntrada {
            id: uuid::Uuid::new_v4(),
            newsloom_id: "nl-001".into(),
            titulo: "LockBit reclama ataque contra hospital en CDMX".into(),
            resumen: Some("Presunta filtración de 120 GB con expediente clinico y CURP".into()),
            cuerpo: "Detalles del incidente...".into(),
            fuente_nombre: "TestMX".into(),
            fuente_url: "https://ejemplo.mx/nota".into(),
            publicada_en: Utc::now(),
        };
        let b = extraer_borrador(&h);
        assert_eq!(b.sector_nombre, "salud");
        assert_eq!(b.grupo_nombre.as_deref(), Some("Lockbit"));
        assert_eq!(b.volumen_declarado.as_deref(), Some("120 GB"));
        assert!(b.tipo_dato_expuesto.contains(&"datos_personales".to_string()));
        assert_eq!(b.estatus, EstatusIncidente::ReportadoSinConfirmar);
        assert!(es_relevante_ciberseguridad(&h));

        let geopolitica = HistoriaEntrada {
            id: uuid::Uuid::new_v4(),
            newsloom_id: "nl-002".into(),
            titulo: "Mines or missiles?: Strait of Hormuz".into(),
            resumen: Some("Vessels hit in battle".into()),
            cuerpo: "Maritime news...".into(),
            fuente_nombre: "MiddleEastEye".into(),
            fuente_url: "https://ejemplo.com/nota".into(),
            publicada_en: Utc::now(),
        };
        assert!(!es_relevante_ciberseguridad(&geopolitica));
    }
}
