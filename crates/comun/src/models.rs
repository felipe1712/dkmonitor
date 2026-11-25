use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "rastreador.estatus_incidente", rename_all = "snake_case")]
pub enum EstatusIncidente {
    ReportadoSinConfirmar,
    Confirmado,
    EnDisputa,
    Desmentido,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "clientes.rol_usuario", rename_all = "snake_case")]
pub enum RolUsuario {
    Publico,
    Cliente,
    Revisor,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "clientes.tipo_selector", rename_all = "snake_case")]
pub enum TipoSelector {
    Dominio,
    Marca,
    Rfc,
    Proveedor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentePublico {
    pub id: Uuid,
    pub slug: String,
    pub victima: String,
    pub sector: String,
    pub grupo_amenaza: Option<String>,
    pub fecha_incidente: DateTime<Utc>,
    pub volumen_declarado: Option<String>,
    pub tipo_dato_expuesto: Vec<String>,
    pub estatus: EstatusIncidente,
}
