mod admin;
mod auth;
mod panel;
mod ratelimit;
mod routes;
mod tracker;

use anyhow::Result;
use axum::{
    http::{header, HeaderValue, Method},
    middleware,
    routing::{get, post},
    Router,
};
use comun::ConfiguracionApp;
use ratelimit::{rate_limit_middleware, RateLimiter};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{net::SocketAddr, time::Duration};
use tower_http::{
    cors::CorsLayer,
    limit::RequestBodyLimitLayer,
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
pub struct EstadoApp {
    pub pool: PgPool,
    pub session_secret: String,
    pub totp_issuer: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cfg = ConfiguracionApp::desde_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&cfg.database_url)
        .await?;

    asegurar_catalogo_sectores(&pool).await?;

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("crear-admin") {
        let email = args.get(2).expect("Uso: api crear-admin <email> <password>");
        let password = args.get(3).expect("Uso: api crear-admin <email> <password>");
        crear_usuario_admin(&pool, email, password, &cfg.totp_issuer).await?;
        return Ok(());
    }

    let state = EstadoApp {
        pool,
        session_secret: cfg.session_secret,
        totp_issuer: cfg.totp_issuer,
    };

    let csp = HeaderValue::from_static(
        "default-src 'self'; script-src 'self'; style-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    );

    let limiter = RateLimiter::new(120, Duration::from_secs(60));

    let app = Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/", get(routes::inicio))
        .route("/incidentes", get(tracker::listar_incidentes))
        .route("/incidentes/{slug}", get(tracker::detalle_incidente))
        .route("/mapa", get(tracker::mapa_incidentes))
        .route("/api/v1/incidentes", get(tracker::api_listar_incidentes))
        .route("/login", get(routes::login_form))
        .route("/auth/login", post(routes::login_submit))
        .route("/auth/totp-setup", get(routes::totp_setup_form).post(routes::totp_setup_submit))
        .route("/panel", get(panel::panel_revision))
        .route("/panel/revision/{id}", post(panel::decidir_revision))
        .route("/panel/boletin/enviar", post(panel::enviar_boletin_brevo))
        .route("/admin", get(admin::admin_home))
        .route("/admin/clientes", post(admin::crear_cliente))
        .route("/admin/clientes/{id}", post(admin::actualizar_cliente))
        .route("/admin/usuarios", post(admin::crear_usuario))
        .route("/admin/usuarios/{id}", post(admin::actualizar_usuario))
        .route("/cliente", get(panel::portal_cliente))
        .route("/api/v1/clientes/{id}/alertas", get(panel::api_alertas_cliente))
        .layer(middleware::from_fn_with_state(limiter, rate_limit_middleware))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            csp,
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(
            CorsLayer::new()
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::CONTENT_TYPE]),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", cfg.api_host, cfg.api_port).parse()?;
    tracing::info!("API escuchando en http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn crear_usuario_admin(
    pool: &PgPool,
    email: &str,
    password: &str,
    issuer: &str,
) -> Result<()> {
    let email_norm = email.trim().to_lowercase();
    let hash = auth::hash_password(password)?;
    let secret = totp_rs::Secret::generate_secret().to_encoded().to_string();

    sqlx::query(
        r#"
        INSERT INTO clientes.usuario (email, password_hash, totp_secret_cifrado, totp_habilitado, rol, activo)
        VALUES ($1, $2, $3, TRUE, 'admin', TRUE)
        ON CONFLICT (email) DO UPDATE
        SET password_hash = EXCLUDED.password_hash,
            totp_secret_cifrado = EXCLUDED.totp_secret_cifrado,
            totp_habilitado = TRUE,
            rol = 'admin',
            activo = TRUE
        "#,
    )
    .bind(&email_norm)
    .bind(&hash)
    .bind(&secret)
    .execute(pool)
    .await?;

    println!("=== Usuario admin creado/actualizado ===");
    println!("Email:   {email_norm}");
    println!("Issuer:  {issuer}");
    println!("Secreto: {secret}");
    println!("OTPAuth: otpauth://totp/{issuer}:{email_norm}?secret={secret}&issuer={issuer}");
    Ok(())
}

async fn asegurar_catalogo_sectores(pool: &PgPool) -> Result<()> {
    let sectores = [
        ("Gobierno", "gobierno", 1),
        ("Financiero", "financiero", 2),
        ("Salud", "salud", 3),
        ("Energía", "energia", 4),
        ("Telecomunicaciones", "telecomunicaciones", 5),
        ("Educación", "educacion", 6),
        ("Retail y Comercio", "retail", 7),
        ("Manufactura", "manufactura", 8),
        ("Transporte y Logística", "transporte", 9),
        ("Tecnología", "tecnologia", 10),
        ("Servicios Profesionales", "servicios-profesionales", 11),
        ("Otro", "otro", 99),
    ];
    for (nombre, slug, orden) in sectores {
        sqlx::query(
            r#"
            INSERT INTO rastreador.entidad (tipo, nombre, slug, metadata)
            VALUES ('sector', $1, $2, jsonb_build_object('orden', $3))
            ON CONFLICT (tipo, slug) DO NOTHING
            "#,
        )
        .bind(nombre)
        .bind(slug)
        .bind(orden)
        .execute(pool)
        .await?;
    }
    Ok(())
}
