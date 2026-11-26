// Forbid `unsafe` blocks across the entire crate so Rust's memory-safety guarantees always hold.
#![forbid(unsafe_code)]

mod auth;
mod config;
mod documents;
mod error;
mod oidc;
mod rate_limit;
mod security_headers;

use std::{net::SocketAddr, os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    middleware,
    routing::{delete, get, post},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower_http::{services::ServeDir, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::{
    config::Config, documents::MAX_FILE_BYTES, error::AppError, oidc::OidcClient,
    rate_limit::RateLimiter,
};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
    pub oidc: Arc<OidcClient>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "docstore=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env().map_err(|e| {
        eprintln!("Configuration error: {e}");
        e
    })?;
    tracing::info!(config = ?config, "Loaded configuration");

    // Ensure private file storage directory exists OUTSIDE `./static` with 0700 permissions.
    // On cloud persistent volume mountpoints (like Render Disks), `chmod` on a mounted dir may
    // return `EPERM` if owned by root; we store inside `storage_dir` and log rather than panic.
    std::fs::create_dir_all(&config.storage_dir)?;
    if let Err(err) =
        std::fs::set_permissions(&config.storage_dir, std::fs::Permissions::from_mode(0o700))
    {
        tracing::warn!(error = ?err, "Could not set 0700 on storage_dir (expected on some cloud mounts)");
    }

    let oidc = OidcClient::new(&config)?;

    // Connect to PostgreSQL with bounded pool size and timeouts.
    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;

    // Automatically apply SQL migrations on startup.
    sqlx::migrate!("./migrations").run(&db).await?;
    tracing::info!("Database migrations applied successfully");

    let bind_addr = config.bind_addr.clone();
    let limiter = RateLimiter::new(config.trust_proxy);
    let state = AppState {
        db,
        config: Arc::new(config),
        oidc: Arc::new(oidc),
    };

    // Upload route gets a 25 MiB + 64 KiB multipart framing limit;
    // all other routes keep Axum's tight 64 KiB body limit to block memory-exhaustion payloads!
    let upload_route = Router::new()
        .route("/api/documents", post(documents::upload_document))
        .layer(DefaultBodyLimit::max(MAX_FILE_BYTES + 64 * 1024));

    let api_and_auth = Router::new()
        .route("/api/health", get(health_check))
        .route("/api/me", get(auth::me))
        .route("/api/documents", get(documents::list_documents))
        .route(
            "/api/documents/{id}/download",
            get(documents::download_document),
        )
        .route("/api/documents/{id}", delete(documents::delete_document))
        .route("/auth/login", get(auth::login))
        .route("/auth/register", get(auth::register))
        .route("/auth/callback", get(auth::callback))
        .route("/auth/logout", post(auth::logout))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(upload_route)
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit::enforce_rate_limit,
        ));

    // IMPORTANT: `ServeDir` ONLY serves `./static` (HTML/CSS/JS).
    // `./storage` (uploaded user documents) is NEVER mounted as a static directory!
    let app = api_and_auth
        .fallback_service(ServeDir::new("static"))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers::apply_security_headers,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!("DocStore listening on http://{bind_addr}");

    // Graceful shutdown on Ctrl+C (`SIGINT`) or Render container stop (`SIGTERM`)
    // so in-flight document uploads finish cleanly instead of corrupting mid-stream!
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    tracing::info!("DocStore shut down gracefully");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Termination signal received, draining in-flight requests...");
}

async fn health_check(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&state.db).await?;
    Ok(Json(json!({
        "status": "ok",
        "db_alive": one == 1
    })))
}
