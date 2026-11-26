use std::fmt;
use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub logto_endpoint: String,
    pub logto_app_id: String,
    pub logto_app_secret: String,
    pub logto_api_resource: Option<String>,
    pub app_base_url: String,
    pub bind_addr: String,
    pub storage_dir: PathBuf,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
    pub max_total_storage_bytes: i64,
}

// SECURITY: Custom Debug implementation so accidental logging (`{:?}`) NEVER leaks secrets!
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"[REDACTED]")
            .field("logto_endpoint", &self.logto_endpoint)
            .field("logto_app_id", &self.logto_app_id)
            .field("logto_app_secret", &"[REDACTED]")
            .field("logto_api_resource", &self.logto_api_resource)
            .field("app_base_url", &self.app_base_url)
            .field("bind_addr", &self.bind_addr)
            .field("storage_dir", &self.storage_dir)
            .field("cookie_secure", &self.cookie_secure)
            .field("trust_proxy", &self.trust_proxy)
            .field("max_total_storage_bytes", &self.max_total_storage_bytes)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let req = |key: &str| -> Result<String, String> {
            let val = std::env::var(key).map_err(|_| format!("Missing required env var: {key}"))?;
            let trimmed = val.trim().to_string();
            if trimmed.is_empty() || trimmed.contains("replace_with") {
                return Err(format!("Env var {key} still contains a placeholder value"));
            }
            Ok(trimmed)
        };

        // On Render, `RENDER_EXTERNAL_URL` (e.g. `https://docstore.onrender.com`) is injected
        // automatically if `APP_BASE_URL` isn't explicitly set.
        let raw_base_url = match std::env::var("APP_BASE_URL") {
            Ok(v) if !v.trim().is_empty() && !v.contains("replace_with") => v,
            _ => std::env::var("RENDER_EXTERNAL_URL")
                .map_err(|_| "Missing required env var: APP_BASE_URL (or RENDER_EXTERNAL_URL)".to_string())?,
        };
        let app_base_url = raw_base_url.trim().trim_end_matches('/').to_string();

        // Automatically enforce `Secure` + `__Host-` cookies and HSTS whenever HTTPS is used
        let cookie_secure = app_base_url.starts_with("https://");

        // Bind address: explicit `BIND_ADDR` > Render's `0.0.0.0:$PORT` > local `127.0.0.1:3000`
        let bind_addr = match std::env::var("BIND_ADDR") {
            Ok(addr) if !addr.trim().is_empty() => addr.trim().to_string(),
            _ => match std::env::var("PORT") {
                Ok(port) if !port.trim().is_empty() => format!("0.0.0.0:{}", port.trim()),
                _ => "127.0.0.1:3000".to_string(),
            },
        };

        // Trust reverse-proxy `X-Forwarded-For` header when `TRUST_PROXY=true` or running on Render
        let is_render = std::env::var("RENDER")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let trust_proxy = match std::env::var("TRUST_PROXY") {
            Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
            Err(_) => is_render,
        };

        // Total server storage limit in MiB (defaults to 500 MiB)
        let max_storage_mb: i64 = std::env::var("MAX_TOTAL_STORAGE_MB")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(500);
        if max_storage_mb <= 0 {
            return Err("MAX_TOTAL_STORAGE_MB must be greater than 0".into());
        }
        let max_total_storage_bytes = max_storage_mb * 1024 * 1024;

        // Optional on Logto Cloud Free tier (which allows 0 custom API resources);
        // when set (e.g. self-hosted Logto or Pro), enables RFC 8707 JWT access-token RBAC.
        let logto_api_resource = std::env::var("LOGTO_API_RESOURCE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && !v.contains("replace_with"));

        Ok(Self {
            database_url: req("DATABASE_URL")?,
            logto_endpoint: req("LOGTO_ENDPOINT")?.trim_end_matches('/').to_string(),
            logto_app_id: req("LOGTO_APP_ID")?,
            logto_app_secret: req("LOGTO_APP_SECRET")?,
            logto_api_resource,
            app_base_url,
            bind_addr,
            storage_dir: PathBuf::from(req("STORAGE_DIR")?),
            cookie_secure,
            trust_proxy,
            max_total_storage_bytes,
        })
    }
}
