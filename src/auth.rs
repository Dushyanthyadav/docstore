use axum::{
    Json,
    extract::{FromRequestParts, Query, State},
    http::{HeaderMap, request::Parts},
    response::Redirect,
};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    config::Config,
    error::AppError,
    oidc::{constant_time_eq, generate_random_token, pkce_s256_challenge, sha256_hex},
};

const SESSION_DURATION_HOURS: i64 = 8;
const SESSION_MAX_AGE_SECS: i64 = SESSION_DURATION_HOURS * 3600;
const OIDC_STATE_DURATION_MINUTES: i64 = 10;
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Uses `__Host-` cookie prefix automatically when running over HTTPS (`cookie_secure == true`).
/// `__Host-` instructs browsers to enforce HTTPS, `Path=/`, and no `Domain` attribute,
/// blocking subdomain cookie-tossing attacks!
fn session_cookie_name(config: &Config) -> &'static str {
    if config.cookie_secure {
        "__Host-docstore_session"
    } else {
        "docstore_session"
    }
}

fn build_session_cookie(config: &Config, value: &str, clear: bool) -> Result<Cookie<'static>, AppError> {
    let name = session_cookie_name(config);
    let max_age = if clear { 0 } else { SESSION_MAX_AGE_SECS };
    let secure_attr = if config.cookie_secure { "; Secure" } else { "" };
    let raw = format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}"
    );
    Cookie::parse(raw).map_err(|e| AppError::Internal(format!("Cookie build error: {e}")))
}

/// Authenticated user context extracted automatically on protected endpoints.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub username: Option<String>,
    pub csrf_token: String,
    pub scopes: Vec<String>,
    pub session_id_hash: String,
}

impl AuthUser {
    /// Enforces Logto RBAC authorization scopes (e.g., `docs:read`, `docs:write`).
    pub fn require_scope(&self, required_scope: &str) -> Result<(), AppError> {
        if self.scopes.iter().any(|s| s == required_scope) {
            Ok(())
        } else {
            tracing::warn!(
                user_id = %self.user_id,
                required = %required_scope,
                granted = ?self.scopes,
                "RBAC authorization denied: missing required Logto scope"
            );
            Err(AppError::Forbidden(
                "Forbidden: your account lacks permission for this action",
            ))
        }
    }

    /// Enforces CSRF token protection on all state-changing (`POST`, `PUT`, `DELETE`) requests.
    /// Uses constant-time comparison to defeat timing side-channels.
    pub fn verify_csrf(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let provided = headers
            .get(CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .ok_or(AppError::Forbidden("Missing X-CSRF-Token header"))?;

        if !constant_time_eq(provided.as_bytes(), self.csrf_token.as_bytes()) {
            tracing::warn!(user_id = %self.user_id, "Rejected request with invalid CSRF token");
            return Err(AppError::Forbidden("Invalid CSRF token"));
        }
        Ok(())
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let cookie_name = session_cookie_name(&state.config);
        let session_cookie = jar
            .get(cookie_name)
            .ok_or(AppError::Unauthorized("Authentication required"))?;

        // Hash the raw cookie value before querying PostgreSQL (never store raw tokens in DB!)
        let id_hash = sha256_hex(session_cookie.value());

        let row: Option<(String, Option<String>, String, String)> = sqlx::query_as(
            r#"
            SELECT s.user_id, u.username, s.csrf_token, s.scopes
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.id_hash = $1 AND s.expires_at > NOW()
            "#,
        )
        .bind(&id_hash)
        .fetch_optional(&state.db)
        .await?;

        let (user_id, username, csrf_token, scopes_str) =
            row.ok_or(AppError::Unauthorized("Session expired or invalid"))?;

        let scopes = scopes_str
            .split_whitespace()
            .map(str::to_string)
            .collect();

        Ok(Self {
            user_id,
            username,
            csrf_token,
            scopes,
            session_id_hash: id_hash,
        })
    }
}

/// `GET /auth/login` — Initiates OIDC Authorization Code + PKCE (`S256`) sign-in flow.
pub async fn login(State(state): State<AppState>) -> Result<Redirect, AppError> {
    start_oidc_flow(&state, false).await
}

/// `GET /auth/register` — Opens Logto directly on the Create Account screen.
pub async fn register(State(state): State<AppState>) -> Result<Redirect, AppError> {
    start_oidc_flow(&state, true).await
}

async fn start_oidc_flow(state: &AppState, register: bool) -> Result<Redirect, AppError> {
    // Housekeeping: opportunistically clean up expired login states & sessions
    sqlx::query("DELETE FROM oidc_states WHERE expires_at <= NOW()")
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at <= NOW()")
        .execute(&state.db)
        .await?;

    let raw_state = generate_random_token(32);
    let state_hash = sha256_hex(&raw_state);
    let code_verifier = generate_random_token(32);
    let code_challenge = pkce_s256_challenge(&code_verifier);
    let nonce = generate_random_token(32);
    let expires_at = Utc::now() + Duration::minutes(OIDC_STATE_DURATION_MINUTES);

    sqlx::query(
        r#"
        INSERT INTO oidc_states (state_hash, code_verifier, nonce, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(&state_hash)
    .bind(&code_verifier)
    .bind(&nonce)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    let authorize_url = state.oidc.build_authorize_url(
        &state.config,
        &raw_state,
        &nonce,
        &code_challenge,
        register,
    )?;

    Ok(Redirect::to(&authorize_url))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET /auth/callback` — Consumes one-time OIDC `state`, exchanges `code` + PKCE verifier,
/// verifies `ES384` JWT signatures + `nonce` + `aud`, and issues a fresh `HttpOnly` session.
pub async fn callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<CallbackQuery>,
) -> Result<(CookieJar, Redirect), AppError> {
    if let Some(err) = query.error {
        tracing::warn!(oidc_error = %err, "Logto returned error on callback");
        return Err(AppError::BadRequest("Login was cancelled or denied".into()));
    }

    let code = query
        .code
        .ok_or_else(|| AppError::BadRequest("Missing authorization code".into()))?;
    let raw_state = query
        .state
        .ok_or_else(|| AppError::BadRequest("Missing OIDC state".into()))?;

    // Atomic `DELETE ... RETURNING`: guarantees this `state` can ONLY ever be used ONCE!
    let state_hash = sha256_hex(&raw_state);
    let stored: Option<(String, String)> = sqlx::query_as(
        r#"
        DELETE FROM oidc_states
        WHERE state_hash = $1 AND expires_at > NOW()
        RETURNING code_verifier, nonce
        "#,
    )
    .bind(&state_hash)
    .fetch_optional(&state.db)
    .await?;

    let (code_verifier, expected_nonce) = stored.ok_or_else(|| {
        AppError::BadRequest("Invalid or expired login state. Please try signing in again.".into())
    })?;

    let verified = state
        .oidc
        .exchange_code_and_verify(&state.config, &code, &code_verifier, &expected_nonce)
        .await?;

    // Upsert user by immutable Logto `sub`
    sqlx::query(
        r#"
        INSERT INTO users (id, username, last_login_at)
        VALUES ($1, $2, NOW())
        ON CONFLICT (id)
        DO UPDATE SET username = COALESCE(EXCLUDED.username, users.username),
                      last_login_at = NOW()
        "#,
    )
    .bind(&verified.subject)
    .bind(&verified.username)
    .execute(&state.db)
    .await?;

    // Session Fixation Defense: if an old cookie existed, destroy it and always issue a brand-new token.
    if let Some(old_cookie) = jar.get(session_cookie_name(&state.config)) {
        let old_hash = sha256_hex(old_cookie.value());
        sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
            .bind(&old_hash)
            .execute(&state.db)
            .await?;
    }

    let raw_session_token = generate_random_token(32);
    let session_id_hash = sha256_hex(&raw_session_token);
    let csrf_token = generate_random_token(32);
    let expires_at = Utc::now() + Duration::hours(SESSION_DURATION_HOURS);

    sqlx::query(
        r#"
        INSERT INTO sessions (id_hash, user_id, csrf_token, scopes, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(&session_id_hash)
    .bind(&verified.subject)
    .bind(&csrf_token)
    .bind(&verified.scopes)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    tracing::info!(
        user_id = %verified.subject,
        scopes = %verified.scopes,
        "User authenticated via Logto OIDC"
    );

    let cookie = build_session_cookie(&state.config, &raw_session_token, false)?;
    Ok((jar.add(cookie), Redirect::to("/")))
}

/// `POST /auth/logout` — Requires valid session + CSRF header, revokes DB session immediately,
/// clears the browser cookie, and returns Logto's OIDC end-session URL.
pub async fn logout(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<(CookieJar, Json<Value>), AppError> {
    user.verify_csrf(&headers)?;

    sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
        .bind(&user.session_id_hash)
        .execute(&state.db)
        .await?;

    let clear_cookie = build_session_cookie(&state.config, "", true)?;
    let logout_url = state.oidc.build_logout_url(&state.config)?;

    Ok((
        jar.add(clear_cookie),
        Json(json!({ "logout_url": logout_url })),
    ))
}

/// `GET /api/me` — Returns current session status, user info, granted RBAC scopes, and CSRF token.
pub async fn me(mut parts: Parts, State(state): State<AppState>) -> Json<Value> {
    match AuthUser::from_request_parts(&mut parts, &state).await {
        Ok(user) => Json(json!({
            "authenticated": true,
            "user": {
                "id": user.user_id,
                "username": user.username,
                "scopes": user.scopes,
            },
            "csrf_token": user.csrf_token,
        })),
        Err(_) => Json(json!({
            "authenticated": false
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn sample_user() -> AuthUser {
        AuthUser {
            user_id: "user_sub_123".into(),
            username: Some("alice".into()),
            csrf_token: "csrf_secret_token_abc".into(),
            scopes: vec!["docs:read".into()],
            session_id_hash: "0".repeat(64),
        }
    }

    #[test]
    fn test_rbac_scope_enforcement() {
        let user = sample_user();
        assert!(user.require_scope("docs:read").is_ok());
        assert!(user.require_scope("docs:write").is_err());
    }

    #[test]
    fn test_csrf_header_verification() {
        let user = sample_user();

        // 1. Missing header -> rejected
        let empty_headers = HeaderMap::new();
        assert!(user.verify_csrf(&empty_headers).is_err());

        // 2. Forged token -> rejected
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(CSRF_HEADER_NAME, HeaderValue::from_static("wrong_token"));
        assert!(user.verify_csrf(&bad_headers).is_err());

        // 3. Matching token -> allowed
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            CSRF_HEADER_NAME,
            HeaderValue::from_static("csrf_secret_token_abc"),
        );
        assert!(user.verify_csrf(&ok_headers).is_ok());
    }
}
