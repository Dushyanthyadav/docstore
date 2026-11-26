use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use url::Url;

use crate::{config::Config, error::AppError};

/// Minimum cooldown between JWKS network refreshes when an unknown `kid` arrives.
/// SECURITY: Prevents an attacker from spamming fake JWTs with random `kid` headers
/// to trigger a flood of outbound requests against Logto!
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
/// Normal cache TTL for Logto's public JWKS keys.
const JWKS_TTL: Duration = Duration::from_secs(3600);

pub struct VerifiedLogin {
    pub subject: String,
    pub username: Option<String>,
    pub scopes: String,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    id_token: Option<String>,
    #[serde(default)]
    access_token: String,
}

#[derive(Deserialize)]
struct IdTokenClaims {
    sub: String,
    nonce: Option<String>,
    username: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct AccessTokenClaims {
    sub: String,
    #[serde(default)]
    scope: String,
}

struct CachedJwks {
    fetched_at: Instant,
    jwks: JwkSet,
}

pub struct OidcClient {
    http: reqwest::Client,
    issuer: String,
    authorize_endpoint: String,
    token_endpoint: String,
    end_session_endpoint: String,
    jwks_uri: String,
    jwks_cache: RwLock<Option<CachedJwks>>,
}

impl OidcClient {
    pub fn new(config: &Config) -> Result<Self, String> {
        // SECURITY: Disable automatic HTTP redirects on server-to-server OAuth calls (SSRF defense)
        // and enforce strict request/connect timeouts.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

        let base = &config.logto_endpoint;
        Ok(Self {
            http,
            issuer: format!("{base}/oidc"),
            authorize_endpoint: format!("{base}/oidc/auth"),
            token_endpoint: format!("{base}/oidc/token"),
            end_session_endpoint: format!("{base}/oidc/session/end"),
            jwks_uri: format!("{base}/oidc/jwks"),
            jwks_cache: RwLock::new(None),
        })
    }

    /// Builds the Logto `/oidc/auth` redirect URL with PKCE (`S256`), `state`, `nonce`,
    /// and RFC 8707 `resource` indicator so Logto issues a scoped JWT access token.
    pub fn build_authorize_url(
        &self,
        config: &Config,
        state: &str,
        nonce: &str,
        code_challenge: &str,
        register: bool,
    ) -> Result<String, AppError> {
        let mut url = Url::parse(&self.authorize_endpoint)
            .map_err(|e| AppError::Internal(format!("Invalid authorize URL: {e}")))?;

        let redirect_uri = format!("{}/auth/callback", config.app_base_url);
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("client_id", &config.logto_app_id);
            qp.append_pair("redirect_uri", &redirect_uri);
            qp.append_pair("response_type", "code");
            if let Some(resource) = &config.logto_api_resource {
                qp.append_pair("scope", "openid profile docs:read docs:write");
                qp.append_pair("resource", resource);
            } else {
                // Logto Cloud Free tier mode: pure OIDC authentication without custom API resources
                qp.append_pair("scope", "openid profile");
            }
            qp.append_pair("code_challenge", code_challenge);
            qp.append_pair("code_challenge_method", "S256");
            qp.append_pair("state", state);
            qp.append_pair("nonce", nonce);
            if register {
                qp.append_pair("prompt", "login");
                qp.append_pair("first_screen", "register");
            }
        }

        Ok(url.into())
    }

    /// Builds Logto's OIDC end-session URL so logging out clears Logto's SSO session too.
    pub fn build_logout_url(&self, config: &Config) -> Result<String, AppError> {
        let mut url = Url::parse(&self.end_session_endpoint)
            .map_err(|e| AppError::Internal(format!("Invalid end_session URL: {e}")))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("client_id", &config.logto_app_id);
            qp.append_pair("post_logout_redirect_uri", &config.app_base_url);
        }
        Ok(url.into())
    }

    /// Exchanges the one-time authorization `code` + PKCE `code_verifier` at Logto's token
    /// endpoint and cryptographically verifies BOTH the `id_token` (Authentication) and
    /// the `access_token` (RBAC Authorization).
    pub async fn exchange_code_and_verify(
        &self,
        config: &Config,
        code: &str,
        code_verifier: &str,
        expected_nonce: &str,
    ) -> Result<VerifiedLogin, AppError> {
        let redirect_uri = format!("{}/auth/callback", config.app_base_url);

        let mut form_params = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", code_verifier),
        ];
        if let Some(resource) = &config.logto_api_resource {
            form_params.push(("resource", resource.as_str()));
        }

        let resp = self
            .http
            .post(&self.token_endpoint)
            .basic_auth(&config.logto_app_id, Some(&config.logto_app_secret))
            .form(&form_params)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Token request to Logto failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(%status, %body, "Logto rejected authorization code exchange");
            return Err(AppError::Unauthorized("Authentication failed"));
        }

        let tokens: TokenEndpointResponse = resp
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("Invalid token JSON from Logto: {e}")))?;

        let raw_id_token = tokens
            .id_token
            .ok_or_else(|| AppError::Internal("Logto response missing id_token".into()))?;

        // 1. Verify ID Token (proves WHO logged in, intended for `logto_app_id`, matching `nonce`)
        let id_claims: IdTokenClaims = self
            .verify_jwt(&raw_id_token, &config.logto_app_id)
            .await?;

        let token_nonce = id_claims
            .nonce
            .as_deref()
            .ok_or(AppError::Unauthorized("ID token missing nonce"))?;
        if !constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(AppError::Unauthorized("ID token nonce mismatch"));
        }

        // 2. If `LOGTO_API_RESOURCE` is configured (self-hosted Logto / Pro), verify the
        //    scoped JWT Access Token; otherwise (Logto Cloud Free tier), grant standard user scopes.
        let scopes = if let Some(resource) = &config.logto_api_resource {
            let access_claims: AccessTokenClaims =
                self.verify_jwt(&tokens.access_token, resource).await?;

            if !constant_time_eq(access_claims.sub.as_bytes(), id_claims.sub.as_bytes()) {
                return Err(AppError::Unauthorized(
                    "Subject mismatch between ID token and access token",
                ));
            }
            access_claims.scope
        } else {
            "docs:read docs:write".to_string()
        };

        Ok(VerifiedLogin {
            subject: id_claims.sub,
            username: id_claims.username.or(id_claims.name),
            scopes,
        })
    }

    async fn verify_jwt<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> Result<T, AppError> {
        let header = decode_header(token)
            .map_err(|_| AppError::Unauthorized("Malformed JWT header"))?;

        // SECURITY: Strictly pin to ES384 (ECDSA P-384).
        // Never pass `header.alg` blindly into `Validation::new`, which enables algorithm-confusion attacks!
        if header.alg != Algorithm::ES384 {
            tracing::warn!(alg = ?header.alg, "Rejected JWT with unexpected algorithm");
            return Err(AppError::Unauthorized("Unsupported token signing algorithm"));
        }

        let kid = header
            .kid
            .ok_or(AppError::Unauthorized("JWT header missing kid"))?;

        let decoding_key = self.decoding_key_for_kid(&kid).await?;

        let mut validation = Validation::new(Algorithm::ES384);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[expected_audience]);
        validation.validate_exp = true;

        let token_data = decode::<T>(token, &decoding_key, &validation).map_err(|e| {
            tracing::warn!(error = %e, "JWT signature/claims verification failed");
            AppError::Unauthorized("Invalid or expired token")
        })?;

        Ok(token_data.claims)
    }

    async fn decoding_key_for_kid(&self, kid: &str) -> Result<DecodingKey, AppError> {
        // Fast path: check cached JWKS if still within TTL
        let needs_refresh = {
            let guard = self.jwks_cache.read().await;
            match &*guard {
                Some(cached) if cached.fetched_at.elapsed() < JWKS_TTL => {
                    if let Some(jwk) = cached.jwks.find(kid) {
                        return DecodingKey::from_jwk(jwk).map_err(|e| {
                            AppError::Internal(format!("Invalid JWK in cache: {e}"))
                        });
                    }
                    // `kid` not found — only refresh if cooldown has elapsed (anti-DoS)
                    cached.fetched_at.elapsed() >= JWKS_REFRESH_COOLDOWN
                }
                _ => true,
            }
        };

        if needs_refresh {
            let fresh_jwks: JwkSet = self
                .http
                .get(&self.jwks_uri)
                .send()
                .await
                .map_err(|e| AppError::Internal(format!("Failed to fetch Logto JWKS: {e}")))?
                .error_for_status()
                .map_err(|e| AppError::Internal(format!("Logto JWKS returned error: {e}")))?
                .json()
                .await
                .map_err(|e| AppError::Internal(format!("Invalid JWKS JSON: {e}")))?;

            let mut write_guard = self.jwks_cache.write().await;
            *write_guard = Some(CachedJwks {
                fetched_at: Instant::now(),
                jwks: fresh_jwks,
            });
        }

        let guard = self.jwks_cache.read().await;
        let cached = guard
            .as_ref()
            .ok_or_else(|| AppError::Internal("JWKS cache unexpectedly empty".into()))?;
        let jwk = cached
            .jwks
            .find(kid)
            .ok_or(AppError::Unauthorized("Unknown signing key ID"))?;

        DecodingKey::from_jwk(jwk)
            .map_err(|e| AppError::Internal(format!("Failed to construct DecodingKey: {e}")))
    }
}

/// Generates cryptographically secure URL-safe random tokens using the OS CSPRNG (`OsRng`).
pub fn generate_random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes RFC 7636 PKCE `S256` code challenge: `BASE64URL-NO-PAD(SHA256(verifier))`.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Computes lowercase hex SHA-256 digest (used to store hashed session IDs & OIDC states).
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Constant-time byte comparison so attackers cannot measure response-time nanoseconds
/// to guess CSRF tokens or nonces byte-by-byte.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc7636_pkce_s256_vector() {
        // Official test vector from RFC 7636 Appendix B!
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected_challenge);
    }

    #[test]
    fn test_constant_time_eq_safety() {
        assert!(constant_time_eq(b"secret_csrf_123", b"secret_csrf_123"));
        assert!(!constant_time_eq(b"secret_csrf_123", b"secret_csrf_124"));
        assert!(!constant_time_eq(b"short", b"longer_token"));
    }

    #[test]
    fn test_random_tokens_are_unique_and_high_entropy() {
        let t1 = generate_random_token(32);
        let t2 = generate_random_token(32);
        assert_ne!(t1, t2);
        assert_eq!(t1.len(), 43); // 32 bytes in Base64URL without padding = 43 chars
    }
}
