use axum::{
    extract::{Request, State},
    http::{HeaderValue, header},
    middleware::Next,
    response::Response,
};

use crate::AppState;

/// Middleware that attaches strict defense-in-depth HTTP security headers to every response.
pub async fn apply_security_headers(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();

    // Only set default CSP if an endpoint (such as file download) hasn't already set `sandbox`.
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            )
        });

    // Enforce HSTS automatically in HTTPS deployments (Render / custom TLS domain)
    // to block SSL-stripping / protocol-downgrade attacks.
    if state.config.cookie_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }

    // Prevent browsers from MIME-sniffing responses into executable HTML/JS.
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    // Block framing / clickjacking attacks.
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));

    // Do not leak full URLs in Referer headers.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    // Disable browser hardware APIs our app never needs.
    headers.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );

    res
}
