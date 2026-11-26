use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTS_PER_WINDOW: u32 = 90;
const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Clone)]
pub struct RateLimiter {
    trust_proxy: bool,
    buckets: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}

impl RateLimiter {
    pub fn new(trust_proxy: bool) -> Self {
        Self {
            trust_proxy,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Extracts client IP safely:
/// - Locally (`trust_proxy == false`): ignores `X-Forwarded-For` completely so attackers cannot spoof IPs!
/// - Behind Render/Caddy (`trust_proxy == true`): uses `True-Client-IP` or the RIGHTMOST valid IP
///   appended by the trusted edge proxy in `X-Forwarded-For` (never the spoofable leftmost entry!).
fn extract_client_ip(req: &Request, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(ip) = parse_proxy_ip(req.headers()) {
            return ip;
        }
    }

    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

fn parse_proxy_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(raw) = headers.get("true-client-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }

    // SECURITY: Always take `.rsplit(',').next()` (the rightmost IP added by Render's proxy),
    // NEVER `.split(',').next()` (which an attacker can forge via a custom `X-Forwarded-For` header!).
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(rightmost) = xff.rsplit(',').next() {
            if let Ok(ip) = rightmost.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }

    None
}

pub async fn enforce_rate_limit(
    State(limiter): State<RateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    let ip = extract_client_ip(&req, limiter.trust_proxy);

    let allowed = {
        let mut map = limiter.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        // Memory-safety bound: prune expired entries if map grows large
        if map.len() >= MAX_TRACKED_IPS {
            map.retain(|_, (started, _)| now.duration_since(*started) < WINDOW);
        }

        let entry = map.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 < MAX_REQUESTS_PER_WINDOW {
            entry.1 += 1;
            true
        } else {
            false
        }
    };

    if !allowed {
        tracing::warn!(%ip, "Rate limit exceeded");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many requests. Please slow down." })),
        )
            .into_response();
    }

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_xff_rightmost_ip_defeats_header_spoofing() {
        let mut headers = HeaderMap::new();
        // Attacker sends fake `1.1.1.1`, Render's proxy appends real client IP `203.0.113.42`
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.42"),
        );
        let parsed = parse_proxy_ip(&headers).unwrap();
        assert_eq!(parsed, "203.0.113.42".parse::<IpAddr>().unwrap());
    }
}
