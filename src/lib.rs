pub mod auth;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

use crate::auth::{
    extract_auth_token, parse_content_length, read_bounded_body, verify_hmac_sha256,
    verify_shared_secret,
};

pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576; // 1 MiB
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 32;
const DEFAULT_ALLOWED_PREFIXES: &[&str] = &["/webhook/", "/webhook-test/", "/webhook-waiting/"];

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
];

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub n8n_origin_url: String,
    pub allowed_path_prefixes: Vec<String>,
    pub max_body_bytes: usize,
    pub proxy_auth_token: Option<String>,
    pub webhook_hmac_secret: Option<String>,
    pub origin_shared_secret: Option<String>,
    pub upstream_timeout_secs: u64,
    pub max_concurrent_requests: usize,
}

impl ProxyConfig {
    pub fn from_env() -> Self {
        let n8n_origin_url = std::env::var("N8N_ORIGIN_URL").unwrap_or_default();
        let allowed_raw = std::env::var("ALLOWED_PATH_PREFIXES").ok();
        let max_body_raw = std::env::var("MAX_BODY_BYTES").ok();
        let upstream_timeout_secs = std::env::var("UPSTREAM_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT_SECS);
        let max_concurrent_requests = std::env::var("MAX_CONCURRENT_REQUESTS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS);

        Self {
            n8n_origin_url,
            allowed_path_prefixes: parse_allowed_prefixes(allowed_raw.as_deref()),
            max_body_bytes: parse_max_body_bytes(max_body_raw.as_deref()),
            proxy_auth_token: non_empty_env("PROXY_AUTH_TOKEN"),
            webhook_hmac_secret: non_empty_env("WEBHOOK_HMAC_SECRET"),
            origin_shared_secret: non_empty_env("ORIGIN_SHARED_SECRET"),
            upstream_timeout_secs,
            max_concurrent_requests,
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[derive(Clone)]
pub struct AppState {
    pub config: ProxyConfig,
    pub client: reqwest::Client,
    pub concurrency_limiter: Arc<Semaphore>,
}

impl AppState {
    pub fn new(config: ProxyConfig) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(30))
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(config.upstream_timeout_secs))
            .build()?;
        let concurrency_limiter = Arc::new(Semaphore::new(config.max_concurrent_requests.max(1)));
        Ok(Self {
            config,
            client,
            concurrency_limiter,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(proxy_handler).with_state(state)
}

pub fn parse_allowed_prefixes(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_ALLOWED_PREFIXES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    };

    raw.split(',')
        .map(str::trim)
        .filter(|prefix| prefix.starts_with('/'))
        .map(str::to_owned)
        .collect()
}

pub fn parse_max_body_bytes(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_BODY_BYTES)
}

pub fn is_allowed_path(pathname: &str, prefixes: &[String]) -> bool {
    // Reject directory traversal segments (including encoded dots) before checking prefixes.
    for segment in pathname.split('/') {
        let lower = segment.to_ascii_lowercase();
        if segment == ".."
            || segment == "."
            || lower == "%2e"
            || lower == "%2e%2e"
            || lower == ".%2e"
            || lower == "%2e."
        {
            return false;
        }
    }
    prefixes.iter().any(|prefix| pathname.starts_with(prefix))
}

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    let payload = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP_HEADERS.contains(&name)
}

fn build_upstream_headers(
    incoming_headers: &HeaderMap,
    incoming_uri: &Uri,
    origin_url: &Url,
    origin_shared_secret: Option<&str>,
    rebuffered_body: bool,
) -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();

    for (key, value) in incoming_headers {
        let lower = key.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower) || lower == "x-n8n-proxy-secret" {
            continue;
        }
        if rebuffered_body && lower == "content-length" {
            continue;
        }
        if let (Ok(req_name), Ok(req_val)) = (
            reqwest::header::HeaderName::from_bytes(key.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            headers.append(req_name, req_val);
        }
    }

    if let Some(host_val) = incoming_headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| incoming_uri.authority().map(|a| a.as_str()))
        && let Ok(hv) = reqwest::header::HeaderValue::from_str(host_val)
    {
        headers.insert(reqwest::header::HeaderName::from_static("x-forwarded-host"), hv);
    }

    let proto = incoming_headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .or_else(|| incoming_uri.scheme_str())
        .unwrap_or("https");
    if let Ok(pv) = reqwest::header::HeaderValue::from_str(proto) {
        headers.insert(
            reqwest::header::HeaderName::from_static("x-forwarded-proto"),
            pv,
        );
    }

    if let Some(origin_host) = origin_host_header(origin_url)
        && let Ok(hv) = reqwest::header::HeaderValue::from_str(&origin_host)
    {
        headers.insert(reqwest::header::HOST, hv);
    }

    if let Some(secret) = origin_shared_secret.filter(|s| !s.is_empty())
        && let Ok(sv) = reqwest::header::HeaderValue::from_str(secret)
    {
        headers.insert(
            reqwest::header::HeaderName::from_static("x-n8n-proxy-secret"),
            sv,
        );
    }

    headers
}

fn origin_host_header(origin_url: &Url) -> Option<String> {
    let host = origin_url.host_str()?;
    match origin_url.port() {
        Some(port) => Some(format!("{host}:{port}")),
        None => Some(host.to_owned()),
    }
}

fn build_upstream_url(origin_url: &Url, incoming_uri: &Uri) -> Result<Url, url::ParseError> {
    let mut url = origin_url.clone();
    let base_path = origin_url.path().trim_end_matches('/');
    let req_path = incoming_uri.path();
    let combined_path = if base_path.is_empty() || base_path == "/" {
        req_path.to_owned()
    } else {
        format!("{base_path}{req_path}")
    };
    url.set_path(&combined_path);
    url.set_query(incoming_uri.query());
    Ok(url)
}

async fn proxy_handler(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response<Body> {
    let request_id = Uuid::new_v4().to_string();
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;
    let path = uri.path();

    if path == "/healthz" {
        return json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "service": "n8n-webhook-proxy",
                "requestId": request_id,
            }),
        );
    }

    if !is_allowed_path(path, &state.config.allowed_path_prefixes) {
        println!(
            "{}",
            json!({
                "level": "info",
                "event": "path_rejected",
                "requestId": request_id,
                "method": method.as_str(),
                "path": path,
            })
        );
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "Not found", "requestId": request_id }),
        );
    }

    let Ok(_permit) = Arc::clone(&state.concurrency_limiter).try_acquire_owned() else {
        println!(
            "{}",
            json!({
                "level": "warn",
                "event": "proxy_overloaded",
                "requestId": request_id,
                "path": path,
            })
        );
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "Proxy concurrency limit reached", "requestId": request_id }),
        );
    };

    let origin_url = match Url::parse(&state.config.n8n_origin_url) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
        Ok(_) => {
            eprintln!(
                "{}",
                json!({
                    "level": "error",
                    "event": "invalid_origin_config",
                    "requestId": request_id,
                    "error": "Unsupported origin protocol",
                })
            );
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "Upstream origin is misconfigured", "requestId": request_id }),
            );
        }
        Err(err) => {
            eprintln!(
                "{}",
                json!({
                    "level": "error",
                    "event": "invalid_origin_config",
                    "requestId": request_id,
                    "error": err.to_string(),
                })
            );
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "Upstream origin is misconfigured", "requestId": request_id }),
            );
        }
    };

    // 1. Optional shared-token authentication (Authorization: Bearer or X-Webhook-Secret)
    if let Some(expected_token) = state.config.proxy_auth_token.as_deref() {
        let valid = extract_auth_token(&headers)
            .is_some_and(|provided| verify_shared_secret(&provided, expected_token));
        if !valid {
            println!(
                "{}",
                json!({
                    "level": "warn",
                    "event": "auth_token_rejected",
                    "requestId": request_id,
                    "path": path,
                })
            );
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "Unauthorized", "requestId": request_id }),
            );
        }
    }

    let max_body_bytes = state.config.max_body_bytes;
    let is_bodyless_method = method == Method::GET || method == Method::HEAD;
    let mut rebuffered_body = false;

    // 2. Optional HMAC-SHA256 webhook signature verification (requires bounded body read)
    let upstream_body: Option<reqwest::Body> =
        if let Some(hmac_secret) = state.config.webhook_hmac_secret.as_deref() {
            let sig_header = headers
                .get("x-hub-signature-256")
                .or_else(|| headers.get("x-signature-256"))
                .and_then(|v| v.to_str().ok());

            let Some(signature) = sig_header else {
                println!(
                    "{}",
                    json!({
                        "level": "warn",
                        "event": "hmac_missing",
                        "requestId": request_id,
                        "path": path,
                    })
                );
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "Missing webhook signature", "requestId": request_id }),
                );
            };

            let body_bytes = match read_bounded_body(&headers, body, max_body_bytes).await {
                Ok(b) => b,
                Err(err) => {
                    println!(
                        "{}",
                        json!({
                            "level": "warn",
                            "event": "payload_too_large",
                            "requestId": request_id,
                            "path": path,
                        })
                    );
                    let status = StatusCode::from_u16(err.status_code())
                        .unwrap_or(StatusCode::PAYLOAD_TOO_LARGE);
                    return json_response(
                        status,
                        json!({ "error": err.message(), "requestId": request_id }),
                    );
                }
            };

            if !verify_hmac_sha256(&body_bytes, signature, hmac_secret) {
                println!(
                    "{}",
                    json!({
                        "level": "warn",
                        "event": "hmac_invalid",
                        "requestId": request_id,
                        "path": path,
                    })
                );
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "Invalid webhook signature", "requestId": request_id }),
                );
            }

            rebuffered_body = true;
            if is_bodyless_method {
                None
            } else {
                Some(reqwest::Body::from(body_bytes))
            }
        } else {
            if let Some(declared) = parse_content_length(&headers)
                && declared > max_body_bytes
            {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    json!({
                        "error": format!("Payload exceeds maximum allowed size of {max_body_bytes} bytes"),
                        "requestId": request_id,
                    }),
                );
            }

            if is_bodyless_method {
                None
            } else {
                // Zero-buffering streaming with on-the-fly byte ceiling protection for chunked requests.
                let seen = Arc::new(AtomicUsize::new(0));
                let stream = body.into_data_stream().map(move |chunk_res| {
                    let seen = Arc::clone(&seen);
                    match chunk_res {
                        Ok(chunk) => {
                            let new_total = seen.fetch_add(chunk.len(), Ordering::Relaxed) + chunk.len();
                            if new_total > max_body_bytes {
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!(
                                        "Payload exceeds maximum allowed size of {max_body_bytes} bytes"
                                    ),
                                ))
                            } else {
                                Ok(chunk)
                            }
                        }
                        Err(err) => Err(std::io::Error::other(err.to_string())),
                    }
                });
                Some(reqwest::Body::wrap_stream(stream))
            }
        };

    let upstream_url = match build_upstream_url(&origin_url, &uri) {
        Ok(u) => u,
        Err(err) => {
            eprintln!(
                "{}",
                json!({
                    "level": "error",
                    "event": "invalid_origin_config",
                    "requestId": request_id,
                    "error": err.to_string(),
                })
            );
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "Upstream origin is misconfigured", "requestId": request_id }),
            );
        }
    };

    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                json!({ "error": "Unsupported HTTP method", "requestId": request_id }),
            );
        }
    };

    let upstream_headers = build_upstream_headers(
        &headers,
        &uri,
        &origin_url,
        state.config.origin_shared_secret.as_deref(),
        rebuffered_body,
    );

    let mut req_builder = state
        .client
        .request(req_method, upstream_url)
        .headers(upstream_headers);
    if let Some(body) = upstream_body {
        req_builder = req_builder.body(body);
    }

    match req_builder.send().await {
        Ok(upstream_resp) => {
            let status_u16 = upstream_resp.status().as_u16();
            println!(
                "{}",
                json!({
                    "level": "info",
                    "event": "webhook_forwarded",
                    "requestId": request_id,
                    "method": method.as_str(),
                    "path": path,
                    "upstreamStatus": status_u16,
                })
            );

            let mut builder = Response::builder().status(
                StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            if let Some(resp_headers) = builder.headers_mut() {
                for (key, value) in upstream_resp.headers() {
                    let lower = key.as_str().to_ascii_lowercase();
                    if is_hop_by_hop(&lower) {
                        continue;
                    }
                    if let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(key.as_str().as_bytes()),
                        HeaderValue::from_bytes(value.as_bytes()),
                    ) {
                        resp_headers.append(name, val);
                    }
                }
                if let Ok(req_id_val) = HeaderValue::from_str(&request_id) {
                    resp_headers.insert(HeaderName::from_static("x-proxy-request-id"), req_id_val);
                }
            }

            builder
                .body(Body::from_stream(upstream_resp.bytes_stream()))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(err) => {
            eprintln!(
                "{}",
                json!({
                    "level": "error",
                    "event": "upstream_fetch_failed",
                    "requestId": request_id,
                    "path": path,
                    "error": err.to_string(),
                })
            );
            json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "error": "Upstream n8n webhook unreachable", "requestId": request_id }),
            )
        }
    }
}
