use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::any;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use n8n_webhook_proxy::{
    AppState, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_UPSTREAM_TIMEOUT_SECS, ProxyConfig, build_router, parse_allowed_prefixes,
};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

type HmacSha256 = Hmac<Sha256>;

fn sign_hmac_sha256(body: &[u8], secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn make_config(origin_url: &str) -> ProxyConfig {
    ProxyConfig {
        n8n_origin_url: origin_url.to_owned(),
        allowed_path_prefixes: parse_allowed_prefixes(None),
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        proxy_auth_token: None,
        webhook_hmac_secret: None,
        origin_shared_secret: None,
        upstream_timeout_secs: DEFAULT_UPSTREAM_TIMEOUT_SECS,
        max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
    }
}

async fn read_json_body(body: Body) -> Value {
    let bytes = body.collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[derive(Default)]
struct CapturedUpstream {
    method: String,
    path_and_query: String,
    proxy_secret: Option<String>,
    forwarded_host: Option<String>,
    forwarded_proto: Option<String>,
    host: Option<String>,
    body: Vec<u8>,
}

async fn spawn_mock_upstream(
    status: StatusCode,
    response_json: Value,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Option<CapturedUpstream>>>,
) {
    let call_count = Arc::new(AtomicUsize::new(0));
    let captured = Arc::new(Mutex::new(None));

    let count_clone = Arc::clone(&call_count);
    let captured_clone = Arc::clone(&captured);

    let app = Router::new().fallback(any(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Body| {
            let count = Arc::clone(&count_clone);
            let cap = Arc::clone(&captured_clone);
            let resp_val = response_json.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                let body_bytes = body.collect().await.unwrap().to_bytes().to_vec();
                let record = CapturedUpstream {
                    method: method.to_string(),
                    path_and_query: uri
                        .path_and_query()
                        .map(|pq| pq.as_str().to_owned())
                        .unwrap_or_else(|| uri.path().to_owned()),
                    proxy_secret: headers
                        .get("x-n8n-proxy-secret")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    forwarded_host: headers
                        .get("x-forwarded-host")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    forwarded_proto: headers
                        .get("x-forwarded-proto")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    host: headers
                        .get(http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    body: body_bytes,
                };
                *cap.lock().await = Some(record);

                (status, axum::Json(resp_val)).into_response()
            }
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), call_count, captured)
}

#[tokio::test(flavor = "current_thread")]
async fn responds_to_healthz_without_calling_upstream() {
    let (origin, call_count, _) = spawn_mock_upstream(StatusCode::OK, json!({})).await;
    let state = Arc::new(AppState::new(make_config(&origin)).unwrap());
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let json = read_json_body(response.into_body()).await;
    assert_eq!(json["ok"], true);
    assert_eq!(json["service"], "n8n-webhook-proxy");
    assert!(json["requestId"].as_str().is_some());
    assert_eq!(call_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn blocks_non_webhook_paths_and_traversal_attempts() {
    let (origin, call_count, _) = spawn_mock_upstream(StatusCode::OK, json!({})).await;
    let state = Arc::new(AppState::new(make_config(&origin)).unwrap());
    let app = build_router(state);

    let blocked_paths = [
        "/",
        "/rest/login",
        "/api/v1/workflows",
        "/webhook/../rest/workflows",
        "/webhook/%2e%2e/rest/workflows",
    ];

    for path in blocked_paths {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "path: {path}");
    }

    assert_eq!(call_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn forwards_allowed_webhook_preserves_query_strips_spoof_and_injects_secret() {
    let (origin, call_count, captured) =
        spawn_mock_upstream(StatusCode::ACCEPTED, json!({ "received": true })).await;

    let mut cfg = make_config(&origin);
    cfg.origin_shared_secret = Some("trusted-origin-secret".to_owned());
    let state = Arc::new(AppState::new(cfg).unwrap());
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/order-created?source=stripe")
                .header("host", "edge.example.com")
                .header("x-forwarded-proto", "https")
                .header("content-type", "application/json")
                .header("x-n8n-proxy-secret", "attacker-spoofed-value")
                .body(Body::from(r#"{"event":"checkout.completed"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(call_count.load(Ordering::SeqCst), 1);
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response.headers().get("x-proxy-request-id").is_some());
    assert_eq!(
        read_json_body(response.into_body()).await,
        json!({ "received": true })
    );

    let cap = captured.lock().await.take().unwrap();
    assert_eq!(cap.method, "POST");
    assert_eq!(cap.path_and_query, "/webhook/order-created?source=stripe");
    assert_eq!(cap.proxy_secret.as_deref(), Some("trusted-origin-secret"));
    assert_eq!(cap.forwarded_host.as_deref(), Some("edge.example.com"));
    assert_eq!(cap.forwarded_proto.as_deref(), Some("https"));
    let expected_host = origin.trim_start_matches("http://");
    assert_eq!(cap.host.as_deref(), Some(expected_host));
    assert_eq!(cap.body, br#"{"event":"checkout.completed"}"#);
}

#[tokio::test(flavor = "current_thread")]
async fn enforces_proxy_auth_token_when_configured() {
    let (origin, call_count, _) =
        spawn_mock_upstream(StatusCode::OK, json!({ "ok": true })).await;

    let mut cfg = make_config(&origin);
    cfg.proxy_auth_token = Some("super-secret-token".to_owned());
    let state = Arc::new(AppState::new(cfg).unwrap());
    let app = build_router(state);

    // Missing token
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call_count.load(Ordering::SeqCst), 0);

    // Valid Bearer token
    let bearer_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/test")
                .header("authorization", "Bearer super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer_res.status(), StatusCode::OK);

    // Valid X-Webhook-Secret header
    let header_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/test")
                .header("x-webhook-secret", "super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(header_res.status(), StatusCode::OK);
    assert_eq!(call_count.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn verifies_hmac_signatures_and_rejects_oversized_payloads() {
    let (origin, call_count, _) =
        spawn_mock_upstream(StatusCode::OK, json!({ "verified": true })).await;

    let secret = "hmac-signing-key";
    let mut cfg = make_config(&origin);
    cfg.webhook_hmac_secret = Some(secret.to_owned());
    cfg.max_body_bytes = 64;
    let state = Arc::new(AppState::new(cfg).unwrap());
    let app = build_router(state);

    let payload = br#"{"id":123}"#;
    let valid_sig = sign_hmac_sha256(payload, secret);

    // Invalid signature
    let bad_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook-test/gh")
                .header("x-hub-signature-256", format!("sha256={}", "0".repeat(64)))
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call_count.load(Ordering::SeqCst), 0);

    // Oversized payload
    let large_payload = vec![b'x'; 128];
    let large_sig = sign_hmac_sha256(&large_payload, secret);
    let too_large_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook-test/gh")
                .header("x-hub-signature-256", large_sig)
                .body(Body::from(large_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_large_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(call_count.load(Ordering::SeqCst), 0);

    // Valid signature & size
    let ok_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook-test/gh")
                .header("x-hub-signature-256", valid_sig)
                .body(Body::from(payload.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);
    assert_eq!(call_count.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn returns_502_json_when_upstream_is_unreachable() {
    // Bind and drop an ephemeral port so connections refuse immediately.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    let state = Arc::new(AppState::new(make_config(&format!("http://127.0.0.1:{closed_port}"))).unwrap());
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/down")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let json = read_json_body(response.into_body()).await;
    assert_eq!(json["error"], "Upstream n8n webhook unreachable");
    assert!(json["requestId"].as_str().is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn rejects_oversized_streaming_payload_without_hmac() {
    let (origin, call_count, _) = spawn_mock_upstream(StatusCode::OK, json!({ "ok": true })).await;

    let mut cfg = make_config(&origin);
    cfg.max_body_bytes = 32;
    let state = Arc::new(AppState::new(cfg).unwrap());
    let app = build_router(state);

    let payload = "a".repeat(64);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/stream-limit")
                .header("content-length", payload.len().to_string())
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(call_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn returns_503_when_concurrency_limit_is_saturated_while_healthz_stays_ok() {
    let (origin, _, _) = spawn_mock_upstream(StatusCode::OK, json!({ "ok": true })).await;

    let mut cfg = make_config(&origin);
    cfg.max_concurrent_requests = 1;
    let state = Arc::new(AppState::new(cfg).unwrap());
    let held_permit = Arc::clone(&state.concurrency_limiter)
        .try_acquire_owned()
        .unwrap();
    let app = build_router(state);

    let overloaded = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhook/busy")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);

    // /healthz must remain responsive even when proxy slots are full.
    let health = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    drop(held_permit);
}
