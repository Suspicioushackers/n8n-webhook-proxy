use axum::body::Body;
use axum::http::HeaderMap;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, PartialEq, Eq)]
pub enum BoundedBodyError {
    PayloadTooLarge { max_bytes: usize },
    ReadFailed(String),
}

impl BoundedBodyError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::PayloadTooLarge { .. } => 413,
            Self::ReadFailed(_) => 400,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::PayloadTooLarge { max_bytes } => {
                format!("Payload exceeds maximum allowed size of {max_bytes} bytes")
            }
            Self::ReadFailed(err) => format!("Failed to read request body: {err}"),
        }
    }
}

/// Extracts a bearer token from `Authorization` or a custom `X-Webhook-Secret` header.
pub fn extract_auth_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_val) = headers.get(http::header::AUTHORIZATION)
        && let Ok(raw) = auth_val.to_str()
    {
        let trimmed = raw.trim();
        if trimmed.len() > 7 && trimmed[..6].eq_ignore_ascii_case("bearer") {
            let rest = &trimmed[6..];
            if rest.starts_with(char::is_whitespace) {
                let token = rest.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }

    if let Some(secret_val) = headers.get("x-webhook-secret")
        && let Ok(raw) = secret_val.to_str()
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    None
}

/// Constant-time comparison by hashing both inputs to fixed 256-bit SHA-256 digests first.
pub fn verify_shared_secret(provided: &str, expected: &str) -> bool {
    let provided_digest = Sha256::digest(provided.as_bytes());
    let expected_digest = Sha256::digest(expected.as_bytes());
    provided_digest.ct_eq(&expected_digest).into()
}

/// Decodes a 64-character hex SHA-256 signature (optionally prefixed with `sha256=`).
pub fn parse_sha256_signature(header_value: &str) -> Option<[u8; 32]> {
    let trimmed = header_value.trim();
    let hex_part = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("sha256=") {
        &trimmed[7..]
    } else {
        trimmed
    };

    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).ok()?;
    Some(out)
}

/// Verifies an HMAC-SHA256 signature against raw body bytes using constant-time comparison.
pub fn verify_hmac_sha256(body: &[u8], signature_header: &str, secret: &str) -> bool {
    let Some(provided_bytes) = parse_sha256_signature(signature_header) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected_mac = mac.finalize().into_bytes();
    expected_mac.as_slice().ct_eq(&provided_bytes).into()
}

/// Parses an optional `Content-Length` header if it contains a valid non-negative integer.
pub fn parse_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

/// Reads an incoming request body while enforcing a strict byte ceiling to protect 512 MB RAM.
pub async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    max_bytes: usize,
) -> Result<Bytes, BoundedBodyError> {
    if let Some(declared) = parse_content_length(headers)
        && declared > max_bytes
    {
        return Err(BoundedBodyError::PayloadTooLarge { max_bytes });
    }

    let mut stream = body.into_data_stream();
    let initial_cap = parse_content_length(headers).unwrap_or(0).min(max_bytes).min(65_536);
    let mut buf = BytesMut::with_capacity(initial_cap);

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| BoundedBodyError::ReadFailed(err.to_string()))?;
        if chunk.is_empty() {
            continue;
        }
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedBodyError::PayloadTooLarge { max_bytes });
        }
        buf.put(chunk);
    }

    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extracts_bearer_and_header_tokens() {
        let mut h1 = HeaderMap::new();
        h1.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("  bearer   my-token-123  "),
        );
        assert_eq!(extract_auth_token(&h1).as_deref(), Some("my-token-123"));

        let mut h2 = HeaderMap::new();
        h2.insert("x-webhook-secret", HeaderValue::from_static(" header-sec "));
        assert_eq!(extract_auth_token(&h2).as_deref(), Some("header-sec"));

        let h3 = HeaderMap::new();
        assert_eq!(extract_auth_token(&h3), None);
    }

    #[test]
    fn verifies_shared_secrets_constant_time() {
        assert!(verify_shared_secret("super-secret", "super-secret"));
        assert!(!verify_shared_secret("super-secret", "wrong-secret"));
        assert!(!verify_shared_secret("", "super-secret"));
    }

    #[test]
    fn verifies_hmac_signatures() {
        let secret = "hmac-signing-key";
        let payload = br#"{"id":123}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

        assert!(verify_hmac_sha256(payload, &sig, secret));
        assert!(verify_hmac_sha256(payload, sig.trim_start_matches("sha256="), secret));
        assert!(!verify_hmac_sha256(payload, &format!("sha256={}", "0".repeat(64)), secret));
        assert!(!verify_hmac_sha256(payload, "not-hex", secret));
    }
}
