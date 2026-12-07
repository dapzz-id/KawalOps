use std::{future::Future, pin::Pin, time::Duration};

use data_encoding::HEXLOWER_PERMISSIVE;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::config::belibayar::BeliBayarConfig;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeliBayarRemoteChannel {
    pub code: String,
    pub name: String,
    pub method: String,
    #[serde(default)]
    pub logo_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateBeliBayarCheckoutRequest {
    pub reference: String,
    pub channel_code: String,
    pub amount: i64,
    pub customer_name: String,
    pub customer_email: String,
    pub description: String,
    pub expires_in_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateBeliBayarCheckoutResponse {
    pub transaction_id: Option<String>,
    pub reference: String,
    pub checkout_url: Option<String>,
    pub payment_instructions: Value,
}

#[derive(Debug, Error)]
pub enum BeliBayarClientError {
    #[error("Invalid BeliBayar URL configuration: {0}")]
    InvalidConfig(String),
    #[error("BeliBayar HTTP request failed: {0}")]
    Transport(String),
    #[error("BeliBayar API rejected request: {0}")]
    GatewayRejected(String),
    #[error("Failed to decode BeliBayar JSON response: {0}")]
    InvalidPayload(String),
}

/// Computes lowercase hex `HMAC-SHA256(canonical, secret)`.
///
/// Direct API signing contract:
/// - `GET`: `canonical` is the full path without domain (e.g. `/direct/v1/channels`)
/// - `POST`: `canonical` is the exact raw JSON body string transmitted on the wire
pub fn sign_hmac_sha256_hex(secret: &str, canonical: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(canonical);
    let digest = mac.finalize().into_bytes();
    data_encoding::HEXLOWER.encode(&digest)
}

/// Constant-time HMAC-SHA256 verifier over exact raw webhook request bytes.
pub fn verify_hmac_sha256_hex_constant_time(
    secret: &str,
    raw_body: &[u8],
    provided_header: &str,
) -> bool {
    if secret.trim().is_empty() || secret.starts_with("unconfigured_") {
        return false;
    }
    let trimmed = provided_header.trim();
    let hex_part = if let Some(rest) = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("SHA256="))
    {
        rest.trim()
    } else {
        trimmed
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(provided_bytes) = HEXLOWER_PERMISSIVE.decode(hex_part.as_bytes()) else {
        return false;
    };
    if provided_bytes.len() != 32 {
        return false;
    }
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();
    bool::from(expected.as_slice().ct_eq(provided_bytes.as_slice()))
}

pub trait BeliBayarClient: Send + Sync {
    fn list_channels(&self)
        -> BoxFuture<'_, Result<Vec<BeliBayarRemoteChannel>, BeliBayarClientError>>;

    fn create_checkout(
        &self,
        req: CreateBeliBayarCheckoutRequest,
    ) -> BoxFuture<'_, Result<CreateBeliBayarCheckoutResponse, BeliBayarClientError>>;
}

#[derive(Debug, Clone)]
pub struct BeliBayarHttpClient {
    config: BeliBayarConfig,
    http: reqwest::Client,
}

fn default_none<T>() -> Option<T> {
    None
}

#[derive(Debug, Deserialize)]
struct DirectApiEnvelope<T> {
    success: bool,
    #[serde(default, alias = "message")]
    messages: Option<Value>,
    #[serde(default = "default_none")]
    data: Option<T>,
}

#[derive(Debug, Deserialize)]
struct ChannelsData {
    #[serde(default)]
    channels: Vec<BeliBayarRemoteChannel>,
}

impl BeliBayarHttpClient {
    pub fn new(config: BeliBayarConfig) -> Result<Self, BeliBayarClientError> {
        let parsed = reqwest::Url::parse(&config.base_url)
            .map_err(|err| BeliBayarClientError::InvalidConfig(err.to_string()))?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(BeliBayarClientError::InvalidConfig(
                "BELIBAYAR_BASE_URL must use https or http".to_string(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_seconds))
            .build()
            .map_err(|err| BeliBayarClientError::InvalidConfig(err.to_string()))?;
        Ok(Self { config, http })
    }
}

impl BeliBayarClient for BeliBayarHttpClient {
    fn list_channels(
        &self,
    ) -> BoxFuture<'_, Result<Vec<BeliBayarRemoteChannel>, BeliBayarClientError>> {
        Box::pin(async move {
            let full_path = self.config.channels_full_path();
            let signature = sign_hmac_sha256_hex(&self.config.secret_key, full_path.as_bytes());
            let url = format!("{}{}", self.config.base_url, full_path);

            let resp = self
                .http
                .get(&url)
                .header("X-Api-Key", &self.config.api_key)
                .header("X-Signature", signature)
                .send()
                .await
                .map_err(|err| BeliBayarClientError::Transport(err.to_string()))?;

            let status = resp.status();
            let body = resp
                .bytes()
                .await
                .map_err(|err| BeliBayarClientError::Transport(err.to_string()))?;
            let envelope: DirectApiEnvelope<ChannelsData> = serde_json::from_slice(&body)
                .map_err(|err| {
                    BeliBayarClientError::InvalidPayload(format!("HTTP {status}: {err}"))
                })?;

            if !status.is_success() || !envelope.success {
                return Err(BeliBayarClientError::GatewayRejected(format!(
                    "HTTP {status}: {:?}",
                    envelope.messages
                )));
            }

            Ok(envelope.data.map(|d| d.channels).unwrap_or_default())
        })
    }

    fn create_checkout(
        &self,
        req: CreateBeliBayarCheckoutRequest,
    ) -> BoxFuture<'_, Result<CreateBeliBayarCheckoutResponse, BeliBayarClientError>> {
        Box::pin(async move {
            let full_path = self.config.create_payment_full_path();
            let raw_body = serde_json::to_string(&req)
                .map_err(|err| BeliBayarClientError::InvalidPayload(err.to_string()))?;
            let signature = sign_hmac_sha256_hex(&self.config.secret_key, raw_body.as_bytes());
            let url = format!("{}{}", self.config.base_url, full_path);

            let resp = self
                .http
                .post(&url)
                .header("Content-Type", "application/json")
                .header("X-Api-Key", &self.config.api_key)
                .header("X-Signature", signature)
                .body(raw_body)
                .send()
                .await
                .map_err(|err| BeliBayarClientError::Transport(err.to_string()))?;

            let status = resp.status();
            let body = resp
                .bytes()
                .await
                .map_err(|err| BeliBayarClientError::Transport(err.to_string()))?;
            let envelope: DirectApiEnvelope<Value> =
                serde_json::from_slice(&body).map_err(|err| {
                    BeliBayarClientError::InvalidPayload(format!("HTTP {status}: {err}"))
                })?;

            if !status.is_success() || !envelope.success {
                return Err(BeliBayarClientError::GatewayRejected(format!(
                    "HTTP {status}: {:?}",
                    envelope.messages
                )));
            }

            let data = envelope.data.unwrap_or_else(|| json!({}));
            let transaction_id = data
                .get("transaction_id")
                .or_else(|| data.get("id"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let checkout_url = data
                .get("checkout_url")
                .or_else(|| data.get("payment_url"))
                .or_else(|| data.get("url"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let reference = data
                .get("reference")
                .and_then(Value::as_str)
                .unwrap_or(&req.reference)
                .to_string();

            Ok(CreateBeliBayarCheckoutResponse {
                transaction_id,
                reference,
                checkout_url,
                payment_instructions: data,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::belibayar::BeliBayarFeeMode;
    use http_body_util::BodyExt;
    use hyper::{service::service_fn, Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use tokio::net::TcpListener;

    #[test]
    fn verifies_hmac_sha256_constant_time_and_rejects_tampering() {
        let secret = "whsec_belibayar_super_secret";
        let payload = br#"{"event_id":"evt_1","reference":"KWL-123","amount":151058,"status":"PAID"}"#;
        let valid_sig = sign_hmac_sha256_hex(secret, payload);
        assert!(verify_hmac_sha256_hex_constant_time(
            secret, payload, &valid_sig
        ));
        assert!(verify_hmac_sha256_hex_constant_time(
            secret,
            payload,
            &format!("sha256={}", valid_sig.to_ascii_uppercase())
        ));

        let mut tampered = payload.to_vec();
        tampered[0] = b' ';
        assert!(!verify_hmac_sha256_hex_constant_time(
            secret, &tampered, &valid_sig
        ));
        assert!(!verify_hmac_sha256_hex_constant_time(
            secret,
            payload,
            &"0".repeat(64)
        ));
        assert!(!verify_hmac_sha256_hex_constant_time(
            "unconfigured_belibayar_webhook_secret",
            payload,
            &valid_sig
        ));
    }

    #[tokio::test]
    async fn http_client_signs_canonical_get_path_and_exact_post_raw_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "byr_secret_test_key".to_string();
        let server_secret = secret.clone();

        tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let sec = server_secret.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let sec = sec.clone();
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_string();
                                let api_key = req
                                    .headers()
                                    .get("x-api-key")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let sig = req
                                    .headers()
                                    .get("x-signature")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let raw_body =
                                    req.into_body().collect().await.unwrap().to_bytes();

                                assert_eq!(api_key, "byr_test_key_123");
                                if method == hyper::Method::GET {
                                    assert_eq!(path, "/direct/v1/sandbox/channels");
                                    assert_eq!(
                                        sig,
                                        sign_hmac_sha256_hex(&sec, path.as_bytes())
                                    );
                                    let body = json!({
                                        "success": true,
                                        "messages": "OK",
                                        "data": {
                                            "channels": [
                                                {"code": "QRIS", "name": "QRIS", "method": "qris", "logo_url": "https://cdn.example/qris.png"}
                                            ]
                                        }
                                    });
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(body.to_string())
                                            .unwrap(),
                                    )
                                } else {
                                    assert_eq!(path, "/direct/v1/sandbox/transactions");
                                    assert_eq!(
                                        sig,
                                        sign_hmac_sha256_hex(&sec, raw_body.as_ref())
                                    );
                                    let body = json!({
                                        "success": true,
                                        "messages": "Created",
                                        "data": {
                                            "transaction_id": "TRX-999",
                                            "reference": "KWL-ABC",
                                            "checkout_url": "https://pay.belibayar.id/checkout/TRX-999"
                                        }
                                    });
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(body.to_string())
                                            .unwrap(),
                                    )
                                }
                            }
                        }),
                    )
                    .await;
            }
        });

        let cfg = BeliBayarConfig {
            base_url: format!("http://{addr}"),
            api_key: "byr_test_key_123".to_string(),
            secret_key: secret,
            sandbox: true,
            channels_path: "/channels".to_string(),
            create_payment_path: "/transactions".to_string(),
            webhook_secret: "whsec_test".to_string(),
            webhook_signature_header: "X-Signature".to_string(),
            fee_mode: BeliBayarFeeMode::GrossUp,
            timeout_seconds: 5,
            checkout_expire_minutes: 60,
        };
        let client = BeliBayarHttpClient::new(cfg).unwrap();

        let channels = client.list_channels().await.unwrap();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].code, "QRIS");

        let checkout = client
            .create_checkout(CreateBeliBayarCheckoutRequest {
                reference: "KWL-ABC".to_string(),
                channel_code: "QRIS".to_string(),
                amount: 151_058,
                customer_name: "PT Kawal".to_string(),
                customer_email: "owner@kawal.id".to_string(),
                description: "KawalOps Lite Monthly".to_string(),
                expires_in_seconds: 3600,
                callback_url: None,
                redirect_url: None,
            })
            .await
            .unwrap();
        assert_eq!(checkout.transaction_id.as_deref(), Some("TRX-999"));
        assert_eq!(
            checkout.checkout_url.as_deref(),
            Some("https://pay.belibayar.id/checkout/TRX-999")
        );
    }
}
