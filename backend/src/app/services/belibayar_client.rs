use std::{future::Future, pin::Pin, time::Duration};

use chrono::Utc;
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
    pub channel_method: String,
    pub amount: i64,
    pub customer_name: String,
    pub customer_email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_phone: Option<String>,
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

#[derive(Debug, Serialize)]
struct BeliBayarChargePayMethod<'a> {
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct BeliBayarChargeWireRequest<'a> {
    reference: &'a str,
    amount: i64,
    pay_method: BeliBayarChargePayMethod<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    static_qr: Option<bool>,
    customer_name: &'a str,
    customer_email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    customer_phone: Option<&'a str>,
    expired_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    callback_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_url: Option<&'a str>,
}

/// Maps internal/seeded channel method strings onto official BeliBayar Direct API v1 `pay_method.method` values.
pub fn normalize_belibayar_method(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "va" | "virtual_account" | "bank_transfer" | "retail" => "virtual_account".to_string(),
        "ewallet" | "e_wallet" | "e-wallet" => "ewallet".to_string(),
        "qris" => "qris".to_string(),
        "card" | "credit_card" => "card".to_string(),
        other => other.to_string(),
    }
}

fn format_direct_charge_wire_json(
    req: &CreateBeliBayarCheckoutRequest,
) -> Result<String, BeliBayarClientError> {
    let method = normalize_belibayar_method(&req.channel_method);
    let trimmed_channel = req.channel_code.trim();
    let channel = match method.as_str() {
        // Docs `/docs/qris/create`: fill `pay_method.method = "qris"`, omit `channel`.
        "qris" => None,
        "card" if trimmed_channel.is_empty() => None,
        _ => Some(trimmed_channel),
    };
    let static_qr = (method == "qris").then_some(false);
    let ttl_secs = req.expires_in_seconds.clamp(60, 90 * 24 * 60 * 60);
    let expired_time = Utc::now().timestamp() + ttl_secs;
    let redirect_url = matches!(method.as_str(), "ewallet" | "card")
        .then_some(req.redirect_url.as_deref())
        .flatten();
    let customer_name = if req.customer_name.trim().is_empty() {
        "KawalOps Customer"
    } else {
        req.customer_name.trim()
    };

    let wire = BeliBayarChargeWireRequest {
        reference: req.reference.trim(),
        amount: req.amount,
        pay_method: BeliBayarChargePayMethod {
            method: &method,
            channel,
        },
        static_qr,
        customer_name,
        customer_email: req.customer_email.trim(),
        customer_phone: req
            .customer_phone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        expired_time,
        callback_url: req
            .callback_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        redirect_url,
    };

    serde_json::to_string(&wire).map_err(|err| BeliBayarClientError::InvalidPayload(err.to_string()))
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
                    let preview = String::from_utf8_lossy(&body[..body.len().min(256)]);
                    BeliBayarClientError::InvalidPayload(format!("HTTP {status}: {err}: {preview}"))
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
            let raw_body = format_direct_charge_wire_json(&req)?;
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
                    let preview = String::from_utf8_lossy(&body[..body.len().min(256)]);
                    BeliBayarClientError::InvalidPayload(format!("HTTP {status}: {err}: {preview}"))
                })?;

            if !status.is_success() || !envelope.success {
                let gateway_code = envelope
                    .data
                    .as_ref()
                    .and_then(|d| d.get("code"))
                    .and_then(Value::as_str);
                return Err(BeliBayarClientError::GatewayRejected(format!(
                    "HTTP {status} (code={gateway_code:?}): {:?}",
                    envelope.messages
                )));
            }

            let data = envelope.data.unwrap_or_else(|| json!({}));
            let transaction_id = data
                .get("transaction_id")
                .or_else(|| data.get("trx_id"))
                .or_else(|| data.get("code"))
                .or_else(|| data.get("id"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let checkout_url = data
                .get("payment_url")
                .or_else(|| data.get("checkout_url"))
                .or_else(|| data.get("payment_link_url"))
                .or_else(|| data.get("url"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let reference = data
                .get("reference")
                .or_else(|| data.get("reference_id"))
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
    async fn http_client_signs_canonical_get_path_and_direct_charge_payloads() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "byr_secret_test_key".to_string();
        let server_secret = secret.clone();

        tokio::spawn(async move {
            for _ in 0..4 {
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
                                                {"code": "QRIS", "name": "QRIS", "method": "qris", "logo_url": "https://cdn.example/qris.png"},
                                                {"code": "BRI", "name": "VA BRI", "method": "virtual_account", "logo_url": null}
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
                                    assert_eq!(path, "/direct/v1/sandbox/payment/charge");
                                    assert_eq!(
                                        sig,
                                        sign_hmac_sha256_hex(&sec, raw_body.as_ref())
                                    );
                                    let parsed: Value = serde_json::from_slice(&raw_body).unwrap();
                                    let pay_method = parsed["pay_method"]["method"].as_str().unwrap();
                                    assert!(parsed["expired_time"].as_i64().unwrap() > 1_700_000_000);
                                    let body = match pay_method {
                                        "virtual_account" => {
                                            assert_eq!(parsed["pay_method"]["channel"], "BRI");
                                            assert!(parsed.get("redirect_url").is_none());
                                            json!({
                                                "success": true,
                                                "messages": "Transaksi berhasil dibuat",
                                                "data": {
                                                    "reference": parsed["reference"],
                                                    "transaction_id": "VAA1B2C3D4E5F6G7H8",
                                                    "payment_method": "virtual_account",
                                                    "payment_channel": "BRI",
                                                    "amount": parsed["amount"],
                                                    "va_number": "88089912345678",
                                                    "status": "pending",
                                                    "expired_at": 1767200400
                                                }
                                            })
                                        }
                                        "qris" => {
                                            assert!(parsed["pay_method"].get("channel").is_none());
                                            assert_eq!(parsed["static_qr"], false);
                                            json!({
                                                "success": true,
                                                "messages": "Transaksi berhasil dibuat",
                                                "data": {
                                                    "reference": parsed["reference"],
                                                    "transaction_id": "QRU04UIAIJCLS7K2M9",
                                                    "payment_method": "qris",
                                                    "payment_channel": "QRIS",
                                                    "amount": parsed["amount"],
                                                    "qr_content": "00020101021226610014COM.EXAMPLE",
                                                    "qr_url": "https://link.belibayar.id/v1/qris/QRU04.png",
                                                    "status": "pending",
                                                    "expired_at": 1767200400
                                                }
                                            })
                                        }
                                        "ewallet" => {
                                            assert_eq!(parsed["pay_method"]["channel"], "DANA");
                                            assert_eq!(parsed["customer_phone"], "6281234567890");
                                            assert!(parsed["redirect_url"].as_str().is_some());
                                            json!({
                                                "success": true,
                                                "messages": "Transaksi berhasil dibuat",
                                                "data": {
                                                    "reference": parsed["reference"],
                                                    "transaction_id": "EWZ9Y8X7W6V5U4T3S2",
                                                    "payment_method": "ewallet",
                                                    "payment_channel": "DANA",
                                                    "amount": parsed["amount"],
                                                    "payment_url": "https://m.dana.id/s/Z9y8X7w6v5",
                                                    "status": "pending",
                                                    "expired_at": 1767200400
                                                }
                                            })
                                        }
                                        other => panic!("unexpected pay_method: {other}"),
                                    };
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
            create_payment_path: "/payment/charge".to_string(),
            webhook_secret: "whsec_test".to_string(),
            webhook_signature_header: "X-Belibayar-Signature".to_string(),
            fee_mode: BeliBayarFeeMode::GrossUp,
            timeout_seconds: 5,
            checkout_expire_minutes: 60,
        };
        let client = BeliBayarHttpClient::new(cfg).unwrap();

        let channels = client.list_channels().await.unwrap();
        assert_eq!(channels.len(), 2);
        assert_eq!(channels[0].code, "QRIS");

        let va_checkout = client
            .create_checkout(CreateBeliBayarCheckoutRequest {
                reference: "KWL-VA-1".to_string(),
                channel_code: "BRI".to_string(),
                channel_method: "va".to_string(),
                amount: 150_000,
                customer_name: "PT Kawal".to_string(),
                customer_email: "owner@kawal.id".to_string(),
                customer_phone: None,
                description: "KawalOps Lite Monthly".to_string(),
                expires_in_seconds: 3600,
                callback_url: Some("https://api.kwo.neuracakrawira.asia/webhooks/belibayar".to_string()),
                redirect_url: Some("https://kawalops.neuracakrawira.asia/billing".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(va_checkout.transaction_id.as_deref(), Some("VAA1B2C3D4E5F6G7H8"));
        assert_eq!(va_checkout.checkout_url, None);
        assert_eq!(va_checkout.payment_instructions["va_number"], "88089912345678");

        let qris_checkout = client
            .create_checkout(CreateBeliBayarCheckoutRequest {
                reference: "KWL-QRIS-1".to_string(),
                channel_code: "QRIS".to_string(),
                channel_method: "qris".to_string(),
                amount: 151_058,
                customer_name: "PT Kawal".to_string(),
                customer_email: "owner@kawal.id".to_string(),
                customer_phone: None,
                description: "KawalOps Lite Monthly".to_string(),
                expires_in_seconds: 3600,
                callback_url: Some("https://api.kwo.neuracakrawira.asia/webhooks/belibayar".to_string()),
                redirect_url: None,
            })
            .await
            .unwrap();
        assert_eq!(qris_checkout.transaction_id.as_deref(), Some("QRU04UIAIJCLS7K2M9"));
        assert_eq!(
            qris_checkout.payment_instructions["qr_content"],
            "00020101021226610014COM.EXAMPLE"
        );

        let ewallet_checkout = client
            .create_checkout(CreateBeliBayarCheckoutRequest {
                reference: "KWL-EW-1".to_string(),
                channel_code: "DANA".to_string(),
                channel_method: "ewallet".to_string(),
                amount: 152_285,
                customer_name: "PT Kawal".to_string(),
                customer_email: "owner@kawal.id".to_string(),
                customer_phone: Some("6281234567890".to_string()),
                description: "KawalOps Lite Monthly".to_string(),
                expires_in_seconds: 3600,
                callback_url: Some("https://api.kwo.neuracakrawira.asia/webhooks/belibayar".to_string()),
                redirect_url: Some("https://kawalops.neuracakrawira.asia/billing".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(ewallet_checkout.transaction_id.as_deref(), Some("EWZ9Y8X7W6V5U4T3S2"));
        assert_eq!(
            ewallet_checkout.checkout_url.as_deref(),
            Some("https://m.dana.id/s/Z9y8X7w6v5")
        );
    }
}
