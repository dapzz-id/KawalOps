use std::{
    collections::BTreeMap,
    env,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::RwLock;
use uuid::Uuid;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FcmPushMessage {
    pub device_token: String,
    pub platform: String,
    pub title: String,
    pub body: String,
    pub severity: String,
    pub job_type: String,
    pub collapse_key: String,
    pub asset_id: Option<Uuid>,
    pub finding_id: Option<Uuid>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FcmDeliveryError {
    #[error("Device token is unregistered or invalid")]
    UnregisteredToken,
    #[error("FCM configuration incomplete: {0}")]
    NotConfigured(String),
    #[error("FCM transient transport error: {0}")]
    Transient(String),
}

pub trait FcmClient: Send + Sync {
    fn send_push(&self, message: &FcmPushMessage) -> BoxFuture<'_, Result<(), FcmDeliveryError>>;
}

#[derive(Debug, Clone, Deserialize)]
struct ServiceAccountJson {
    client_email: String,
    private_key: String,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Debug, Serialize)]
struct GoogleOAuthClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    exp: usize,
    iat: usize,
}

#[derive(Debug, Deserialize)]
struct GoogleTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

#[derive(Debug, Clone)]
struct CachedBearerToken {
    token: String,
    expires_at: Instant,
}

/// Production FCM HTTP v1 client supporting Service Account JSON OAuth2 exchange (`jsonwebtoken` RS256)
/// or explicit static bearer/staging URL configuration without adding external Google SDK crates.
pub struct FcmHttpV1Client {
    project_id: String,
    api_base_url: String,
    static_access_token: Option<String>,
    service_account: Option<ServiceAccountJson>,
    token_cache: RwLock<Option<CachedBearerToken>>,
    http: reqwest::Client,
}

impl FcmHttpV1Client {
    pub fn from_env() -> Result<Option<Self>, FcmDeliveryError> {
        let project_id = env::var("FCM_PROJECT_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let service_account = match env::var("FCM_SERVICE_ACCOUNT_JSON_FILE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            Some(path) => {
                let raw = std::fs::read_to_string(&path)
                    .map_err(|err| FcmDeliveryError::NotConfigured(err.to_string()))?;
                let parsed: ServiceAccountJson = serde_json::from_str(&raw)
                    .map_err(|err| FcmDeliveryError::NotConfigured(err.to_string()))?;
                Some(parsed)
            }
            None => None,
        };

        let resolved_project_id = project_id.or_else(|| {
            service_account
                .as_ref()
                .and_then(|sa| sa.project_id.clone())
        });

        let Some(project_id) = resolved_project_id else {
            return Ok(None);
        };

        let api_base_url = env::var("FCM_API_BASE_URL")
            .unwrap_or_else(|_| "https://fcm.googleapis.com".to_string())
            .trim_end_matches('/')
            .to_string();

        let static_access_token = env::var("FCM_ACCESS_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| FcmDeliveryError::Transient(err.to_string()))?;

        Ok(Some(Self {
            project_id,
            api_base_url,
            static_access_token,
            service_account,
            token_cache: RwLock::new(None),
            http,
        }))
    }

    pub fn with_config(
        project_id: impl Into<String>,
        api_base_url: impl Into<String>,
        static_access_token: impl Into<String>,
    ) -> Result<Self, FcmDeliveryError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| FcmDeliveryError::Transient(err.to_string()))?;
        Ok(Self {
            project_id: project_id.into(),
            api_base_url: api_base_url.into().trim_end_matches('/').to_string(),
            static_access_token: Some(static_access_token.into()),
            service_account: None,
            token_cache: RwLock::new(None),
            http,
        })
    }

    async fn bearer_token(&self) -> Result<String, FcmDeliveryError> {
        if let Some(ref token) = self.static_access_token {
            return Ok(token.clone());
        }

        if let Some(cached) = self.token_cache.read().await.as_ref() {
            if cached.expires_at > Instant::now() + Duration::from_secs(60) {
                return Ok(cached.token.clone());
            }
        }

        let sa = self.service_account.as_ref().ok_or_else(|| {
            FcmDeliveryError::NotConfigured(
                "Set FCM_SERVICE_ACCOUNT_JSON_FILE or FCM_ACCESS_TOKEN".into(),
            )
        })?;

        let now = chrono::Utc::now().timestamp() as usize;
        let token_uri = sa
            .token_uri
            .as_deref()
            .unwrap_or("https://oauth2.googleapis.com/token");
        let claims = GoogleOAuthClaims {
            iss: &sa.client_email,
            scope: "https://www.googleapis.com/auth/firebase.messaging",
            aud: token_uri,
            iat: now,
            exp: now + 3600,
        };
        let der = extract_rsa_pkcs1_der_from_pem(&sa.private_key)?;
        let key = EncodingKey::from_rsa_der(&der);
        let jwt = encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|err| FcmDeliveryError::NotConfigured(err.to_string()))?;

        let resp = self
            .http
            .post(token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", &jwt),
            ])
            .send()
            .await
            .map_err(|err| FcmDeliveryError::Transient(err.to_string()))?;

        if !resp.status().is_success() {
            return Err(FcmDeliveryError::Transient(format!(
                "Google OAuth token exchange HTTP {}",
                resp.status()
            )));
        }

        let token_resp: GoogleTokenResponse = resp
            .json()
            .await
            .map_err(|err| FcmDeliveryError::Transient(err.to_string()))?;
        let ttl = token_resp.expires_in.clamp(120, 3600);
        let access_token = token_resp.access_token;

        *self.token_cache.write().await = Some(CachedBearerToken {
            token: access_token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });

        Ok(access_token)
    }
}

impl FcmClient for FcmHttpV1Client {
    fn send_push(&self, message: &FcmPushMessage) -> BoxFuture<'_, Result<(), FcmDeliveryError>> {
        let message = message.clone();
        Box::pin(async move {
            let bearer = self.bearer_token().await?;
            let url = format!(
                "{}/v1/projects/{}/messages:send",
                self.api_base_url, self.project_id
            );

            let android_priority = if matches!(message.severity.as_str(), "critical" | "high") {
                "high"
            } else {
                "normal"
            };

            let mut data = BTreeMap::new();
            data.insert("job_type", message.job_type.clone());
            data.insert("severity", message.severity.clone());
            if let Some(asset_id) = message.asset_id {
                data.insert("asset_id", asset_id.to_string());
            }
            if let Some(finding_id) = message.finding_id {
                data.insert("finding_id", finding_id.to_string());
            }

            let payload = json!({
                "message": {
                    "token": message.device_token,
                    "notification": {
                        "title": message.title,
                        "body": message.body,
                    },
                    "data": data,
                    "android": {
                        "priority": android_priority,
                        "collapse_key": message.collapse_key,
                        "notification": {
                            "channel_id": format!("kawalops_{}", message.severity),
                            "tag": message.collapse_key,
                        }
                    }
                }
            });

            let resp = self
                .http
                .post(&url)
                .bearer_auth(bearer)
                .json(&payload)
                .send()
                .await
                .map_err(|err| FcmDeliveryError::Transient(err.to_string()))?;

            let status = resp.status();
            if status.is_success() {
                return Ok(());
            }

            let body: Value = resp.json().await.unwrap_or(Value::Null);
            let error_code = body
                .pointer("/error/details/0/errorCode")
                .or_else(|| body.pointer("/error/status"))
                .and_then(Value::as_str)
                .unwrap_or("");

            if status.as_u16() == 404
                || status.as_u16() == 410
                || matches!(error_code, "UNREGISTERED" | "INVALID_ARGUMENT" | "NOT_FOUND")
            {
                return Err(FcmDeliveryError::UnregisteredToken);
            }

            Err(FcmDeliveryError::Transient(format!(
                "FCM HTTP {status}: {error_code}"
            )))
        })
    }
}

/// In-memory mock FCM client for local/CI verification without Firebase credentials.
#[derive(Clone, Default)]
pub struct MockFcmClient {
    pub sent: Arc<Mutex<Vec<FcmPushMessage>>>,
    pub invalid_tokens: Arc<Mutex<Vec<String>>>,
}

impl MockFcmClient {
    pub fn with_invalid_token(token: impl Into<String>) -> Self {
        Self {
            sent: Arc::new(Mutex::new(Vec::new())),
            invalid_tokens: Arc::new(Mutex::new(vec![token.into()])),
        }
    }
}

impl FcmClient for MockFcmClient {
    fn send_push(&self, message: &FcmPushMessage) -> BoxFuture<'_, Result<(), FcmDeliveryError>> {
        let msg = message.clone();
        let sent = self.sent.clone();
        let invalid = self.invalid_tokens.clone();
        Box::pin(async move {
            if invalid.lock().unwrap().iter().any(|t| t == &msg.device_token) {
                return Err(FcmDeliveryError::UnregisteredToken);
            }
            sent.lock().unwrap().push(msg);
            Ok(())
        })
    }
}

fn extract_rsa_pkcs1_der_from_pem(pem_str: &str) -> Result<Vec<u8>, FcmDeliveryError> {
    let trimmed = pem_str.trim();
    let is_pkcs8 = trimmed.contains("-----BEGIN PRIVATE KEY-----");
    let is_pkcs1 = trimmed.contains("-----BEGIN RSA PRIVATE KEY-----");
    if !is_pkcs8 && !is_pkcs1 {
        return Err(FcmDeliveryError::NotConfigured(
            "Service account private_key must be RSA PKCS#1 or PKCS#8 PEM".into(),
        ));
    }

    let b64: String = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    let der = STANDARD
        .decode(b64)
        .map_err(|err| FcmDeliveryError::NotConfigured(format!("Invalid PEM base64: {err}")))?;

    if is_pkcs1 {
        return Ok(der);
    }

    // Unwrap PKCS#8 PrivateKeyInfo: SEQUENCE { version INTEGER, algId SEQUENCE, privateKey OCTET STRING }
    let (_, outer_body) = read_der_tlv(&der, 0x30)?;
    let (rest, _version) = read_der_tlv(outer_body, 0x02)?;
    let (rest, _alg_id) = read_der_tlv(rest, 0x30)?;
    let (_, pkcs1_bytes) = read_der_tlv(rest, 0x04)?;
    Ok(pkcs1_bytes.to_vec())
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), FcmDeliveryError> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(FcmDeliveryError::NotConfigured(
            "Malformed PKCS#8 DER RSA private key".into(),
        ));
    }
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let len_octets = (first_len & 0x7f) as usize;
        if len_octets == 0 || len_octets > 4 || input.len() < 2 + len_octets {
            return Err(FcmDeliveryError::NotConfigured(
                "Malformed DER length in PKCS#8 key".into(),
            ));
        }
        let mut val = 0usize;
        for &b in &input[2..2 + len_octets] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + len_octets)
    };

    let end = header_len
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| FcmDeliveryError::NotConfigured("Truncated DER element".into()))?;
    Ok((&input[end..], &input[header_len..end]))
}
