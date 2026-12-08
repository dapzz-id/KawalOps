use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

pub const MAX_MOBILE_UPLOAD_BYTES: u64 = 157_286_400; // 150 MiB

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

use crate::{
    app::http::requests::presign_request::{R2DownloadPresignRequest, R2UploadPresignRequest},
    config::storage_r2::StorageR2Config,
};

/// Allowed MIME types for Direct Presigned URL uploads to the private Cloudflare R2 bucket.
pub const ALLOWED_UPLOAD_CONTENT_TYPES: &[&str] = &[
    "application/vnd.android.package-archive", // .apk mobile scan binary
    "application/octet-stream",                // .ipa / signed agent release artifacts
    "application/json",                        // OpenAPI / Postman JSON schema
    "application/yaml",                        // OpenAPI YAML schema
    "application/x-yaml",                      // OpenAPI YAML schema
    "application/pdf",                         // Compliance PDF reports
    "image/png",                               // Tenant organization branding logo
    "image/jpeg",
    "image/webp",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum R2PresignError {
    #[error("Invalid Cloudflare R2 endpoint URL: {0}")]
    InvalidEndpoint(String),

    #[error("Invalid R2 bucket configuration: {0}")]
    InvalidBucket(String),

    #[error("Presigned URL TTL `{0}s` is out of bounds (must be 300..=900 seconds / 5-15 minutes)")]
    TtlOutOfBounds(u64),

    #[error("Upload size `{size}` bytes is invalid (must be 1..={max_bytes} bytes)")]
    ContentLengthOutOfBounds { size: u64, max_bytes: u64 },

    #[error("Disallowed upload content-type `{0}`")]
    UnsupportedContentType(String),

    #[error("Invalid or unsafe tenant-isolated object key: {0}")]
    UnsafeObjectKey(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignedUrlOutput {
    pub url: String,
    pub method: &'static str,
    pub object_key: String,
    pub expires_in_seconds: u64,
    pub required_headers: Vec<(String, String)>,
}

/// Service generating short-lived S3-compatible Direct Presigned URLs for Cloudflare R2
/// so zero user uploads or PDF/backup binaries ever touch the 40 GB NVMe VPS disk.
#[derive(Debug, Clone)]
pub struct R2PresignService {
    config: StorageR2Config,
    bucket: Bucket,
    credentials: Credentials,
}

impl R2PresignService {
    pub fn new(config: StorageR2Config) -> Result<Self, R2PresignError> {
        let endpoint = Url::parse(&config.endpoint_url)
            .map_err(|err| R2PresignError::InvalidEndpoint(err.to_string()))?;

        let bucket = Bucket::new(
            endpoint,
            UrlStyle::Path,
            config.bucket_name.clone(),
            config.region.clone(),
        )
        .map_err(|err| R2PresignError::InvalidBucket(format!("{err:?}")))?;

        let credentials = Credentials::new(
            config.access_key_id.clone(),
            config.secret_access_key.clone(),
        );

        Ok(Self {
            config,
            bucket,
            credentials,
        })
    }

    /// Generates a `PUT` Direct Presigned URL restricted to 5-15 minutes, strict `tenant_id/`
    /// prefix isolation, validated `Content-Length`, and allowlisted `Content-Type`.
    pub fn presign_upload(
        &self,
        req: &R2UploadPresignRequest,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(req.ttl_seconds)?;

        if req.content_length == 0 || req.content_length > self.config.max_upload_bytes {
            return Err(R2PresignError::ContentLengthOutOfBounds {
                size: req.content_length,
                max_bytes: self.config.max_upload_bytes,
            });
        }

        let normalized_ct = req.content_type.trim().to_ascii_lowercase();
        if !ALLOWED_UPLOAD_CONTENT_TYPES.contains(&normalized_ct.as_str()) {
            return Err(R2PresignError::UnsupportedContentType(req.content_type.clone()));
        }

        let object_key = Self::build_tenant_object_key(req.tenant_id, &req.category, &req.file_name)?;

        let mut action = self.bucket.put_object(Some(&self.credentials), &object_key);
        let content_len_str = req.content_length.to_string();
        action
            .headers_mut()
            .insert("content-type", normalized_ct.clone());
        action
            .headers_mut()
            .insert("content-length", content_len_str.clone());

        let signed_url = action.sign(Duration::from_secs(ttl));

        Ok(PresignedUrlOutput {
            url: signed_url.into(),
            method: "PUT",
            object_key,
            expires_in_seconds: ttl,
            required_headers: vec![
                ("content-type".to_string(), normalized_ct),
                ("content-length".to_string(), content_len_str),
            ],
        })
    }

    /// Generates a `GET` Direct Presigned URL (5-15 minutes) verifying that `object_key`
    /// belongs strictly to `<tenant_id>/...` without path traversal.
    pub fn presign_download(
        &self,
        req: &R2DownloadPresignRequest,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(req.ttl_seconds)?;
        Self::verify_existing_tenant_key(req.tenant_id, &req.object_key)?;

        let action = self
            .bucket
            .get_object(Some(&self.credentials), &req.object_key);
        let signed_url = action.sign(Duration::from_secs(ttl));

        Ok(PresignedUrlOutput {
            url: signed_url.into(),
            method: "GET",
            object_key: req.object_key.clone(),
            expires_in_seconds: ttl,
            required_headers: Vec::new(),
        })
    }

    /// Generates a `GET` Direct Presigned URL (5-15 minutes) for signed `kawalops-agent`
    /// release artifacts under `agent-releases/<version>/...` in the private R2 bucket.
    pub fn presign_agent_release_download(
        &self,
        release_key: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(ttl_seconds)?;
        Self::verify_agent_release_key(release_key)?;

        let action = self.bucket.get_object(Some(&self.credentials), release_key);
        let signed_url = action.sign(Duration::from_secs(ttl));

        Ok(PresignedUrlOutput {
            url: signed_url.into(),
            method: "GET",
            object_key: release_key.to_string(),
            expires_in_seconds: ttl,
            required_headers: Vec::new(),
        })
    }

    /// Issues a strict short-lived `PUT` Direct Presigned URL under
    /// `<tenant_id>/mobile-scans/<scan_id>/<uuid>.<apk|ipa>` for zero-VPS-disk binary uploads.
    pub fn presign_mobile_scan_upload(
        &self,
        tenant_id: Uuid,
        scan_id: Uuid,
        platform: &str,
        file_name: &str,
        content_type: &str,
        content_length: u64,
        ttl_seconds: Option<u64>,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(ttl_seconds)?;
        Self::validate_clean_segment(file_name, "file_name")?;

        let lower_name = file_name.trim().to_ascii_lowercase();
        let expected_ext = match platform {
            "android" if lower_name.ends_with(".apk") => "apk",
            "ios" if lower_name.ends_with(".ipa") => "ipa",
            _ => {
                return Err(R2PresignError::UnsafeObjectKey(
                    "mobile file extension must match platform (`.apk` for android, `.ipa` for ios)"
                        .to_string(),
                ));
            }
        };

        let normalized_ct = content_type.trim().to_ascii_lowercase();
        let allowed_ct = match platform {
            "android" => {
                matches!(
                    normalized_ct.as_str(),
                    "application/vnd.android.package-archive" | "application/octet-stream"
                )
            }
            "ios" => normalized_ct == "application/octet-stream",
            _ => false,
        };
        if !allowed_ct {
            return Err(R2PresignError::UnsupportedContentType(
                content_type.to_string(),
            ));
        }

        if content_length == 0 || content_length > MAX_MOBILE_UPLOAD_BYTES {
            return Err(R2PresignError::ContentLengthOutOfBounds {
                size: content_length,
                max_bytes: MAX_MOBILE_UPLOAD_BYTES,
            });
        }

        let artifact_id = Uuid::new_v4();
        let object_key = format!("{tenant_id}/mobile-scans/{scan_id}/{artifact_id}.{expected_ext}");
        let mut action = self.bucket.put_object(Some(&self.credentials), &object_key);
        let content_len_str = content_length.to_string();
        action
            .headers_mut()
            .insert("content-type", normalized_ct.clone());
        action
            .headers_mut()
            .insert("content-length", content_len_str.clone());

        let signed_url = action.sign(Duration::from_secs(ttl));

        Ok(PresignedUrlOutput {
            url: signed_url.into(),
            method: "PUT",
            object_key,
            expires_in_seconds: ttl,
            required_headers: vec![
                ("content-type".to_string(), normalized_ct),
                ("content-length".to_string(), content_len_str),
            ],
        })
    }

    pub fn presign_head(
        &self,
        tenant_id: Uuid,
        object_key: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<String, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(ttl_seconds)?;
        Self::verify_existing_tenant_key(tenant_id, object_key)?;
        let action = self.bucket.head_object(Some(&self.credentials), object_key);
        Ok(action.sign(Duration::from_secs(ttl)).into())
    }

    /// Generates a `PUT` Direct Presigned URL for an already validated tenant-scoped key
    /// (used by server-side workers uploading Compliance PDFs to `<tenant_id>/reports/`).
    pub fn presign_put_object(
        &self,
        tenant_id: Uuid,
        object_key: &str,
        content_type: &str,
        content_length: u64,
        ttl_seconds: Option<u64>,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(ttl_seconds)?;
        Self::verify_existing_tenant_key(tenant_id, object_key)?;

        if content_length == 0 || content_length > self.config.max_upload_bytes {
            return Err(R2PresignError::ContentLengthOutOfBounds {
                size: content_length,
                max_bytes: self.config.max_upload_bytes,
            });
        }

        let normalized_ct = content_type.trim().to_ascii_lowercase();
        if !ALLOWED_UPLOAD_CONTENT_TYPES.contains(&normalized_ct.as_str()) {
            return Err(R2PresignError::UnsupportedContentType(
                content_type.to_string(),
            ));
        }

        let mut action = self.bucket.put_object(Some(&self.credentials), object_key);
        let content_len_str = content_length.to_string();
        action
            .headers_mut()
            .insert("content-type", normalized_ct.clone());
        action
            .headers_mut()
            .insert("content-length", content_len_str.clone());

        let signed_url = action.sign(Duration::from_secs(ttl));

        Ok(PresignedUrlOutput {
            url: signed_url.into(),
            method: "PUT",
            object_key: object_key.to_string(),
            expires_in_seconds: ttl,
            required_headers: vec![
                ("content-type".to_string(), normalized_ct),
                ("content-length".to_string(), content_len_str),
            ],
        })
    }

    /// Generates a strict 5-15 minute `GET` Direct Presigned URL scoped exclusively to `<tenant_id>/reports/`.
    pub fn presign_report_download(
        &self,
        tenant_id: Uuid,
        object_key: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<PresignedUrlOutput, R2PresignError> {
        Self::verify_existing_tenant_key(tenant_id, object_key)?;
        if !object_key.starts_with(&format!("{tenant_id}/reports/")) {
            return Err(R2PresignError::UnsafeObjectKey(
                "report key must reside strictly under `<tenant_id>/reports/`".to_string(),
            ));
        }
        self.presign_download(&R2DownloadPresignRequest {
            tenant_id,
            object_key: object_key.to_string(),
            ttl_seconds,
        })
    }

    pub fn presign_delete(
        &self,
        tenant_id: Uuid,
        object_key: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<String, R2PresignError> {
        let ttl = self.resolve_and_validate_ttl(ttl_seconds)?;
        Self::verify_existing_tenant_key(tenant_id, object_key)?;
        let action = self.bucket.delete_object(Some(&self.credentials), object_key);
        Ok(action.sign(Duration::from_secs(ttl)).into())
    }

    fn resolve_and_validate_ttl(&self, override_ttl: Option<u64>) -> Result<u64, R2PresignError> {
        let ttl = override_ttl.unwrap_or(self.config.presign_ttl_seconds);
        if !(StorageR2Config::MIN_PRESIGN_TTL_SECONDS..=StorageR2Config::MAX_PRESIGN_TTL_SECONDS)
            .contains(&ttl)
        {
            return Err(R2PresignError::TtlOutOfBounds(ttl));
        }
        Ok(ttl)
    }

    fn build_tenant_object_key(
        tenant_id: Uuid,
        category: &str,
        file_name: &str,
    ) -> Result<String, R2PresignError> {
        Self::validate_clean_segment(category, "category")?;
        Self::validate_clean_segment(file_name, "file_name")?;
        Ok(format!("{tenant_id}/{category}/{file_name}"))
    }

    fn validate_clean_segment(segment: &str, label: &str) -> Result<(), R2PresignError> {
        let trimmed = segment.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
        {
            return Err(R2PresignError::UnsafeObjectKey(format!(
                "invalid `{label}` segment"
            )));
        }
        Ok(())
    }

    pub fn verify_existing_tenant_key(tenant_id: Uuid, key: &str) -> Result<(), R2PresignError> {
        let expected_prefix = format!("{tenant_id}/");
        if !key.starts_with(&expected_prefix)
            || key.len() <= expected_prefix.len()
            || key.contains("..")
            || key.contains('\\')
            || key.contains("//")
            || key.contains('\0')
        {
            return Err(R2PresignError::UnsafeObjectKey(
                "object key must reside strictly under `<tenant_id>/` without traversal".to_string(),
            ));
        }
        Ok(())
    }

    fn verify_agent_release_key(key: &str) -> Result<(), R2PresignError> {
        if !key.starts_with("agent-releases/")
            || key.contains("..")
            || key.contains('\\')
            || key.contains("//")
            || key.contains('\0')
        {
            return Err(R2PresignError::UnsafeObjectKey(
                "agent release key must reside strictly under `agent-releases/`".to_string(),
            ));
        }

        let file_name = key.rsplit('/').next().unwrap_or("");
        if !matches!(
            file_name,
            "kawalops-agent"
                | "kawalops-agent.sha256"
                | "kawalops-agent.sig"
                | "install-kawalops-agent.sh"
        ) {
            return Err(R2PresignError::UnsafeObjectKey(
                "disallowed agent release artifact filename".to_string(),
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct R2ObjectMeta {
    pub exists: bool,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
}

/// Abstract Cloudflare R2 object lifecycle client for `HEAD`, streaming bounded `GET`,
/// and mandatory post-scan `DELETE` auto-purge without touching Control Plane VPS disk.
pub trait R2ObjectClient: Send + Sync {
    fn put_object_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn head_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<R2ObjectMeta, String>>;

    fn download_bounded_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;

    fn delete_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Production S3-signed HTTP R2 object client powered by `R2PresignService` & streaming `reqwest`.
#[derive(Clone)]
pub struct HttpR2ObjectClient {
    presign: Arc<R2PresignService>,
    http: reqwest::Client,
}

impl HttpR2ObjectClient {
    pub fn new(presign: Arc<R2PresignService>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { presign, http }
    }
}

impl R2ObjectClient for HttpR2ObjectClient {
    fn put_object_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let len = u64::try_from(bytes.len()).map_err(|_| "payload length overflow".to_string())?;
            let presigned = self
                .presign
                .presign_put_object(tenant_id, object_key, content_type, len, Some(300))
                .map_err(|e| e.to_string())?;
            let mut req = self.http.put(presigned.url);
            for (header, val) in presigned.required_headers {
                req = req.header(header, val);
            }
            let resp = req
                .body(bytes)
                .send()
                .await
                .map_err(|e| format!("R2 PUT failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("R2 PUT returned HTTP {}", resp.status()));
            }
            Ok(())
        })
    }

    fn head_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<R2ObjectMeta, String>> {
        Box::pin(async move {
            let signed_url = self
                .presign
                .presign_head(tenant_id, object_key, Some(300))
                .map_err(|e| e.to_string())?;
            let resp = self
                .http
                .head(signed_url)
                .send()
                .await
                .map_err(|e| format!("R2 HEAD failed: {e}"))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(R2ObjectMeta {
                    exists: false,
                    content_length: None,
                    content_type: None,
                });
            }
            if !resp.status().is_success() {
                return Err(format!("R2 HEAD returned HTTP {}", resp.status()));
            }
            let content_length = resp.content_length();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            Ok(R2ObjectMeta {
                exists: true,
                content_length,
                content_type,
            })
        })
    }

    fn download_bounded_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let signed = self
                .presign
                .presign_download(&R2DownloadPresignRequest {
                    tenant_id,
                    object_key: object_key.to_string(),
                    ttl_seconds: Some(300),
                })
                .map_err(|e| e.to_string())?;

            let mut resp = self
                .http
                .get(signed.url)
                .send()
                .await
                .map_err(|e| format!("R2 GET failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("R2 GET returned HTTP {}", resp.status()));
            }
            if let Some(len) = resp.content_length() {
                if len as usize > max_bytes {
                    return Err(format!(
                        "R2 object size {len} exceeds bounded scan limit {max_bytes}"
                    ));
                }
            }

            let mut out = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(format!(
                        "R2 stream exceeded bounded scan limit {max_bytes} bytes"
                    ));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        })
    }

    fn delete_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let signed_url = self
                .presign
                .presign_delete(tenant_id, object_key, Some(300))
                .map_err(|e| e.to_string())?;
            let resp = self
                .http
                .delete(signed_url)
                .send()
                .await
                .map_err(|e| format!("R2 DELETE failed: {e}"))?;
            if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
                Ok(())
            } else {
                Err(format!("R2 DELETE returned HTTP {}", resp.status()))
            }
        })
    }
}

/// Deterministic in-memory R2 object mock for unit and PG16 integration tests
/// (tracks `HEAD`, bounded `GET`, and `DeleteObject` auto-purge verification).
#[derive(Debug, Default, Clone)]
pub struct MockR2ObjectClient {
    objects: Arc<RwLock<HashMap<String, (Vec<u8>, String)>>>,
    deleted_keys: Arc<RwLock<Vec<String>>>,
    fail_delete: Arc<RwLock<bool>>,
    fail_put: Arc<RwLock<bool>>,
}

impl MockR2ObjectClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put_object(&self, key: &str, bytes: Vec<u8>, content_type: &str) {
        self.objects
            .write()
            .expect("lock")
            .insert(key.to_string(), (bytes, content_type.to_string()));
    }

    pub fn get_bytes(&self, key: &str) -> Option<Vec<u8>> {
        self.objects
            .read()
            .expect("lock")
            .get(key)
            .map(|(b, _)| b.clone())
    }

    pub fn contains(&self, key: &str) -> bool {
        self.objects.read().expect("lock").contains_key(key)
    }

    pub fn deleted_keys(&self) -> Vec<String> {
        self.deleted_keys.read().expect("lock").clone()
    }

    pub fn set_fail_delete(&self, fail: bool) {
        *self.fail_delete.write().expect("lock") = fail;
    }

    pub fn set_fail_put(&self, fail: bool) {
        *self.fail_put.write().expect("lock") = fail;
    }
}

impl R2ObjectClient for MockR2ObjectClient {
    fn put_object_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            R2PresignService::verify_existing_tenant_key(tenant_id, object_key)
                .map_err(|e| e.to_string())?;
            if bytes.is_empty() {
                return Err("cannot upload empty object to R2".to_string());
            }
            if *self.fail_put.read().expect("lock") {
                return Err("mock R2 PutObject simulated transient failure".to_string());
            }
            self.objects.write().expect("lock").insert(
                object_key.to_string(),
                (bytes, content_type.trim().to_ascii_lowercase()),
            );
            Ok(())
        })
    }

    fn head_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<R2ObjectMeta, String>> {
        Box::pin(async move {
            R2PresignService::verify_existing_tenant_key(tenant_id, object_key)
                .map_err(|e| e.to_string())?;
            let store = self.objects.read().expect("lock");
            Ok(match store.get(object_key) {
                Some((bytes, ct)) => R2ObjectMeta {
                    exists: true,
                    content_length: Some(bytes.len() as u64),
                    content_type: Some(ct.clone()),
                },
                None => R2ObjectMeta {
                    exists: false,
                    content_length: None,
                    content_type: None,
                },
            })
        })
    }

    fn download_bounded_bytes<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            R2PresignService::verify_existing_tenant_key(tenant_id, object_key)
                .map_err(|e| e.to_string())?;
            let store = self.objects.read().expect("lock");
            let Some((bytes, _)) = store.get(object_key) else {
                return Err(format!("mock R2 object not found: `{object_key}`"));
            };
            if bytes.len() > max_bytes {
                return Err(format!(
                    "mock R2 object {} exceeds bounded limit {max_bytes}",
                    bytes.len()
                ));
            }
            Ok(bytes.clone())
        })
    }

    fn delete_object<'a>(
        &'a self,
        tenant_id: Uuid,
        object_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            R2PresignService::verify_existing_tenant_key(tenant_id, object_key)
                .map_err(|e| e.to_string())?;
            if *self.fail_delete.read().expect("lock") {
                return Err("mock R2 DeleteObject simulated transient failure".to_string());
            }
            self.objects.write().expect("lock").remove(object_key);
            self.deleted_keys
                .write()
                .expect("lock")
                .push(object_key.to_string());
            Ok(())
        })
    }
}
