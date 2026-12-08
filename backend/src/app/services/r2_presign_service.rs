use std::time::Duration;

use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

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
