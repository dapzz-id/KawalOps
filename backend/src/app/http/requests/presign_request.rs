use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Validated input DTO for generating short-lived Cloudflare R2 Direct Presigned URLs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R2UploadPresignRequest {
    pub tenant_id: Uuid,
    pub category: String,
    pub file_name: String,
    pub content_type: String,
    pub content_length: u64,
    pub ttl_seconds: Option<u64>,
}

/// Validated input DTO for generating short-lived Cloudflare R2 download Presigned URLs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R2DownloadPresignRequest {
    pub tenant_id: Uuid,
    pub object_key: String,
    pub ttl_seconds: Option<u64>,
}
