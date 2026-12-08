use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct ChallengeVerificationRequest {
    pub method: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmVerificationRequest {
    pub verification_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct PresignSchemaUploadRequest {
    pub asset_id: Uuid,
    pub schema_type: String,
    pub file_name: String,
    pub content_type: String,
    pub content_length: u64,
}

#[derive(Debug, Deserialize)]
pub struct RegisterSchemaRequest {
    pub asset_id: Uuid,
    pub schema_type: String,
    pub object_key: String,
    pub file_size_bytes: i64,
    pub sha256_digest: String,
    pub auth_headers: Option<Vec<(String, String)>>,
}

#[derive(Debug, Deserialize)]
pub struct CreateExternalScanRequest {
    pub asset_id: Uuid,
    pub schema_id: Option<Uuid>,
    pub scan_scope: Option<String>,
    pub timeout_seconds: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct ExternalScanFilter {
    pub asset_id: Option<Uuid>,
}
