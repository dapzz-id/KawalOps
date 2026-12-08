use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct PresignMobileScanRequest {
    pub asset_id: Uuid,
    pub platform: String,
    pub file_name: String,
    pub content_type: String,
    pub content_length: u64,
}

#[derive(Debug, Default, Deserialize)]
pub struct SubmitMobileScanRequest {
    pub sha256_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MobileScanFilter {
    pub asset_id: Option<Uuid>,
}
