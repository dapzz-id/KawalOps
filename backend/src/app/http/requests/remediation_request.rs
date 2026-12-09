use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRemediationRequest {
    pub agent_id: Uuid,
    pub finding_id: Option<Uuid>,
    pub request_id: Option<Uuid>,
    pub playbook_id: String,
    pub params: Value,
    pub mfa_code: String,
    #[serde(default)]
    pub confirm_pessimistic: bool,
}

#[derive(Debug, Deserialize)]
pub struct RemediationFilter {
    pub agent_id: Option<Uuid>,
    pub status: Option<String>,
}
