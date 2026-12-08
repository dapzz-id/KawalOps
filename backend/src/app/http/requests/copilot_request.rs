use serde::Deserialize;

use crate::app::http::resources::control_plane::ApiError;

#[derive(Debug, Default, Deserialize)]
pub struct CopilotGenerateRequest {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub refresh: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CopilotLocaleQuery {
    #[serde(default)]
    pub locale: Option<String>,
}

pub fn normalize_locale(raw: Option<&str>) -> Result<&'static str, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("id") | Some("ID") => Ok("id"),
        Some("en") | Some("EN") => Ok("en"),
        Some(_) => Err(ApiError::invalid("Invalid locale (expected `id` or `en`)")),
    }
}
