use serde::Deserialize;

use crate::app::http::resources::control_plane::ApiError;

#[derive(Debug, Deserialize)]
pub struct RegisterMobileDeviceRequest {
    pub device_token: String,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
}

fn default_platform() -> String {
    "android".to_string()
}

#[derive(Debug, Deserialize)]
pub struct RevokeMobileDeviceRequest {
    pub device_token: String,
}

impl RegisterMobileDeviceRequest {
    pub fn validate(&mut self) -> Result<(), ApiError> {
        self.device_token = self.device_token.trim().to_string();
        self.platform = self.platform.trim().to_ascii_lowercase();
        if self.device_token.is_empty() || self.device_token.len() > 512 {
            return Err(ApiError::invalid("Invalid FCM device_token"));
        }
        if !matches!(self.platform.as_str(), "android" | "ios") {
            return Err(ApiError::invalid("Invalid device platform (expected android or ios)"));
        }
        if let Some(ref mut name) = self.device_name {
            let trimmed = name.trim().to_string();
            if trimmed.len() > 128 {
                return Err(ApiError::invalid("device_name exceeds 128 chars"));
            }
            *name = trimmed;
        }
        if let Some(ref mut ver) = self.app_version {
            let trimmed = ver.trim().to_string();
            if trimmed.len() > 64 {
                return Err(ApiError::invalid("app_version exceeds 64 chars"));
            }
            *ver = trimmed;
        }
        Ok(())
    }
}
