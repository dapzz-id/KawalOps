use serde::Deserialize;
use uuid::Uuid;

use crate::app::http::resources::control_plane::ApiError;

#[derive(Deserialize)]
pub struct Login {
    pub email: String,
    pub password: String,
}

impl Login {
    pub fn email(&self) -> Result<String, ApiError> {
        let email = self.email.trim().to_lowercase();
        let valid = email.split_once('@').is_some_and(|(name, host)| {
            !name.is_empty() && !host.is_empty() && !host.contains('@') && host.contains('.')
        });
        if !valid || email.len() > 254 || email.chars().any(char::is_whitespace) {
            return Err(ApiError::invalid("Email is invalid"));
        }
        if !(12..=1024).contains(&self.password.len()) {
            return Err(ApiError::invalid("Password must contain 12 to 1024 bytes"));
        }
        Ok(email)
    }
}

#[derive(Deserialize)]
pub struct Register {
    #[serde(flatten)]
    pub login: Login,
    pub organization_name: String,
    pub organization_slug: String,
}

#[derive(Deserialize)]
pub struct VerifyMfa {
    pub code: String,
}

#[derive(Deserialize)]
pub struct SwitchTenant {
    pub tenant_id: Uuid,
}
