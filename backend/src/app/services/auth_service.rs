use std::sync::Arc;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use jsonwebtoken::{
    decode, encode, Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use uuid::Uuid;

#[derive(Clone)]
pub struct AuthService {
    signing_key: EncodingKey,
    verification_key: DecodingKey,
    password_slots: Arc<Semaphore>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: Uuid,
    pub active_tenant_id: Uuid,
    pub sid: Uuid,
    pub role: String,
    pub mfa: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<SessionPurpose>,
    pub exp: i64,
    pub iss: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPurpose {
    Session,
    Verify,
    Enroll,
    Recover,
    EmailLink,
}

impl AuthService {
    pub const ISSUER: &str = "kawalops-control-plane";

    pub fn new(signing_key: &[u8; 32]) -> Self {
        Self {
            signing_key: EncodingKey::from_secret(signing_key),
            verification_key: DecodingKey::from_secret(signing_key),
            password_slots: Arc::new(Semaphore::new(2)),
        }
    }

    pub async fn hash_password(&self, password: String) -> Option<String> {
        let slot = self.password_slots.clone().try_acquire_owned().ok()?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let salt = SaltString::generate(&mut OsRng);
            password_hasher()
                .hash_password(password.as_bytes(), &salt)
                .ok()
                .map(|hash| hash.to_string())
        })
        .await
        .ok()
        .flatten()
    }

    pub async fn verify_password(&self, password: String, stored_hash: String) -> Option<bool> {
        let slot = self.password_slots.clone().try_acquire_owned().ok()?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            PasswordHash::new(&stored_hash).is_ok_and(|hash| {
                password_hasher()
                    .verify_password(password.as_bytes(), &hash)
                    .is_ok()
            })
        })
        .await
        .ok()
    }

    pub fn issue(&self, claims: &SessionClaims) -> jsonwebtoken::errors::Result<String> {
        encode(&Header::new(JwtAlgorithm::HS256), claims, &self.signing_key)
    }

    pub fn verify(&self, jwt: &str) -> jsonwebtoken::errors::Result<SessionClaims> {
        let mut validation = Validation::new(JwtAlgorithm::HS256);
        validation.set_issuer(&[Self::ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.leeway = 0;
        decode(jwt, &self.verification_key, &validation).map(|token| token.claims)
    }
}

fn password_hasher() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("Argon2id parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}
