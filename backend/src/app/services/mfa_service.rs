use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct MfaService(Aes256Gcm);

impl MfaService {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Aes256Gcm::new(key.into()))
    }

    pub fn encrypt(&self, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = self.0.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: context,
            },
        )?;
        let mut encrypted = nonce.to_vec();
        encrypted.extend(ciphertext);
        Ok(encrypted)
    }

    pub fn decrypt(&self, ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
        if ciphertext.len() < 12 + 16 {
            return Err(aes_gcm::Error);
        }
        let (nonce, ciphertext) = ciphertext.split_at(12);
        self.0.decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: context,
            },
        )
    }

    pub fn generate_secret() -> [u8; 20] {
        let mut secret = [0; 20];
        OsRng.fill_bytes(&mut secret);
        secret
    }

    pub fn generate_recovery_codes() -> Vec<String> {
        (0..10)
            .map(|_| {
                let mut bytes = [0; 16];
                OsRng.fill_bytes(&mut bytes);
                URL_SAFE_NO_PAD.encode(bytes)
            })
            .collect()
    }

    pub fn consume_recovery_code(codes: &mut Vec<String>, presented: &str) -> bool {
        let position = codes
            .iter()
            .position(|code| bool::from(code.as_bytes().ct_eq(presented.as_bytes())));
        position.is_some_and(|index| {
            codes.remove(index);
            true
        })
    }

    pub fn verify_totp(
        secret: &[u8],
        code: &str,
        unix_seconds: u64,
        last_step: Option<u64>,
    ) -> Option<u64> {
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let current_step = unix_seconds / 30;
        let candidates = [
            Some(current_step),
            current_step.checked_sub(1),
            current_step.checked_add(1),
        ];
        candidates.into_iter().flatten().find(|&step| {
            if last_step.is_some_and(|previous| step <= previous) {
                return false;
            }
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC key");
            mac.update(&step.to_be_bytes());
            let hash = mac.finalize().into_bytes();
            let offset = usize::from(hash[19] & 0x0f);
            let four_bytes: [u8; 4] = hash[offset..offset + 4].try_into().expect("TOTP slice");
            let value = (u32::from_be_bytes(four_bytes) & 0x7fff_ffff) % 1_000_000;
            bool::from(format!("{value:06}").as_bytes().ct_eq(code.as_bytes()))
        })
    }
}
