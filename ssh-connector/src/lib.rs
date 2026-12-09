use std::{error::Error, fs::File, io::Read, net::IpAddr, num::NonZeroU32, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{aead, pbkdf2};
use serde::{de::DeserializeOwned, Deserialize};
use ssh_key::{private::Ed25519Keypair, Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use uuid::Uuid;
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

const BUNDLE_VERSION: &str = "kawalops-managed-ssh-v1";
const PRIVATE_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeviceBundle {
    version: String,
    pub device_id: Uuid,
    public_key: String,
    salt: String,
    iv: String,
    ciphertext: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerProfile {
    pub device_id: Uuid,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_public_key: String,
    pub host_key_fingerprint: String,
    pub ca_fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionTicket {
    pub device_id: Uuid,
    pub certificate: String,
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("Expected a JSON file".into());
    }
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err("JSON file exceeds 8 KiB".into());
    }
    serde_json::from_slice(&bytes).map_err(Into::into)
}

pub fn unlock(bundle: &DeviceBundle, passphrase: &str) -> Result<PrivateKey> {
    if bundle.version != BUNDLE_VERSION
        || bundle.device_id.get_version_num() != 4
        || !(12..=256).contains(&passphrase.encode_utf16().count())
    {
        return Err("Invalid device enrollment or passphrase".into());
    }
    let expected_public = decode::<32>(&bundle.public_key)?;
    let salt = decode::<16>(&bundle.salt)?;
    let iv = decode::<12>(&bundle.iv)?;
    let mut ciphertext = Zeroizing::new(decode::<64>(&bundle.ciphertext)?);
    let mut secret = Zeroizing::new([0_u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &salt,
        passphrase.as_bytes(),
        secret.as_mut(),
    );
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, secret.as_ref())
            .map_err(|_| "Invalid encryption key")?,
    );
    let aad = format!(
        "{BUNDLE_VERSION}|{}|{}",
        bundle.device_id, bundle.public_key
    );
    let plain = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(aad.as_bytes()),
            ciphertext.as_mut(),
        )
        .map_err(|_| "Cannot decrypt the device key. Check the passphrase.")?;
    let seed = plain
        .strip_prefix(&PRIVATE_PREFIX)
        .ok_or("Invalid Ed25519 PKCS#8 key")?;
    let key = Ed25519Keypair::from_seed(seed.try_into()?);
    if key.public.as_ref() != &expected_public {
        return Err("The SSH device public and private keys do not match".into());
    }
    Ok(PrivateKey::new(key.into(), "kawalops-ssh-device")?)
}

fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let data = Zeroizing::new(URL_SAFE_NO_PAD.decode(text)?);
    data.as_slice()
        .try_into()
        .map_err(|_| "Invalid device bundle field length".into())
}

pub fn verify(
    profile: &ServerProfile,
    ticket: &ConnectionTicket,
    device: Uuid,
    key: &PrivateKey,
    now: u64,
) -> Result<PublicKey> {
    if device != profile.device_id
        || ticket.device_id != device
        || !valid_host(&profile.host)
        || profile.port == 0
        || !valid_principal(&profile.username)
    {
        return Err("SSH connection does not match the enrolled device or server".into());
    }
    let host = PublicKey::from_openssh(&profile.host_public_key)?;
    if host.algorithm() != Algorithm::Ed25519
        || host.fingerprint(HashAlg::Sha256).to_string() != profile.host_key_fingerprint
    {
        return Err("Server SSH host public key does not match its enrolled fingerprint".into());
    }
    let cert = Certificate::from_openssh(&ticket.certificate)?;
    if !cert.cert_type().is_user()
        || cert.public_key() != key.public_key().key_data()
        || cert.valid_principals() != [profile.username.as_str()]
        || cert.valid_before().saturating_sub(cert.valid_after()) > 300
        || !cert.critical_options().is_empty()
        || cert
            .extensions()
            .iter()
            .any(|(key, value)| key != "permit-pty" || !value.is_empty())
    {
        return Err("OpenSSH certificate exceeds its permitted scope".into());
    }
    cert.validate_at(now, [&profile.ca_fingerprint.parse()?])?;
    Ok(host)
}

fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|part| {
                (1..=63).contains(&part.len())
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
}

pub fn valid_principal(user: &str) -> bool {
    !user.eq_ignore_ascii_case("root")
        && (1..=64).contains(&user.len())
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use ssh_key::certificate::Builder;

    const NOW: u64 = 1_750_000_000;

    fn fixture() -> (DeviceBundle, ServerProfile, PrivateKey, PrivateKey) {
        let device_id: Uuid = "eb7a9abd-5257-438a-b677-2dc2249be199".parse().unwrap();
        let seed = [17; 32];
        let key = Ed25519Keypair::from_seed(&seed);
        let public_key = URL_SAFE_NO_PAD.encode(key.public.as_ref());
        let salt = [21; 16];
        let iv = [35; 12];
        let mut secret = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(600_000).unwrap(),
            &salt,
            b"fixture transport passphrase",
            &mut secret,
        );
        let aead_key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &secret).unwrap());
        let aad = format!("{BUNDLE_VERSION}|{device_id}|{public_key}");
        let mut ciphertext = [PRIVATE_PREFIX.as_slice(), seed.as_slice()].concat();
        aead_key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(aad.as_bytes()),
                &mut ciphertext,
            )
            .unwrap();
        let bundle = DeviceBundle {
            version: BUNDLE_VERSION.to_owned(),
            device_id,
            public_key,
            salt: URL_SAFE_NO_PAD.encode(salt),
            iv: URL_SAFE_NO_PAD.encode(iv),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        };
        let ca = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let host = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let profile = ServerProfile {
            device_id,
            host: "vps.example.test".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            host_public_key: host.public_key().to_openssh().unwrap(),
            host_key_fingerprint: host.fingerprint(HashAlg::Sha256).to_string(),
            ca_fingerprint: ca.fingerprint(HashAlg::Sha256).to_string(),
        };
        (
            bundle,
            profile,
            PrivateKey::new(key.into(), "device").unwrap(),
            ca,
        )
    }

    fn ticket(
        ca: &PrivateKey,
        key: &PrivateKey,
        device_id: Uuid,
        expires: u64,
        forwarding: bool,
    ) -> ConnectionTicket {
        let mut builder =
            Builder::new_with_random_nonce(&mut OsRng, key.public_key(), NOW, expires).unwrap();
        builder
            .valid_principal("ops")
            .unwrap()
            .extension("permit-pty", "")
            .unwrap();
        if forwarding {
            builder.extension("permit-port-forwarding", "").unwrap();
        }
        let certificate = builder.sign(ca).unwrap().to_openssh().unwrap();
        ConnectionTicket {
            device_id,
            certificate,
        }
    }

    #[test]
    fn unlocks_a_wizard_bundle_and_rejects_a_wrong_passphrase() {
        let (bundle, _, key, _) = fixture();
        let recovered = unlock(&bundle, "fixture transport passphrase").unwrap();
        assert_eq!(
            key.public_key().key_data(),
            recovered.public_key().key_data()
        );
        assert!(unlock(&bundle, "incorrect fixture passphrase").is_err());
    }

    #[test]
    fn requires_a_pinned_host_ca_device_and_short_lived_limited_certificate() {
        let (bundle, mut profile, key, ca) = fixture();
        let good = ticket(&ca, &key, bundle.device_id, NOW + 300, false);
        assert!(verify(&profile, &good, bundle.device_id, &key, NOW + 2).is_ok());
        assert!(verify(&profile, &good, bundle.device_id, &key, NOW + 301).is_err());
        assert!(verify(&profile, &good, Uuid::nil(), &key, NOW + 2).is_err());
        let forwarding = ticket(&ca, &key, bundle.device_id, NOW + 300, true);
        assert!(verify(&profile, &forwarding, bundle.device_id, &key, NOW + 2).is_err());
        let too_long = ticket(&ca, &key, bundle.device_id, NOW + 301, false);
        assert!(verify(&profile, &too_long, bundle.device_id, &key, NOW + 2).is_err());
        profile.ca_fingerprint = profile.host_key_fingerprint.clone();
        assert!(verify(&profile, &good, bundle.device_id, &key, NOW + 2).is_err());
        profile.ca_fingerprint = ca.fingerprint(HashAlg::Sha256).to_string();
        profile.host_key_fingerprint = profile.ca_fingerprint.clone();
        assert!(verify(&profile, &good, bundle.device_id, &key, NOW + 2).is_err());
    }
}
