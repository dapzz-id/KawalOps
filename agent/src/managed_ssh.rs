use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use ssh_key::{
    certificate::Builder, public::Ed25519PublicKey, Algorithm, Certificate, PrivateKey, PublicKey,
};
use uuid::Uuid;

use crate::remediation::verify_ed25519_hex;

pub const PLAYBOOK: &str = "ssh.issue_user_certificate";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateRequest {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub username: String,
    pub public_key: String,
    pub nonce: String,
    pub expires_at: u64,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerAuthorization {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub username: String,
    pub control_plane_public_key: String,
}

pub fn issue(
    authorization: &IssuerAuthorization,
    request: &CertificateRequest,
    ca: &PrivateKey,
    now: u64,
) -> Result<Certificate, &'static str> {
    if request.tenant_id != authorization.tenant_id
        || request.agent_id != authorization.agent_id
        || request.username != authorization.username
        || !valid_username(&request.username)
        || request.id.is_nil()
        || request.nonce.len() != 32
        || !request.nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
        || request.signature.len() != 128
        || ca.algorithm() != Algorithm::Ed25519
        || !(1..=300).contains(&request.expires_at.saturating_sub(now))
    {
        return Err("Invalid scope or lifetime for OpenSSH certificate");
    }

    let public = hex_key(&request.public_key).ok_or("Invalid Ed25519 user public key")?;
    let payload = format!(
        r#"{{"public_key":"{}","username":"{}"}}"#,
        request.public_key, request.username
    );
    let expires = i64::try_from(request.expires_at).map_err(|_| "Invalid expiration")?;
    if !verify_ed25519_hex(
        &authorization.control_plane_public_key,
        request.id,
        request.tenant_id,
        request.agent_id,
        PLAYBOOK,
        &payload,
        &request.nonce,
        expires,
        &request.signature,
    ) {
        return Err("Invalid Control Plane signature");
    }

    let mut nonce = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "Randomness failed")?;
    let subject = PublicKey::new(Ed25519PublicKey(public).into(), "");
    let mut cert = Builder::new(nonce.to_vec(), &subject, now, request.expires_at)
        .map_err(|_| "Could not create certificate")?;
    cert.key_id(format!("kawalops:{}", request.id))
        .map_err(|_| "Could not set certificate ID")?;
    cert.valid_principal(&request.username)
        .map_err(|_| "Could not set certificate principal")?;
    cert.extension("permit-pty", "")
        .map_err(|_| "Could not set certificate permissions")?;
    cert.sign(ca).map_err(|_| "Could not sign certificate")
}

fn valid_username(value: &str) -> bool {
    !value.eq_ignore_ascii_case("root")
        && (1..=64).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn hex_key(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut key = [0_u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

#[cfg(target_os = "linux")]
pub fn serve_local_request() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs::OpenOptions,
        io::{self, Read},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        time::{SystemTime, UNIX_EPOCH},
    };
    use zeroize::Zeroizing;

    fn read_owned_file(
        path: &str,
        uid: u32,
        mode: u32,
    ) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & 0o777 != mode
            || metadata.nlink() != 1
            || metadata.len() > 4096
        {
            return Err("Managed SSH issuer file has unexpected ownership or permissions".into());
        }
        let mut data = Zeroizing::new(Vec::new());
        file.take(4097).read_to_end(&mut data)?;
        if data.len() > 4096 {
            return Err("Managed SSH issuer file is too large".into());
        }
        Ok(data)
    }

    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Err("Managed SSH issuer requires a dedicated non-root account".into());
    }
    let authorization = read_owned_file("/etc/ssh/kawalops-issuer.json", 0, 0o644)?;
    let authorization: IssuerAuthorization = serde_json::from_slice(&authorization)?;
    let username = std::ffi::CString::new(authorization.username.as_str())?;
    // This issuer service handles one request on a single-thread runtime.
    let account = unsafe { libc::getpwnam(username.as_ptr()).as_ref() };
    if account.is_none_or(|account| account.pw_uid == 0) {
        return Err("The locally authorized OpenSSH account is unavailable".into());
    }
    let ca = read_owned_file("/var/lib/kawalops-ssh-issuer/kawalops-ca", uid, 0o400)?;
    let ca = PrivateKey::from_openssh(ca.as_slice())?;
    let mut request = Vec::new();
    io::stdin().take(4097).read_to_end(&mut request)?;
    if request.len() > 4096 {
        return Err("OpenSSH certificate request exceeds size limit".into());
    }
    let cert = issue(
        &authorization,
        &serde_json::from_slice(&request)?,
        &ca,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?;
    println!("{}", cert.to_openssh()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use ssh_key::HashAlg;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn rolls_back_ssh_dropin_when_validation_fails_and_preserves_customer_keys() {
        let dir = tempfile::tempdir().unwrap();
        let dropin = dir.path().join("00-kawalops-managed-ssh.conf");
        let backup = dir.path().join("kawalops-backup");
        let customer = dir.path().join("customer-authorized-keys");
        std::fs::write(&dropin, b"managed").unwrap();
        std::fs::write(&customer, b"customer").unwrap();
        let mut calls = 0;
        assert!(!remove_dropin_with_rollback(&dropin, &backup, || {
            calls += 1;
            calls == 2
        }));
        assert_eq!(std::fs::read(&dropin).unwrap(), b"managed");
        assert!(!backup.exists());
        assert!(remove_dropin_with_rollback(&dropin, &backup, || true));
        assert!(!dropin.exists());
        assert_eq!(std::fs::read(&customer).unwrap(), b"customer");
    }

    #[test]
    fn issues_only_the_signed_device_scope_and_never_extends_expiry() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
        let tenant_id = Uuid::from_u128(42);
        let agent_id = Uuid::from_u128(23);
        let id = Uuid::from_u128(12);
        let mut scope = IssuerAuthorization {
            tenant_id,
            agent_id,
            username: "ops".into(),
            control_plane_public_key: hex(key.public_key().as_ref()),
        };
        let ca = PrivateKey::new(
            ssh_key::private::Ed25519Keypair::from_seed(&[5; 32]).into(),
            "host-ca",
        )
        .unwrap();
        let device = ssh_key::private::Ed25519Keypair::from_seed(&[6; 32]);
        let nonce = "d1".repeat(16);
        let user_public = hex(device.public.as_ref());
        let expiry = 1_000_300;
        let payload = format!(r#"{{"public_key":"{user_public}","username":"ops"}}"#);
        let signature = hex(key
            .sign(
                format!("v1|{id}|{tenant_id}|{agent_id}|{PLAYBOOK}|{payload}|{nonce}|{expiry}")
                    .as_bytes(),
            )
            .as_ref());
        let mut request = CertificateRequest {
            id,
            tenant_id,
            agent_id,
            nonce,
            signature,
            expires_at: expiry,
            username: "ops".into(),
            public_key: user_public,
        };
        let cert = issue(&scope, &request, &ca, 1_000_000).unwrap();
        cert.validate_at(1_000_000, [&ca.fingerprint(HashAlg::Sha256)])
            .unwrap();
        assert_eq!(cert.valid_principals(), ["ops"]);
        assert_eq!(cert.valid_before(), expiry);
        assert_eq!(cert.public_key().ed25519(), Some(&device.public));
        assert_eq!(cert.extensions().iter().count(), 1);
        assert!(issue(&scope, &request, &ca, expiry).is_err());
        let replay = issue(&scope, &request, &ca, 1_000_030).unwrap();
        assert_eq!(replay.valid_before(), expiry);
        request.public_key = "ff".repeat(32);
        assert!(issue(&scope, &request, &ca, 1_000_000).is_err());
        scope.username = "root".into();
        request.username = "root".into();
        assert!(issue(&scope, &request, &ca, 1_000_000).is_err());
    }
}

#[cfg(any(target_os = "linux", test))]
pub fn remove_dropin_with_rollback(
    active: &std::path::Path,
    backup: &std::path::Path,
    mut validate_and_reload: impl FnMut() -> bool,
) -> bool {
    use std::fs;
    // The caller verified the root-owned file. Never replace an existing backup.
    if fs::hard_link(active, backup).is_err() {
        return false;
    }
    if fs::remove_file(active).is_err() {
        let _ = fs::remove_file(backup);
        return false;
    }
    if validate_and_reload() {
        return fs::remove_file(backup).is_ok();
    }
    if fs::hard_link(backup, active).is_ok() && validate_and_reload() {
        let _ = fs::remove_file(backup);
    }
    false
}
