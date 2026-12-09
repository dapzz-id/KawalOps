use std::sync::Arc;

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::app::http::resources::control_plane::ApiError;

pub const ALLOWLISTED_PLAYBOOK_IDS: &[&str] = &[
    "pkg.upgrade",
    "ssh.harden",
    "nginx.headers",
    "firewall.rule",
    "service.restart",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PkgUpgradeParams {
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshHardenParams {
    pub permit_root_login: bool,
    pub password_authentication: bool,
    pub max_auth_tries: u8,
    #[serde(default)]
    pub ssh_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NginxHeadersParams {
    pub enable_hsts: bool,
    pub x_frame_options: String,
    pub x_content_type_options: bool,
    pub referrer_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NginxClickjackingParams {
    pub binding_id: Uuid,
    pub finding_id: Uuid,
    pub hostname: String,
    pub config_fingerprint: String,
    pub framing: Framing,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Framing {
    Deny,
    SameOrigin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleParams {
    pub action: String,
    pub port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceRestartParams {
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybookSpec {
    PkgUpgrade(PkgUpgradeParams),
    SshHarden(SshHardenParams),
    NginxHeaders(NginxHeadersParams),
    NginxClickjacking(NginxClickjackingParams),
    FirewallRule(FirewallRuleParams),
    ServiceRestart(ServiceRestartParams),
}

impl PlaybookSpec {
    pub fn id(&self) -> &'static str {
        match self {
            Self::PkgUpgrade(_) => "pkg.upgrade",
            Self::SshHarden(_) => "ssh.harden",
            Self::NginxHeaders(_) | Self::NginxClickjacking(_) => "nginx.headers",
            Self::FirewallRule(_) => "firewall.rule",
            Self::ServiceRestart(_) => "service.restart",
        }
    }

    pub fn canonical_params_value(&self) -> Value {
        match self {
            Self::PkgUpgrade(p) => serde_json::to_value(p).expect("serializable"),
            Self::SshHarden(p) => serde_json::to_value(p).expect("serializable"),
            Self::NginxHeaders(p) => serde_json::to_value(p).expect("serializable"),
            Self::NginxClickjacking(p) => serde_json::to_value(p).expect("serializable"),
            Self::FirewallRule(p) => serde_json::to_value(p).expect("serializable"),
            Self::ServiceRestart(p) => serde_json::to_value(p).expect("serializable"),
        }
    }

    pub fn canonical_params_json(&self) -> String {
        serde_json::to_string(&self.canonical_params_value()).expect("serializable")
    }
}

/// Validates strictly typed hardcoded allowlisted playbooks (zero freeform commands / zero RCE).
pub struct RemediationCatalogService;

impl RemediationCatalogService {
    pub fn parse_and_validate(playbook_id: &str, params: &Value) -> Result<PlaybookSpec, ApiError> {
        match playbook_id {
            "pkg.upgrade" => {
                let mut parsed: PkgUpgradeParams = serde_json::from_value(params.clone())
                    .map_err(|_| ApiError::invalid("Invalid `pkg.upgrade` parameters"))?;
                if parsed.packages.is_empty() || parsed.packages.len() > 10 {
                    return Err(ApiError::invalid(
                        "`pkg.upgrade` requires between 1 and 10 package names",
                    ));
                }
                for pkg in &mut parsed.packages {
                    let clean = pkg.trim();
                    if !is_valid_package_name(clean) {
                        return Err(ApiError::invalid(
                            "Package name rejected by anti-injection allowlist regex",
                        ));
                    }
                    *pkg = clean.to_string();
                }
                Ok(PlaybookSpec::PkgUpgrade(parsed))
            }
            "ssh.harden" => {
                let parsed: SshHardenParams = serde_json::from_value(params.clone())
                    .map_err(|_| ApiError::invalid("Invalid `ssh.harden` parameters"))?;
                if parsed.permit_root_login {
                    return Err(ApiError::invalid(
                        "`ssh.harden` requires permit_root_login=false",
                    ));
                }
                if !(1..=6).contains(&parsed.max_auth_tries) {
                    return Err(ApiError::invalid("max_auth_tries must be between 1 and 6"));
                }
                if let Some(port) = parsed.ssh_port {
                    if port != 22 && port < 1024 {
                        return Err(ApiError::invalid("ssh_port must be 22 or >= 1024"));
                    }
                }
                Ok(PlaybookSpec::SshHarden(parsed))
            }
            "nginx.headers" => {
                if params.get("binding_id").is_some() {
                    let parsed: NginxClickjackingParams = serde_json::from_value(params.clone())
                        .map_err(|_| ApiError::invalid("Invalid domain clickjacking parameters"))?;
                    if !crate::app::http::controllers::server_ssh_controller::valid_hostname(&parsed.hostname)
                        || !valid_fingerprint(&parsed.config_fingerprint) {
                        return Err(ApiError::invalid("Invalid domain clickjacking target"));
                    }
                    return Ok(PlaybookSpec::NginxClickjacking(parsed));
                }
                let mut parsed: NginxHeadersParams = serde_json::from_value(params.clone())
                    .map_err(|_| ApiError::invalid("Invalid `nginx.headers` parameters"))?;
                let xfo = parsed.x_frame_options.trim().to_ascii_uppercase();
                if !matches!(xfo.as_str(), "DENY" | "SAMEORIGIN") {
                    return Err(ApiError::invalid("x_frame_options must be DENY or SAMEORIGIN"));
                }
                parsed.x_frame_options = xfo;
                if !parsed.x_content_type_options {
                    return Err(ApiError::invalid(
                        "x_content_type_options must be true (`nosniff`)",
                    ));
                }
                let rp = parsed.referrer_policy.trim().to_ascii_lowercase();
                if !matches!(
                    rp.as_str(),
                    "strict-origin-when-cross-origin" | "no-referrer" | "same-origin"
                ) {
                    return Err(ApiError::invalid("Unsupported referrer_policy value"));
                }
                parsed.referrer_policy = rp;
                Ok(PlaybookSpec::NginxHeaders(parsed))
            }
            "firewall.rule" => {
                let mut parsed: FirewallRuleParams = serde_json::from_value(params.clone())
                    .map_err(|_| ApiError::invalid("Invalid `firewall.rule` parameters"))?;
                parsed.action = parsed.action.trim().to_ascii_lowercase();
                parsed.protocol = parsed.protocol.trim().to_ascii_lowercase();
                if !matches!(parsed.action.as_str(), "deny" | "allow") {
                    return Err(ApiError::invalid("firewall action must be `deny` or `allow`"));
                }
                if !matches!(parsed.protocol.as_str(), "tcp" | "udp") {
                    return Err(ApiError::invalid("firewall protocol must be `tcp` or `udp`"));
                }
                if parsed.port == 0 {
                    return Err(ApiError::invalid("firewall port must be 1..=65535"));
                }
                if parsed.action == "deny" && parsed.port == 22 && parsed.protocol == "tcp" {
                    return Err(ApiError::invalid(
                        "anti_lockout_rejected: blocking default SSH port 22/tcp is forbidden",
                    ));
                }
                Ok(PlaybookSpec::FirewallRule(parsed))
            }
            "service.restart" => {
                let mut parsed: ServiceRestartParams = serde_json::from_value(params.clone())
                    .map_err(|_| ApiError::invalid("Invalid `service.restart` parameters"))?;
                parsed.service_name = parsed.service_name.trim().to_ascii_lowercase();
                if !matches!(parsed.service_name.as_str(), "ssh" | "sshd" | "nginx") {
                    return Err(ApiError::invalid(
                        "service_name must be one of `ssh`, `sshd`, or `nginx`",
                    ));
                }
                Ok(PlaybookSpec::ServiceRestart(parsed))
            }
            _ => Err(ApiError::invalid(format!(
                "Playbook `{playbook_id}` is outside hardcoded allowlist"
            ))),
        }
    }
}

pub fn is_valid_package_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

#[derive(Clone)]
pub struct RemediationSigner {
    keypair: Arc<Ed25519KeyPair>,
    public_key_bytes: [u8; 32],
}

impl RemediationSigner {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| "invalid Ed25519 seed".to_string())?;
        let pub_slice = keypair.public_key().as_ref();
        let pk: [u8; 32] = pub_slice
            .try_into()
            .map_err(|_| "unexpected Ed25519 public key length".to_string())?;
        Ok(Self {
            keypair: Arc::new(keypair),
            public_key_bytes: pk,
        })
    }

    pub fn from_seed_hex(hex_str: &str) -> Result<Self, String> {
        let bytes = decode_hex(hex_str.trim())?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "REMEDIATION_ED25519_SEED_HEX must be exactly 64 hex chars (32 bytes)".to_string())?;
        Self::from_seed(&seed)
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        match std::env::var("REMEDIATION_ED25519_SEED_HEX") {
            Ok(raw) if !raw.trim().is_empty() => Ok(Some(Self::from_seed_hex(&raw)?)),
            _ => Ok(None),
        }
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key_bytes)
    }

    pub fn public_key_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        encode_hex(&Sha256::digest(self.public_key_hex().as_bytes()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_job(
        &self,
        job_id: Uuid,
        tenant_id: Uuid,
        agent_id: Uuid,
        playbook_id: &str,
        canonical_params_json: &str,
        nonce: &str,
        expires_at_unix: i64,
    ) -> String {
        let msg = canonical_signing_message(
            job_id,
            tenant_id,
            agent_id,
            playbook_id,
            canonical_params_json,
            nonce,
            expires_at_unix,
        );
        let sig = self.keypair.sign(&msg);
        encode_hex(sig.as_ref())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_hex(
        public_key_hex: &str,
        job_id: Uuid,
        tenant_id: Uuid,
        agent_id: Uuid,
        playbook_id: &str,
        canonical_params_json: &str,
        nonce: &str,
        expires_at_unix: i64,
        signature_hex: &str,
    ) -> bool {
        let Ok(pk) = decode_hex(public_key_hex.trim()) else {
            return false;
        };
        let Ok(sig) = decode_hex(signature_hex.trim()) else {
            return false;
        };
        if pk.len() != 32 || sig.len() != 64 {
            return false;
        }
        let msg = canonical_signing_message(
            job_id,
            tenant_id,
            agent_id,
            playbook_id,
            canonical_params_json,
            nonce,
            expires_at_unix,
        );
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&msg, &sig)
            .is_ok()
    }
}

pub fn canonical_signing_message(
    job_id: Uuid,
    tenant_id: Uuid,
    agent_id: Uuid,
    playbook_id: &str,
    canonical_params_json: &str,
    nonce: &str,
    expires_at_unix: i64,
) -> Vec<u8> {
    format!(
        "v1|{job_id}|{tenant_id}|{agent_id}|{playbook_id}|{canonical_params_json}|{nonce}|{expires_at_unix}"
    )
    .into_bytes()
}

pub fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn valid_fingerprint(input: &str) -> bool {
    input.len() == 64 && input.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex utf8".to_string())?;
        let b = u8::from_str_radix(s, 16).map_err(|_| "invalid hex digit".to_string())?;
        out.push(b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_arbitrary_playbook_or_shell_injection_and_ssh_port_22_lockout() {
        assert!(RemediationCatalogService::parse_and_validate(
            "shell.exec",
            &json!({ "cmd": "id" })
        )
        .is_err());

        assert!(RemediationCatalogService::parse_and_validate(
            "pkg.upgrade",
            &json!({ "packages": ["openssl; rm -rf /"] })
        )
        .is_err());

        assert!(RemediationCatalogService::parse_and_validate(
            "firewall.rule",
            &json!({ "action": "deny", "port": 22, "protocol": "tcp" })
        )
        .is_err());

        assert!(RemediationCatalogService::parse_and_validate(
            "service.restart",
            &json!({ "service_name": "bash" })
        )
        .is_err());

        let valid = RemediationCatalogService::parse_and_validate(
            "pkg.upgrade",
            &json!({ "packages": ["openssl", "nginx-core"] }),
        )
        .expect("clean allowlisted packages must validate");
        assert_eq!(valid.id(), "pkg.upgrade");
    }

    #[test]
    fn ed25519_signature_roundtrips_and_rejects_tampering() {
        let signer = RemediationSigner::from_seed(&[42_u8; 32]).unwrap();
        let job_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let params = r#"{"packages":["openssl"]}"#;
        let sig = signer.sign_job(
            job_id,
            tenant_id,
            agent_id,
            "pkg.upgrade",
            params,
            "nonce-123",
            1_900_000_000,
        );

        assert!(RemediationSigner::verify_hex(
            &signer.public_key_hex(),
            job_id,
            tenant_id,
            agent_id,
            "pkg.upgrade",
            params,
            "nonce-123",
            1_900_000_000,
            &sig,
        ));

        assert!(!RemediationSigner::verify_hex(
            &signer.public_key_hex(),
            job_id,
            tenant_id,
            agent_id,
            "pkg.upgrade",
            r#"{"packages":["bash"]}"#,
            "nonce-123",
            1_900_000_000,
            &sig,
        ));
    }
}
