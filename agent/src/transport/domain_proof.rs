use super::Credential;
use kawalops_agent::{
    domain_inventory::{self, VirtualHost},
    remediation::{nginx_clickjacking::valid_hostname, verify_ed25519_hex},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub(super) const ROOT: &str = "/var/lib/kawalops-domain-proof";
pub(super) const DROPIN: &str =
    "/etc/systemd/system/kawalops-agent.service.d/55-kawalops-domain-proof.conf";
pub(super) const DROPIN_CONTENT: &str =
    "[Service]\nReadWritePaths=/var/lib/kawalops-domain-proof\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    id: Uuid,
    tenant_id: Uuid,
    agent_id: Uuid,
    hostname: String,
    fingerprint: String,
    token: String,
    nonce: String,
    signature: String,
    expires_at: i64,
    valid_until: i64,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hostname(name: &str) -> bool {
    name.contains('.') && valid_hostname(name) && name.parse::<std::net::IpAddr>().is_err()
}

impl Task {
    fn verify(&self, credential: &Credential, key: &str, inventory: &[VirtualHost]) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(i64::MAX, |age| age.as_secs() as i64);
        if self.tenant_id != credential.tenant_id
            || self.agent_id != credential.agent_id
            || !(1..=330).contains(&self.expires_at.saturating_sub(now))
            || !(1..=86_400).contains(&self.valid_until.saturating_sub(self.expires_at))
            || !hostname(&self.hostname)
            || !hex(&self.token, 64)
            || !hex(&self.nonce, 32)
            || !hex(&self.fingerprint, 64)
            || !hex(&self.signature, 128)
            || !domain_inventory::contains_https(inventory, &self.hostname, &self.fingerprint)
        {
            return false;
        }
        let params = json!({"fingerprint":self.fingerprint,"hostname":self.hostname,"token":self.token,"valid_until":self.valid_until}).to_string();
        verify_ed25519_hex(
            key,
            self.id,
            self.tenant_id,
            self.agent_id,
            "domain.publish_ownership_proof",
            &params,
            &self.nonce,
            self.expires_at,
            &self.signature,
        )
    }

    fn write(&self, root: &Path) -> io::Result<()> {
        let dir = root.join(&self.hostname);
        match fs::create_dir(&dir) {
            Ok(()) => fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        if !owned_directory(&dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Invalid proof directory",
            ));
        }
        let name = self.id.simple().to_string();
        let mut salt = [0; 8];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| io::Error::other("Cannot generate temporary proof name"))?;
        let temp = dir.join(format!(".kawalops-proof-{:016x}", u64::from_ne_bytes(salt)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        let result = (|| {
            file.write_all(self.token.as_bytes())?;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
            fs::rename(&temp, dir.join(name))
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn owned_directory(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0)
}

pub(super) fn ready() -> bool {
    owned_directory(Path::new(ROOT))
}

pub(super) fn publish(values: &[Value], credential: &Credential, key: &str) -> Vec<Uuid> {
    if values.is_empty() || !ready() {
        return Vec::new();
    }
    let inventory = domain_inventory::collect();
    let root = Path::new(ROOT);
    values
        .iter()
        .take(12)
        .filter_map(|value| {
            let task: Task = serde_json::from_value(value.clone()).ok()?;
            (task.verify(credential, key, &inventory) && task.write(root).is_ok())
                .then_some(task.id)
        })
        .collect()
}

pub(super) fn prune() {
    let root = Path::new(ROOT);
    if !ready() {
        return;
    }
    let Ok(hosts) = fs::read_dir(root) else {
        return;
    };
    for host in hosts.take(256).flatten() {
        if !host.file_name().to_str().is_some_and(hostname) || !owned_directory(&host.path()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(host.path()) else {
            continue;
        };
        for entry in entries.take(256).flatten() {
            if !entry.file_name().to_str().is_some_and(|name| {
                hex(name, 32)
                    || name
                        .strip_prefix(".kawalops-proof-")
                        .is_some_and(|suffix| hex(suffix, 16))
            }) {
                continue;
            }
            if fs::symlink_metadata(entry.path()).is_ok_and(|meta| {
                meta.is_file()
                    && meta
                        .modified()
                        .ok()
                        .and_then(|time| time.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(86_400))
            }) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(host.path());
    }
}
