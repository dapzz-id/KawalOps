use super::{client, configured_origin, load, post, save, Credential, Result};
use kawalops_agent::remediation::verify_ed25519_hex;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const STATE: &str = "/var/lib/kawalops-agent";
const CONFIG: &str = "/etc/kawalops-agent";
const AGENT: &str = "/usr/local/bin/kawalops-agent";
const SERVICE: &str = "/etc/systemd/system/kawalops-agent.service";
const UNIT: &str = "kawalops-agent-retirement.service";
const UNIT_PATH: &str = "/etc/systemd/system/kawalops-agent-retirement.service";
const POLICY_PATH: &str = "/etc/polkit-1/rules.d/51-kawalops-agent-retirement.rules";
const MANIFEST: &str = "/etc/kawalops-agent/retirement-service.sha256";
pub const UNIT_CONTENT: &str = include_str!("../../installer/kawalops-agent-retirement.service");
pub const POLICY_CONTENT: &str = include_str!("../../installer/kawalops-agent-retirement.rules");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Task {
    id: Uuid,
    tenant_id: Uuid,
    agent_id: Uuid,
    nonce: String,
    signature: String,
    expires_at: i64,
}

impl Task {
    fn verify(&self, credential: &Credential, key: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(i64::MAX, |duration| duration.as_secs() as i64);
        (1..=960).contains(&self.expires_at.saturating_sub(now))
            && self.tenant_id == credential.tenant_id
            && self.agent_id == credential.agent_id
            && self.nonce.len() == 32
            && self.nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            && self.signature.len() == 128
            && verify_ed25519_hex(
                key,
                self.id,
                self.tenant_id,
                self.agent_id,
                "agent.retire",
                "{}",
                &self.nonce,
                self.expires_at,
                &self.signature,
            )
    }
}

fn root_file_matches(path: &str, contents: &[u8]) -> bool {
    root_file(path, 65_536).is_some_and(|actual| actual == contents)
}

fn root_owned(metadata: &fs::Metadata) -> bool {
    metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

fn root_file(path: &str, limit: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || !root_owned(&metadata)
        || metadata.nlink() != 1
        || metadata.len() > limit
    {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

pub(super) fn ready() -> bool {
    fs::symlink_metadata(CONFIG).is_ok_and(|m| m.is_dir() && root_owned(&m))
        && root_file_matches(UNIT_PATH, UNIT_CONTENT.as_bytes())
        && root_file_matches(POLICY_PATH, POLICY_CONTENT.as_bytes())
        && root_file(MANIFEST, 128).is_some()
}

pub(super) enum Dispatch {
    Invalid,
    Started,
    Rejected(Uuid),
}

pub(super) fn dispatch(task: Task, identity: &Credential, key: &str) -> Dispatch {
    if !task.verify(identity, key) {
        return Dispatch::Invalid;
    }
    if ready()
        && save(&Path::new(STATE).join("retirement.json"), &task).is_ok()
        && systemctl(&["--no-block", "start", UNIT])
    {
        return Dispatch::Started;
    }
    Dispatch::Rejected(task.id)
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(args)
        .status()
        .is_ok_and(|status| status.success())
}

#[derive(Default, Serialize)]
pub(super) struct Cleanup {
    service: bool,
    credentials: bool,
    grants: bool,
    web_artifacts: bool,
}

impl Cleanup {
    fn complete(&self) -> bool {
        self.service && self.credentials && self.grants && self.web_artifacts
    }
}

pub(super) async fn report(
    client: &Client,
    origin: &Url,
    endpoint: &str,
    id: Uuid,
    result: &str,
    cleanup: &Cleanup,
) -> Result<()> {
    let _: Value = post(
        client,
        origin.join(&format!("{endpoint}/retirement/report"))?,
        &json!({ "id": id, "result": result, "cleanup": cleanup }),
    )
    .await?;
    Ok(())
}

pub async fn run() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 || !ready() || !private_state_directory() {
        return Err("Izin uninstall lokal tidak tersedia.".into());
    }
    let state = Path::new(STATE);
    let identity = load::<Credential>(&state.join("identity.json"), 32_768)?
        .ok_or("Identitas agent hilang.")?;
    let task = load::<Task>(&state.join("retirement.json"), 4096)?
        .ok_or("Tugas uninstall tidak tersedia.")?;
    let key = env::var("KAWALOPS_AGENT_REMEDIATION_PUBKEY")?;
    if !task.verify(&identity, &key) {
        return Err("Tugas uninstall tidak valid atau kedaluwarsa.".into());
    }
    let origin = configured_origin()?;
    let transport = client(Some(&identity))?;
    let endpoint = format!("/agent/v1/{}/{}", identity.tenant_id, identity.agent_id);
    let mut cleanup = Cleanup::default();
    let result = if !installed_service_matches() {
        "managed_files_remain"
    } else if !systemctl(&["disable", "--now", "kawalops-agent.service"]) {
        "cannot_stop"
    } else {
        if private_state_directory() {
            cleanup = clean();
        }
        if cleanup.complete() {
            "cleaned"
        } else {
            "managed_files_remain"
        }
    };
    for attempt in 0..3 {
        if report(&transport, &origin, &endpoint, task.id, result, &cleanup)
            .await
            .is_ok()
        {
            return Ok(());
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Err("Hasil uninstall belum diterima Control Plane.".into())
}

fn private_state_directory() -> bool {
    fs::symlink_metadata(STATE)
        .is_ok_and(|metadata| metadata.is_dir() && metadata.mode() & 0o077 == 0)
}

fn installed_service_matches() -> bool {
    let (Some(manifest), Some(unit)) = (root_file(MANIFEST, 128), root_file(SERVICE, 16_384))
    else {
        return false;
    };
    let expected = format!("{:x}\n", Sha256::digest(unit));
    manifest == expected.as_bytes()
}

fn missing(path: impl AsRef<Path>) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn remove_expected(path: &str, contents: &str) -> bool {
    missing(path) || (root_file_matches(path, contents.as_bytes()) && fs::remove_file(path).is_ok())
}

fn remove_file(path: &Path, owner: u32) -> bool {
    missing(path)
        || fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.uid() == owner
                && metadata.nlink() == 1
                && fs::remove_file(path).is_ok()
        })
}

fn remove_dir(path: impl AsRef<Path>) -> bool {
    missing(&path) || fs::remove_dir(path).is_ok()
}

fn clean() -> Cleanup {
    let mut cleanup = Cleanup {
        service: true,
        credentials: true,
        grants: true,
        web_artifacts: true,
    };
    cleanup.grants &= clean_managed_ssh();
    let dropins = "/etc/systemd/system/kawalops-agent.service.d";
    if fs::symlink_metadata(dropins).is_ok_and(|m| m.is_dir() && root_owned(&m)) {
        cleanup.service &= remove_expected(
            "/etc/systemd/system/kawalops-agent.service.d/40-kawalops-remediation-key.conf",
            "[Service]\nEnvironmentFile=/etc/kawalops-agent/remediation-public.env\n",
        );
        cleanup.service &= remove_expected(
            "/etc/systemd/system/kawalops-agent.service.d/60-kawalops-local-execution.conf",
            "[Service]\nExecStart=\nExecStart=/usr/local/bin/kawalops-agent --mode=remediate-allowlisted\nReadWritePaths=/etc/nginx/kawalops-managed\n",
        );
        cleanup.grants &= remove_expected(super::domain_proof::DROPIN, super::domain_proof::DROPIN_CONTENT);
        cleanup.service &= remove_dir(dropins);
    } else {
        cleanup.service &= missing(dropins);
    }
    cleanup.grants &= remove_expected(
        "/etc/systemd/system/kawalops-nginx-validate.service",
        include_str!("../../installer/kawalops-nginx-validate.service"),
    );
    cleanup.grants &= remove_expected(
        "/etc/polkit-1/rules.d/50-kawalops-nginx-remediation.rules",
        include_str!("../../installer/kawalops-nginx-remediation.rules"),
    );
    // Keep active Nginx includes and header protection in place for local review.
    cleanup.web_artifacts &= missing("/etc/nginx/kawalops-managed");
    for name in [
        "agent.env",
        "remediation-public.env",
        "ssh-host.json",
        "nginx-hosts.conf",
        "retirement-service.sha256",
    ] {
        cleanup.credentials &= remove_file(&Path::new(CONFIG).join(name), 0);
    }
    cleanup.credentials &= remove_dir(CONFIG);
    if let Ok(directory) = fs::symlink_metadata(STATE) {
        let proof_root = super::domain_proof::ROOT;
        cleanup.web_artifacts &= missing(proof_root) || fs::symlink_metadata(proof_root).is_ok_and(|m|
            m.is_dir() && m.uid() == directory.uid() && m.uid() != 0 && fs::remove_dir_all(proof_root).is_ok());

        for name in [
            "identity.json",
            "rotation.json",
            "sbom-state.json",
            "remediation-nonces.json",
            "remediation-key-ready.json",
            ".nginx-remediation.lock",
            "retirement.json",
        ] {
            cleanup.credentials &= remove_file(&Path::new(STATE).join(name), directory.uid());
        }
        cleanup.credentials &= remove_dir(STATE);
    } else {
        cleanup.credentials &= missing(STATE);
    }
    cleanup.grants &= remove_expected(POLICY_PATH, POLICY_CONTENT);
    cleanup.service &= remove_expected(UNIT_PATH, UNIT_CONTENT);
    cleanup.service &= remove_file(Path::new(AGENT), 0);
    cleanup.service &= remove_file(Path::new(SERVICE), 0);
    cleanup.service &= systemctl(&["daemon-reload"]);
    cleanup
}

const MANAGED_SSH_ARTIFACTS: [&str; 6] = [
    "/etc/ssh/kawalops-ssh-authorized-ca",
    "/etc/ssh/kawalops-managed-ssh-profile.json",
    "/etc/ssh/kawalops-issuer.json",
    "/etc/ssh/sshd_config.d/00-kawalops-managed-ssh.conf",
    "/etc/systemd/system/kawalops-ssh-issuer.socket",
    "/etc/systemd/system/kawalops-ssh-issuer@.service",
];
const MANAGED_SSH_MANIFEST: &str = "/etc/ssh/kawalops-managed-ssh-manifest";
const MANAGED_SSH_STATE: &str = "/var/lib/kawalops-ssh-issuer";
const MANAGED_SSH_ACCOUNT: &std::ffi::CStr = c"kawalops-ssh-issuer";

const SSH_PROMPT_SCRIPT_PATH: &str = "/etc/ssh/kawalops-shell-prompt.sh";
const SSH_PROMPT_CONFIG_PATH: &str = "/etc/ssh/sshd_config.d/01-kawalops-ssh-prompt.conf";
pub(crate) const SSH_PROMPT_SCRIPT: &str = include_str!("../../installer/kawalops-shell-prompt.sh");
pub(crate) const SSH_PROMPT_CONFIG: &str = include_str!("../../installer/kawalops-ssh-prompt.conf");

fn reload_sshd() -> bool {
    Command::new("/usr/sbin/sshd")
        .arg("-t")
        .status()
        .is_ok_and(|status| status.success())
        && systemctl(&["reload", "ssh.service"])
}

fn clean_ssh_prompt() -> bool {
    if !missing(SSH_PROMPT_CONFIG_PATH)
        && (!root_file_matches(SSH_PROMPT_CONFIG_PATH, SSH_PROMPT_CONFIG.as_bytes())
            || !kawalops_agent::managed_ssh::remove_dropin_with_rollback(
                Path::new(SSH_PROMPT_CONFIG_PATH),
                Path::new("/etc/ssh/.kawalops-ssh-prompt-retirement.bak"),
                reload_sshd,
            ))
    {
        return false;
    }
    remove_expected(SSH_PROMPT_SCRIPT_PATH, SSH_PROMPT_SCRIPT)
}

fn clean_managed_ssh() -> bool {
    if MANAGED_SSH_ARTIFACTS.iter().all(missing)
        && missing(MANAGED_SSH_STATE)
        && missing(MANAGED_SSH_MANIFEST)
        && missing(SSH_PROMPT_CONFIG_PATH)
        && missing(SSH_PROMPT_SCRIPT_PATH)
    {
        return true;
    }
    let Some(manifest) = root_file(MANAGED_SSH_MANIFEST, 512) else {
        return false;
    };
    let Ok(manifest) = std::str::from_utf8(&manifest) else {
        return false;
    };
    let mut lines = manifest.lines();
    let version = lines.next();
    if !matches!(version, Some("v1" | "v2")) {
        return false;
    }
    let Some(issuer_uid) = lines
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|uid| *uid != 0)
    else {
        return false;
    };
    let ca = Path::new(MANAGED_SSH_STATE).join("kawalops-ca");
    let artifacts_match = MANAGED_SSH_ARTIFACTS.iter().all(|path| {
        let Some(expected) = lines.next() else {
            return false;
        };
        root_file(path, 16_384)
            .is_some_and(|contents| format!("{:x}", Sha256::digest(contents)) == expected)
    });
    // This process handles one retirement at a time. Copy the account data before subsequent lookups.
    let account = unsafe { libc::getpwnam(MANAGED_SSH_ACCOUNT.as_ptr()).as_ref() };
    let known_account = account.is_some_and(|account| {
        account.pw_uid == issuer_uid
            && !account.pw_shell.is_null()
            && unsafe { std::ffi::CStr::from_ptr(account.pw_shell) } == c"/usr/sbin/nologin"
    });
    let known_state = fs::symlink_metadata(MANAGED_SSH_STATE)
        .is_ok_and(|m| m.is_dir() && m.uid() == issuer_uid && m.mode() & 0o777 == 0o700)
        && fs::symlink_metadata(&ca).is_ok_and(|m| {
            m.is_file() && m.uid() == issuer_uid && m.mode() & 0o777 == 0o400 && m.nlink() == 1
        });
    let login_uid = match (version, lines.next()) {
        (Some("v1"), None) | (Some("v2"), Some("-")) => None,
        (Some("v2"), Some(uid)) => match uid.parse::<u32>() {
            Ok(uid) if uid != 0 => Some(uid),
            _ => return false,
        },
        _ => return false,
    };
    if !artifacts_match || lines.next().is_some() || !known_account || !known_state {
        return false;
    }
    if !systemctl(&["disable", "--now", "kawalops-ssh-issuer.socket"])
        || !systemctl(&["stop", "kawalops-ssh-issuer@*.service"])
    {
        return false;
    }
    let dropin = Path::new(MANAGED_SSH_ARTIFACTS[3]);
    let backup = Path::new("/etc/ssh/.kawalops-managed-ssh-retirement.bak");
    let prompt_removed = login_uid.is_none() || clean_ssh_prompt();
    if !kawalops_agent::managed_ssh::remove_dropin_with_rollback(dropin, backup, reload_sshd) {
        return false;
    }
    let mut complete = true;
    for path in MANAGED_SSH_ARTIFACTS
        .into_iter()
        .filter(|path| *path != MANAGED_SSH_ARTIFACTS[3])
    {
        complete &= remove_file(Path::new(path), 0);
    }
    complete &= remove_file(&ca, issuer_uid) && remove_dir(MANAGED_SSH_STATE);
    if complete {
        complete &= Command::new("/usr/sbin/userdel")
            .arg("kawalops-ssh-issuer")
            .status()
            .is_ok_and(|status| status.success());
        complete &= login_uid.is_none_or(remove_managed_login_account);
    }
    if complete {
        complete &= remove_file(Path::new(MANAGED_SSH_MANIFEST), 0);
    }
    complete && prompt_removed
}

fn remove_managed_login_account(uid: u32) -> bool {
    let Some(account) = (unsafe { libc::getpwnam(c"kawalops".as_ptr()).as_ref() }) else {
        return true;
    };
    let matches = account.pw_uid == uid
        && [
            (account.pw_gecos, c"KawalOps managed SSH account"),
            (account.pw_dir, c"/"),
            (account.pw_shell, c"/bin/sh"),
        ]
        .into_iter()
        .all(|(value, expected)| {
            !value.is_null() && unsafe { std::ffi::CStr::from_ptr(value) } == expected
        });
    matches
        && Command::new("/usr/sbin/userdel")
            .arg("kawalops")
            .status()
            .is_ok_and(|status| status.success())
}
