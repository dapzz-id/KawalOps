use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{OsRng, RngCore};
use ssh_key::{LineEnding, PublicKey};
use std::{
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

use kawalops_ssh_connector::{
    read_json, unlock, verify, ConnectionTicket, DeviceBundle, ServerProfile,
};

fn ssh_program() -> PathBuf {
    if cfg!(windows) {
        env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
            .join("System32")
            .join("OpenSSH")
            .join("ssh.exe")
    } else {
        PathBuf::from("/usr/bin/ssh")
    }
}

fn quote_path(path: &Path) -> Result<String, Box<dyn Error>> {
    let path = path.to_str().ok_or("Unsupported local path encoding")?;
    let path = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    if path.contains(['"', '\\', '\r', '\n', '%', '$']) {
        return Err("Unsupported characters in local workspace path".into());
    }
    Ok(format!("\"{path}\""))
}

fn known_host_key(host: &PublicKey) -> Result<String, Box<dyn Error>> {
    Ok(PublicKey::new(host.key_data().clone(), String::new()).to_openssh()?)
}

fn askpass(prompt: &str) -> Result<(), Box<dyn Error>> {
    let identity = env::var("KAWALOPS_SSH_TEMP_KEY")?;
    if !prompt.starts_with("Enter passphrase for key ") || !prompt.contains(&identity) {
        return Err("OpenSSH requested an unexpected secret".into());
    }
    let secret = Zeroizing::new(env::var("KAWALOPS_SSH_TEMP_SECRET")?);
    println!("{}", secret.as_str());
    Ok(())
}

fn consume_link(directory: &Path, certificate: &str) -> Result<(), Box<dyn Error>> {
    let cert = ssh_key::Certificate::from_openssh(certificate)?;
    let request: uuid::Uuid = cert
        .key_id()
        .strip_prefix("kawalops:")
        .ok_or("Missing signed KawalOps connection identifier")?
        .parse()?;
    for entry in fs::read_dir(directory)?.take(64).filter_map(Result::ok) {
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_prefix("kawalops-used-"))
        else {
            continue;
        };
        if id.parse::<uuid::Uuid>().is_err() {
            continue;
        }
        if entry.file_type().is_ok_and(|kind| kind.is_file())
            && entry
                .metadata()
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age.as_secs() > 300))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(directory.join(format!("kawalops-used-{request}")))
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                "Connection link has been used. Request a new connection in KawalOps.".into()
            } else {
                Box::<dyn Error>::from(error)
            }
        })?;
    Ok(())
}

fn connect(
    profile: &Path,
    bundle: &Path,
    ticket: ConnectionTicket,
    registration: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let profile: ServerProfile = read_json(profile)?;
    let bundle: DeviceBundle = read_json(bundle)?;
    let passphrase = Zeroizing::new(rpassword::prompt_password("Passphrase key SSH KawalOps: ")?);
    let key = unlock(&bundle, &passphrase)?;
    drop(passphrase);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let host = verify(&profile, &ticket, bundle.device_id, &key, now)?;
    let work = tempfile::Builder::new().prefix("kawalops-ssh-").tempdir()?;
    let identity = work.path().join("kawalops-identity");
    let certificate = work.path().join("kawalops-certificate.pub");
    let hosts = work.path().join("kawalops-known-hosts");
    let config = work.path().join("kawalops-ssh-config");
    let mut bytes = Zeroizing::new([0_u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref()));
    let private = key.encrypt(&mut OsRng, secret.as_bytes())?;
    fs::write(&identity, private.to_openssh(LineEnding::LF)?.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(&certificate, CertificateLine::parse(&ticket.certificate)?.0)?;
    fs::write(
        &hosts,
        format!("kawalops-managed-host {}\n", known_host_key(&host)?),
    )?;
    fs::write(&config, format!(
        "Host kawalops-target\n  HostName {}\n  Port {}\n  User {}\n  HostKeyAlias kawalops-managed-host\n  HostKeyAlgorithms ssh-ed25519\n  UserKnownHostsFile {}\n  GlobalKnownHostsFile none\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  IdentityFile {}\n  CertificateFile {}\n  IdentityAgent none\n  IdentitiesOnly yes\n  PreferredAuthentications publickey\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  ClearAllForwardings yes\n  ForwardAgent no\n  ForwardX11 no\n",
        profile.host, profile.port, profile.username, quote_path(&hosts)?, quote_path(&identity)?, quote_path(&certificate)?))?;
    if let Some(directory) = registration {
        consume_link(directory, &ticket.certificate)?;
    }
    let status = Command::new(ssh_program())
        .args(["-F"])
        .arg(&config)
        .arg("kawalops-target")
        .env("SSH_ASKPASS", env::current_exe()?)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("LC_ALL", "C")
        .env("KAWALOPS_SSH_TEMP_SECRET", secret.as_str())
        .env(
            "KAWALOPS_SSH_TEMP_KEY",
            identity.file_name().ok_or("Missing local key path")?,
        )
        .status()?;
    if !status.success() {
        return Err(format!("OpenSSH exited with status {status}").into());
    }
    Ok(())
}

struct CertificateLine(String);

impl CertificateLine {
    fn parse(line: &str) -> Result<Self, Box<dyn Error>> {
        let cert = ssh_key::Certificate::from_openssh(line)?;
        Ok(Self(format!("{}\n", cert.to_openssh()?)))
    }
}

fn app_directory() -> Result<PathBuf, Box<dyn Error>> {
    let root = if cfg!(windows) {
        env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?
    } else {
        env::var_os("HOME").ok_or("Home directory is unavailable")?
    };
    let directory = PathBuf::from(root).join(if cfg!(windows) {
        "KawalOpsSSH"
    } else {
        ".kawalops-ssh"
    });
    match fs::symlink_metadata(&directory) {
        Ok(meta) if meta.is_dir() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&directory)?;
        }
        _ => return Err("Invalid KawalOps local registration directory".into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(&directory)?.mode() & 0o077 != 0 {
            return Err("KawalOps local registration directory is not private".into());
        }
    }
    Ok(directory)
}

fn register(profile_path: &Path, bundle_path: &Path) -> Result<(), Box<dyn Error>> {
    let profile: ServerProfile = read_json(profile_path)?;
    let bundle: DeviceBundle = read_json(bundle_path)?;
    if profile.device_id != bundle.device_id {
        return Err("Server profile and SSH device do not match".into());
    }
    // The private key stays in the browser's authenticated encrypted format.
    let root = app_directory()?;
    let dir = root.join(profile.device_id.to_string());
    let staged = tempfile::Builder::new()
        .prefix("kawalops-ssh-registration-")
        .tempdir_in(root)?;
    fs::copy(profile_path, staged.path().join("kawalops-server.json"))?;
    fs::copy(bundle_path, staged.path().join("kawalops-ssh-device.json"))?;
    let staged_profile: ServerProfile = read_json(&staged.path().join("kawalops-server.json"))?;
    let staged_bundle: DeviceBundle = read_json(&staged.path().join("kawalops-ssh-device.json"))?;
    if profile.device_id != staged_profile.device_id || bundle.device_id != staged_bundle.device_id
    {
        return Err("Registration source changed during import".into());
    }
    if fs::symlink_metadata(&dir).is_ok() {
        return Err("This SSH device is already registered locally".into());
    }
    fs::rename(staged.path(), dir)?;
    println!("Perangkat SSH KawalOps terdaftar.");
    Ok(())
}

fn connect_uri(uri: &str) -> Result<(), Box<dyn Error>> {
    let encoded = uri
        .strip_prefix("kawalops-ssh://connect/")
        .filter(|value| value.len() <= 11000)
        .ok_or("Invalid KawalOps connection link")?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
    let ticket: ConnectionTicket = serde_json::from_slice(&bytes)?;
    let dir = app_directory()?.join(ticket.device_id.to_string());
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err("KawalOps SSH device is not registered locally".into());
    }
    connect(
        &dir.join("kawalops-server.json"),
        &dir.join("kawalops-ssh-device.json"),
        ticket,
        Some(&dir),
    )
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [prompt] if env::var_os("KAWALOPS_SSH_TEMP_SECRET").is_some() => askpass(&prompt.to_string_lossy()),
        [uri] => connect_uri(uri.to_str().ok_or("Invalid KawalOps connection link")?),
        [action, profile, bundle] if action == "register" => register(Path::new(profile), Path::new(bundle)),
        [action, profile, bundle, ticket] if action == "connect" => {
            connect(Path::new(profile), Path::new(bundle), read_json(Path::new(ticket))?, None)
        }
        _ => Err("Usage: kawalops-ssh-connector register <pinned-server.json> <device.json> | connect <pinned-server.json> <device.json> <ticket.json>".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kawalops-ssh-connector: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{certificate::Builder, Algorithm, PrivateKey};

    #[test]
    fn rejects_a_second_use_of_the_signed_launch_identifier() {
        let dir = tempfile::tempdir().unwrap();
        let ca = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let mut builder = Builder::new(vec![7; 32], key.public_key(), 1, 300).unwrap();
        builder
            .key_id(format!("kawalops:{}", uuid::Uuid::from_u128(10)))
            .unwrap()
            .valid_principal("ops")
            .unwrap();
        let cert = builder.sign(&ca).unwrap().to_openssh().unwrap();
        assert!(consume_link(dir.path(), &cert).is_ok());
        assert!(consume_link(dir.path(), &cert).is_err());
    }
}
