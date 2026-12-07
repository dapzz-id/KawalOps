use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{tls::Version, Client, Identity, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize, Serialize)]
struct Credential {
    tenant_id: Uuid,
    agent_id: Uuid,
    certificate: String,
    key: String,
}

#[derive(Deserialize)]
struct Enrollment {
    tenant_id: Uuid,
    agent_id: Uuid,
    certificate: String,
}

#[derive(Deserialize)]
struct Rotation {
    certificate: String,
}

#[derive(Deserialize, Serialize)]
struct PendingRotation {
    key: String,
    csr: String,
}

fn request_key() -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    Ok((key.serialize_pem(), csr))
}

fn client(credential: Option<&Credential>) -> Result<Client> {
    let mut builder = Client::builder()
        .https_only(true)
        .min_tls_version(Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(20));
    if let Some(credential) = credential {
        let identity = format!("{}\n{}", credential.certificate, credential.key);
        builder = builder.identity(Identity::from_pem(identity.as_bytes())?);
    }
    Ok(builder.build()?)
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("agent identity must be a private regular file".into());
    }
    Ok(Some(serde_json::from_reader(file.take(32_768))?))
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let dir = path
        .parent()
        .ok_or("agent identity has no parent directory")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let temporary = dir.join(format!(".identity-{}-{nonce}.new", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let write = (|| -> Result<()> {
        serde_json::to_writer(&mut file, value)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if write.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write
}

async fn post<T: serde::de::DeserializeOwned>(
    client: &Client,
    url: Url,
    body: serde_json::Value,
) -> Result<T> {
    #[derive(Deserialize)]
    struct Envelope<T> {
        data: T,
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    serde_json::to_writer(&mut gzip, &body)?;
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gzip.finish()?)
        .send()
        .await?
        .error_for_status()?;
    // Do not buffer an unbounded response from the network.
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > 32_768 {
            return Err("agent response exceeds maximum size".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice::<Envelope<T>>(&bytes)?.data)
}

fn rotate_due(cert: &str) -> Result<bool> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert.as_bytes()).map_err(|_| "invalid certificate PEM")?;
    let (_, cert) =
        X509Certificate::from_der(&pem.contents).map_err(|_| "invalid certificate DER")?;
    let expires_in = cert
        .validity()
        .time_to_expiration()
        .ok_or("agent certificate expired")?;
    Ok(expires_in.whole_seconds() <= 7 * 86_400)
}

pub async fn run() -> Result<()> {
    if env::args().skip(1).any(|arg| arg != "--mode=readonly") {
        return Err("only --mode=readonly is supported".into());
    }
    let origin = Url::parse(&env::var("KAWALOPS_AGENT_ORIGIN")?)?;
    if origin.scheme() != "https"
        || origin.host_str().is_none()
        || origin.path() != "/"
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err("KAWALOPS_AGENT_ORIGIN must be an HTTPS origin".into());
    }
    let directory = PathBuf::from("/var/lib/kawalops-agent");
    let dir = fs::symlink_metadata(&directory)?;
    if !dir.is_dir() || dir.permissions().mode() & 0o077 != 0 {
        return Err("agent state directory must be private".into());
    }
    let path = directory.join("identity.json");
    let pending_path = directory.join("rotation.json");
    let mut credential = match load::<Credential>(&path)? {
        Some(credential) => credential,
        None => {
            let tenant: Uuid = env::var("KAWALOPS_AGENT_TENANT_ID")?.parse()?;
            let token = env::var("KAWALOPS_AGENT_ENROLLMENT_TOKEN")?;
            let (key, csr) = request_key()?;
            let reply: Enrollment = post(
                &client(None)?,
                origin.join("/agent/v1/enroll")?,
                json!({"tenant_id": tenant, "token": token, "csr": csr}),
            )
            .await?;
            if reply.tenant_id != tenant {
                return Err("enrollment tenant mismatch".into());
            }
            let value = Credential {
                tenant_id: tenant,
                agent_id: reply.agent_id,
                key,
                certificate: reply.certificate,
            };
            client(Some(&value))?;
            save(&path, &value)?;
            value
        }
    };
    let endpoint = format!("/agent/v1/{}/{}", credential.tenant_id, credential.agent_id);
    let mut transport = client(Some(&credential))?;
    loop {
        if rotate_due(&credential.certificate)? {
            let pending = match load::<PendingRotation>(&pending_path)? {
                Some(pending) => pending,
                None => {
                    let (key, csr) = request_key()?;
                    let pending = PendingRotation { key, csr };
                    save(&pending_path, &pending)?;
                    pending
                }
            };
            let rotation = post::<Rotation>(
                &transport,
                origin.join(&format!("{endpoint}/rotate"))?,
                json!({"csr": pending.csr}),
            )
            .await;
            let Ok(reply) = rotation else {
                eprintln!("kawalops-agent: certificate rotation failed");
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            };
            let value = Credential {
                key: pending.key,
                certificate: reply.certificate,
                ..credential
            };
            let next_client = client(Some(&value))?;
            save(&path, &value)?;
            transport = next_client;
            credential = value;
        }
        match fs::remove_file(&pending_path) {
            Ok(()) => fs::File::open(&directory)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // This also confirms replacement credentials until the platform collectors are enabled.
        let confirmation: Result<serde_json::Value> = post(
            &transport,
            origin.join(&format!("{endpoint}/confirm"))?,
            json!({}),
        )
        .await;
        if confirmation.is_err() {
            eprintln!("kawalops-agent: certificate confirmation failed");
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomically_replaces_one_private_credential_bundle() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = env::temp_dir().join(format!("kawalops-identity-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("identity.json");
        let mut value = Credential {
            tenant_id: Uuid::nil(),
            agent_id: Uuid::nil(),
            certificate: "old certificate fixture".into(),
            key: "old key fixture".into(),
        };
        save(&path, &value).unwrap();
        value.certificate = "new certificate fixture".into();
        value.key = "new key fixture".into();
        save(&path, &value).unwrap();
        let stored: Credential = load(&path).unwrap().unwrap();
        assert_eq!(stored.certificate, value.certificate);
        assert_eq!(stored.key, value.key);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
