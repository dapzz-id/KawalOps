use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use kawalops_agent::{
    parse_agent_mode_args,
    platform::{linux::LinuxPlatformCollector, CisAuditReport, PlatformCollector},
    remediation::{
        snapshot::SystemHostOps, verify_and_execute_job, AgentRunMode, NonceReplayStore,
        RemediationExecutionReport, SignedRemediationJob,
    },
    sbom_diff::{build_inventory_submission, InventorySubmission, SbomState},
};
use reqwest::{tls::Version, Client, Identity, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

mod domain_proof;
pub(crate) mod retirement;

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

#[derive(Deserialize)]
struct SbomAck {
    inventory_hash: String,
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

fn load<T: serde::de::DeserializeOwned>(path: &Path, max_bytes: u64) -> Result<Option<T>> {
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
        return Err("agent state file must be a private regular file".into());
    }
    Ok(Some(serde_json::from_reader(file.take(max_bytes))?))
}

pub fn check_local_identity(tenant: &str, agent: &str) -> Result<()> {
    let directory = Path::new("/var/lib/kawalops-agent");
    let meta = fs::symlink_metadata(directory)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err("Direktori identitas agent bukan direktori privat.".into());
    }
    let identity = load::<Credential>(&directory.join("identity.json"), 32_768)?
        .ok_or("Identitas mTLS agent belum tersedia.")?;
    if identity.tenant_id != Uuid::parse_str(tenant)? || identity.agent_id != Uuid::parse_str(agent)? {
        return Err("Perintah update ini ditujukan untuk agent atau tenant lain.".into());
    }
    Ok(())
}

pub fn print_managed_ssh_identity() -> Result<()> {
    let identity = load::<Credential>(Path::new("/var/lib/kawalops-agent/identity.json"), 32_768)?
        .ok_or("Agent identity is unavailable")?;
    println!("{} {}", identity.tenant_id, identity.agent_id);
    Ok(())
}

fn installed_managed_ssh_issuer() -> Option<serde_json::Value> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let socket = fs::symlink_metadata("/run/kawalops-ssh-issuer.sock").ok()?;
    if !socket.file_type().is_socket() || socket.uid() != 0 || socket.mode() & 0o777 != 0o660 {
        return None;
    }
    let file = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/etc/ssh/kawalops-managed-ssh-profile.json").ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o644 || metadata.len() > 2048 {
        return None;
    }
    serde_json::from_reader(file.take(2049)).ok()
}

fn managed_ssh_certificate(request: &kawalops_agent::managed_ssh::CertificateRequest) -> Result<String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    let mut socket = UnixStream::connect("/run/kawalops-ssh-issuer.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    serde_json::to_writer(&mut socket, request)?;
    socket.shutdown(Shutdown::Write)?;
    let mut result = String::new();
    socket.take(4097).read_to_string(&mut result)?;
    if result.len() > 4096 || result.trim().is_empty() {
        return Err("Invalid response from the local OpenSSH issuer".into());
    }
    Ok(result.trim().to_owned())
}

async fn relay_browser_ssh(client: Client, url: Url, port: u16) -> Result<()> {
    use tokio::{io::copy_bidirectional, net::TcpStream, time::timeout};
    let response = client.get(url).version(reqwest::Version::HTTP_11)
        .header(reqwest::header::CONNECTION, "upgrade")
        .header(reqwest::header::UPGRADE, "kawalops-ssh")
        .send().await.map_err(|_| "permintaan relay gagal")?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS
        || response.headers().get(reqwest::header::UPGRADE).and_then(|v| v.to_str().ok()) != Some("kawalops-ssh") {
        return Err("izin relay tidak tersedia".into());
    }
    let mut upstream = timeout(Duration::from_secs(3), response.upgrade()).await??;
    let mut local = timeout(Duration::from_secs(3), TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))).await??;
    let _ = timeout(Duration::from_secs(15 * 60), copy_bidirectional(&mut upstream, &mut local)).await;
    Ok(())
}

fn installed_ssh_host() -> Option<serde_json::Value> {
    let path = Path::new("/etc/kawalops-agent/ssh-host.json");
    let bytes = kawalops_agent::safe_fs_reader::SafeFsReader::read_ssh_host_profile(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let dir = path
        .parent()
        .ok_or("agent state file has no parent directory")?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let temporary = dir.join(format!(".{stem}-{}-{nonce}.new", std::process::id()));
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

enum PostOutcome<T> {
    Ok(T),
    Conflict,
}

async fn post_with_status<T: serde::de::DeserializeOwned>(
    client: &Client,
    url: Url,
    body: &impl Serialize,
) -> Result<PostOutcome<T>> {
    #[derive(Deserialize)]
    struct Envelope<T> {
        data: T,
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    serde_json::to_writer(&mut gzip, body)?;
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(gzip.finish()?)
        .send()
        .await?;
    if response.status() == StatusCode::CONFLICT {
        return Ok(PostOutcome::Conflict);
    }
    let mut response = response.error_for_status()?;
    // Do not buffer an unbounded response from the network.
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > 32_768 {
            return Err("agent response exceeds maximum size".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(PostOutcome::Ok(serde_json::from_slice::<Envelope<T>>(&bytes)?.data))
}

async fn post<T: serde::de::DeserializeOwned>(
    client: &Client,
    url: Url,
    body: &impl Serialize,
) -> Result<T> {
    match post_with_status(client, url, body).await? {
        PostOutcome::Ok(data) => Ok(data),
        PostOutcome::Conflict => Err("unexpected 409 conflict".into()),
    }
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

fn configured_interval_seconds(var: &str, default: i32, min: i32, max: i32) -> i32 {
    env::var(var)
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn configured_origin() -> Result<Url> {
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
    Ok(origin)
}

pub async fn run() -> Result<()> {
    let mode = parse_agent_mode_args(env::args().skip(1))?;
    let remediation_pubkey_hex = env::var("KAWALOPS_AGENT_REMEDIATION_PUBKEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 64 && s.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let remediation_key_fingerprint = remediation_pubkey_hex
        .as_ref()
        .map(|key| format!("{:x}", Sha256::digest(key.to_ascii_lowercase())));

    let origin = configured_origin()?;

    let heartbeat_interval_secs =
        configured_interval_seconds("KAWALOPS_AGENT_HEARTBEAT_SECONDS", 30, 30, 60);
    let audit_interval_secs =
        configured_interval_seconds("KAWALOPS_AGENT_AUDIT_INTERVAL_SECONDS", 300, 60, 3600);

    let directory = PathBuf::from("/var/lib/kawalops-agent");
    let dir = fs::symlink_metadata(&directory)?;
    if !dir.is_dir() || dir.permissions().mode() & 0o077 != 0 {
        return Err("agent state directory must be private".into());
    }
    let path = directory.join("identity.json");
    let pending_path = directory.join("rotation.json");
    let sbom_state_path = directory.join("sbom-state.json");
    let nonces_path = directory.join("remediation-nonces.json");

    let mut credential = match load::<Credential>(&path, 32_768)? {
        Some(credential) => credential,
        None => {
            let tenant: Uuid = env::var("KAWALOPS_AGENT_TENANT_ID")?.parse()?;
            let token = env::var("KAWALOPS_AGENT_ENROLLMENT_TOKEN")?;
            let (key, csr) = request_key()?;
            let reply: Enrollment = post(
                &client(None)?,
                origin.join("/agent/v1/enroll")?,
                &json!({"tenant_id": tenant, "token": token, "csr": csr}),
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
    let mut collector = LinuxPlatformCollector::new();
    let mut sbom_state = load::<SbomState>(&sbom_state_path, 4 * 1024 * 1024).unwrap_or(None);
    let mut nonce_store = load::<NonceReplayStore>(&nonces_path, 1024 * 1024)
        .unwrap_or(None)
        .unwrap_or_default();
    let mut host_ops = SystemHostOps;
    let mut last_cis_report: Option<CisAuditReport> = None;
    let mut last_audit_at: Option<std::time::Instant> = None;
    let mut published_domain_proofs = Vec::new();
    let mut known_inventory_digest: Option<String> = None;
    let mut browser_ssh_relay: Option<tokio::task::JoinHandle<()>> = None;
    let mut last_inventory_at: Option<std::time::Instant> = None;

    loop {
        // 1. Collect and ship host health telemetry every 30-60 seconds (+ outbound polling for signed jobs)
        match collector.collect_metrics(heartbeat_interval_secs) {
            Ok(metrics) => {
                let mut hb_payload = serde_json::to_value(&metrics)?;
                let inventory_due = last_inventory_at.is_none_or(|at| at.elapsed() >= Duration::from_secs(180));
                if inventory_due {
                    domain_proof::prune();
                    let inventory = json!(kawalops_agent::domain_inventory::collect());
                    let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&inventory)?));
                    if known_inventory_digest.as_deref() != Some(digest.as_str()) {
                        hb_payload["domain_inventory"] = inventory;
                    }
                    hb_payload["domain_inventory_digest"] = json!(digest);
                }
                if let Some(obj) = hb_payload.as_object_mut() {
                    if let Some(profile) = installed_managed_ssh_issuer() {
                        obj.insert("managed_ssh_issuer".into(), profile);
                        obj.insert("browser_ssh_agent_relay".into(), json!(true));
                    }
                    obj.insert("remediation_mode".to_string(), json!(mode.as_str()));
                    obj.insert("domain_proof_ready".into(), json!(domain_proof::ready()));
                    obj.insert("published_domain_proofs".into(), json!(published_domain_proofs));
                    obj.insert("retirement_ready".into(), json!(retirement::ready()));
                    if let Some(ssh_host) = installed_ssh_host() {
                        obj.insert("ssh_host".into(), ssh_host);
                    }
                    obj.insert("remediation_key_fingerprint".to_string(), json!(remediation_key_fingerprint));
                    let targets: std::collections::BTreeMap<_, _> =
                        kawalops_agent::remediation::nginx_clickjacking::local::targets()
                            .into_iter().map(|(hostname, target)| (hostname, target.fingerprint)).collect();
                    obj.insert("nginx_targets".to_string(), json!(targets));
                }
                match post::<serde_json::Value>(
                    &transport,
                    origin.join(&format!("{endpoint}/heartbeat"))?,
                    &hb_payload,
                )
                .await
                {
                    Ok(reply) => {
                        if let Some(value) = reply.get("retirement_task") {
                            if let Some(relay) = browser_ssh_relay.take() { relay.abort(); }
                            if let (Ok(task), Some(key)) = (serde_json::from_value(value.clone()), remediation_pubkey_hex.as_deref()) {
                                match retirement::dispatch(task, &credential, key) {
                                    retirement::Dispatch::Started => tokio::time::sleep(Duration::from_secs(125)).await,
                                    retirement::Dispatch::Rejected(id) => {
                                        retirement::report(&transport, &origin, &endpoint, id, "local_permission_missing", &retirement::Cleanup::default()).await?;
                                    }
                                    retirement::Dispatch::Invalid => {
                                        eprintln!("kawalops-agent: tugas uninstall ditolak karena tidak valid.");
                                    }
                                }
                            }
                            tokio::time::sleep(Duration::from_secs(heartbeat_interval_secs as u64)).await;
                            continue;
                        }
                        if inventory_due {
                            known_inventory_digest = reply.get("domain_inventory_digest").and_then(Value::as_str).map(str::to_owned);
                            last_inventory_at = Some(std::time::Instant::now());
                        }
                        published_domain_proofs = match (reply.get("domain_proofs").and_then(Value::as_array), remediation_pubkey_hex.as_deref()) {
                            (Some(values), Some(key)) => domain_proof::publish(values, &credential, key),
                            _ => Vec::new(),
                        };
                        if let Some(requests) = reply.get("managed_ssh_requests").and_then(|value| value.as_array()) {
                            for value in requests.iter().take(2) {
                                let Ok(request) = serde_json::from_value::<kawalops_agent::managed_ssh::CertificateRequest>(value.clone()) else { continue; };
                                if request.tenant_id != credential.tenant_id || request.agent_id != credential.agent_id {
                                    continue;
                                }
                                if let Ok(certificate) = managed_ssh_certificate(&request) {
                                    let report_url = origin.join(&format!("{endpoint}/ssh/report"))?;
                                    match post::<Value>(&transport, report_url, &json!({
                                        "id": request.id, "certificate": certificate,
                                    })).await {
                                        Ok(report) if report["agent_relay"] == true => {
                                            if browser_ssh_relay.as_ref().is_none_or(|relay| relay.is_finished()) {
                                                let port = installed_managed_ssh_issuer()
                                                    .and_then(|profile| profile["port"].as_u64())
                                                    .and_then(|port| u16::try_from(port).ok())
                                                    .filter(|port| *port != 0);
                                                if let Some(port) = port {
                                                    let url = origin.join(&format!("{endpoint}/ssh/browser/{}", request.id))?;
                                                    let client = transport.clone();
                                                    browser_ssh_relay = Some(tokio::spawn(async move {
                                                        if let Err(err) = relay_browser_ssh(client, url, port).await {
                                                            eprintln!("kawalops-agent: transport SSH browser selesai tanpa koneksi: {err}");
                                                        }
                                                    }));
                                                }
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(_) => eprintln!("kawalops-agent: OpenSSH issuance report was not accepted"),
                                    }
                                }
                            }
                        }
                        let now_unix = reply
                            .get("server_time_unix")
                            .and_then(|v| v.as_i64())
                            .unwrap_or_else(|| {
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs() as i64)
                                    .unwrap_or(0)
                            });
                        if reply.get("remediation_key_ready").and_then(|value| value.as_bool()) == Some(true) {
                            if let Some(fingerprint) = &remediation_key_fingerprint {
                                let readiness_path = directory.join("remediation-key-ready.json");
                                if load::<String>(&readiness_path, 128).ok().flatten().as_ref() != Some(fingerprint) {
                                    let _ = save(&readiness_path, fingerprint);
                                }
                            }
                        }

                        if let Some(jobs) = reply.get("pending_remediations").and_then(|v| v.as_array()) {
                            for raw_job in jobs {
                                let Ok(job) = serde_json::from_value::<SignedRemediationJob>(raw_job.clone()) else {
                                    continue;
                                };
                                let report = if mode != AgentRunMode::RemediateAllowlisted {
                                    RemediationExecutionReport {
                                        job_id: job.job_id,
                                        status: "rejected".to_string(),
                                        before_state: None,
                                        after_state: None,
                                        rollback_performed: false,
                                        error_message: Some("agent_readonly_mode".to_string()),
                                    }
                                } else if let Some(ref pubkey) = remediation_pubkey_hex {
                                    let rep = verify_and_execute_job(
                                        mode,
                                        credential.tenant_id,
                                        credential.agent_id,
                                        pubkey,
                                        &job,
                                        now_unix,
                                        &mut nonce_store,
                                        &mut host_ops,
                                    );
                                    if let Err(err) = save(&nonces_path, &nonce_store) {
                                        eprintln!("kawalops-agent: failed persisting nonce cache: {err}");
                                    }
                                    rep
                                } else {
                                    RemediationExecutionReport {
                                        job_id: job.job_id,
                                        status: "rejected".to_string(),
                                        before_state: None,
                                        after_state: None,
                                        rollback_performed: false,
                                        error_message: Some("remediation_public_key_unconfigured".to_string()),
                                    }
                                };

                                if let Ok(report_url) = origin.join(&format!(
                                    "{endpoint}/remediations/{}/report",
                                    job.job_id
                                )) {
                                    if let Err(err) = post::<serde_json::Value>(&transport, report_url, &report).await {
                                        eprintln!("kawalops-agent: remediation report failed: {err}");
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("kawalops-agent: heartbeat upload failed: {err}");
                    }
                }
            }
            Err(err) => {
                eprintln!("kawalops-agent: metrics collection failed: {err}");
            }
        }

        if rotate_due(&credential.certificate)? {
            let pending = match load::<PendingRotation>(&pending_path, 32_768)? {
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
                &json!({"csr": pending.csr}),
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
            if let Some(relay) = browser_ssh_relay.take() { relay.abort(); }
            transport = next_client;
            credential = value;
            let confirm: Result<serde_json::Value> = post(
                &transport,
                origin.join(&format!("{endpoint}/confirm"))?,
                &json!({}),
            )
            .await;
            if confirm.is_err() {
                eprintln!("kawalops-agent: rotated certificate confirmation deferred");
            }
        }
        match fs::remove_file(&pending_path) {
            Ok(()) => fs::File::open(&directory)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        // 2. Collect SBOM diff & CIS read-only audit on startup and periodic audit intervals
        let audit_due = last_audit_at
            .map(|t| t.elapsed() >= Duration::from_secs(audit_interval_secs as u64))
            .unwrap_or(true);
        if audit_due {
            last_audit_at = Some(std::time::Instant::now());

            match collector.collect_packages() {
                Ok(packages) => {
                    let (maybe_submission, canonical) =
                        build_inventory_submission(sbom_state.as_ref(), packages);
                    if let Some(submission) = maybe_submission {
                        let sbom_url = origin.join(&format!("{endpoint}/sbom"))?;
                        match post_with_status::<SbomAck>(&transport, sbom_url.clone(), &submission)
                            .await
                        {
                            Ok(PostOutcome::Ok(ack)) => {
                                let next_state = SbomState {
                                    inventory_hash: ack.inventory_hash,
                                    packages: canonical,
                                };
                                if let Err(err) = save(&sbom_state_path, &next_state) {
                                    eprintln!("kawalops-agent: failed persisting sbom state: {err}");
                                }
                                sbom_state = Some(next_state);
                            }
                            Ok(PostOutcome::Conflict) => {
                                // Backend base hash diverged -> recover by shipping full snapshot
                                let full = InventorySubmission {
                                    base_hash: None,
                                    upsert: canonical.clone(),
                                    remove: Vec::new(),
                                };
                                match post::<SbomAck>(&transport, sbom_url, &full).await {
                                    Ok(ack) => {
                                        let next_state = SbomState {
                                            inventory_hash: ack.inventory_hash,
                                            packages: canonical,
                                        };
                                        let _ = save(&sbom_state_path, &next_state);
                                        sbom_state = Some(next_state);
                                    }
                                    Err(err) => {
                                        eprintln!("kawalops-agent: full sbom resync failed: {err}");
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!("kawalops-agent: sbom upload failed: {err}");
                            }
                        }
                    }
                }
                Err(err) => {
                    eprintln!("kawalops-agent: sbom collection failed: {err}");
                }
            }

            match collector.audit_cis() {
                Ok(report) => {
                    if last_cis_report.as_ref() != Some(&report) {
                        match post::<serde_json::Value>(
                            &transport,
                            origin.join(&format!("{endpoint}/cis"))?,
                            &report,
                        )
                        .await
                        {
                            Ok(_) => {
                                last_cis_report = Some(report);
                            }
                            Err(err) => {
                                eprintln!("kawalops-agent: cis upload failed: {err}");
                            }
                        }
                    }
                }
                Err(err) => {
                    eprintln!("kawalops-agent: cis audit failed: {err}");
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(heartbeat_interval_secs as u64)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn browser_relay_only_opens_the_local_listener_after_http_upgrade() {
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::timeout};

        let issuer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = issuer.local_addr().unwrap().port();
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = Url::parse(&format!("http://{}/fixture", endpoint.local_addr().unwrap())).unwrap();
        let ssh = tokio::spawn(async move {
            let (mut stream, _) = issuer.accept().await.unwrap();
            let mut bytes = [0; 3];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, *b"SSH");
            stream.write_all(&bytes).await.unwrap();
        });
        let api = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") && headers.len() < 4096 {
                headers.push(stream.read_u8().await.unwrap());
            }
            assert!(String::from_utf8_lossy(&headers).to_ascii_lowercase().contains("upgrade: kawalops-ssh"));
            stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: kawalops-ssh\r\n\r\n").await.unwrap();
            stream.write_all(b"SSH").await.unwrap();
            let mut bytes = [0; 3];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, *b"SSH");
        });
        timeout(Duration::from_secs(5), relay_browser_ssh(Client::new(), api_url, port)).await.unwrap().unwrap();
        api.await.unwrap();
        ssh.await.unwrap();
    }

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
        let stored: Credential = load(&path, 32_768).unwrap().unwrap();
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
