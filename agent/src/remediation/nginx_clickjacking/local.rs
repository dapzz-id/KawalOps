use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::safe_fs_reader::{denied, SafeFsReader};

use super::{managed_path, valid_hostname, Framing, LocalTarget, MANAGED_DIRECTORY};

use super::topology::{certbot_tls_options_only, parse, safe_vhost, tokenize, Directive};

const NGINX_ROOT: &str = "/etc/nginx";
const CONFIG: &str = "/etc/nginx/nginx.conf";
const CERTBOT_TLS_OPTIONS: &str = "/etc/letsencrypt/options-ssl-nginx.conf";
const HOSTS: &str = "/etc/kawalops-agent/nginx-hosts.conf";
const EMPTY_SNIPPET: &[u8] = b"# KawalOps managed clickjacking defense\n";

mod setup;
pub use setup::prepare_origin;

struct ConfigReader<'a> {
    digest: Sha256,
    left: usize,
    files: usize,
    visiting: HashSet<PathBuf>,
    sources: HashSet<PathBuf>,
    prospective_file: Option<(&'a Path, &'a [u8])>,
    prospective_snippet: Option<&'a Path>,
}

impl Default for ConfigReader<'_> {
    fn default() -> Self {
        Self {
            digest: Sha256::new(),
            left: 128 * 1024,
            files: 0,
            visiting: HashSet::new(),
            sources: HashSet::new(),
            prospective_file: None,
            prospective_snippet: None,
        }
    }
}

impl ConfigReader<'_> {
    fn read(&mut self, file: &Path, depth: usize) -> Result<Vec<Directive>, ()> {
        if depth > 20 || self.files >= 96 {
            return Err(());
        }
        self.files += 1;
        let canonical = file.canonicalize().map_err(|_| ())?;
        let certbot_options = file == Path::new(CERTBOT_TLS_OPTIONS);
        if !self.visiting.insert(canonical.clone()) {
            return Err(());
        }
        if !certbot_options {
            self.sources.insert(canonical.clone());
        }
        let current = SafeFsReader::read_remediation_input(
            file,
            |candidate| {
                if certbot_options {
                    candidate == Path::new(CERTBOT_TLS_OPTIONS)
                } else {
                    nginx_config_path(candidate)
                }
            },
            self.left,
            true,
        )
        .map_err(|_| ())?;
        let bytes = self
            .prospective_file
            .filter(|(path, _)| *path == canonical.as_path())
            .map_or(current.as_slice(), |(_, bytes)| bytes);
        if bytes.len() > self.left {
            return Err(());
        }
        self.left -= bytes.len();
        self.digest.update((bytes.len() as u64).to_be_bytes());
        self.digest.update(bytes);
        let tokens = tokenize(std::str::from_utf8(bytes).map_err(|_| ())?)?;
        let nodes = parse(&mut tokens.into_iter(), 0)?;
        let result = if certbot_options {
            if !certbot_tls_options_only(&nodes) {
                return Err(());
            }
            nodes
        } else {
            self.expand(nodes, depth)?
        };
        self.visiting.remove(&canonical);
        Ok(result)
    }

    fn expand(&mut self, nodes: Vec<Directive>, depth: usize) -> Result<Vec<Directive>, ()> {
        let mut expanded = Vec::new();
        for mut node in nodes {
            if node.is("include") {
                if node.words.len() != 2 || node.children.is_some() {
                    return Err(());
                }
                let pattern = Path::new(&node.words[1]);
                if managed_hostname(pattern).is_some() {
                    if self.prospective_snippet != Some(pattern) {
                        read_snippet(pattern).map_err(|_| ())?;
                    }
                } else {
                    for file in include_paths(pattern)? {
                        expanded.extend(self.read(&file, depth + 1)?);
                    }
                    continue;
                }
            }
            if let Some(children) = node.children.take() {
                node.children = Some(self.expand(children, depth)?);
            }
            expanded.push(node);
        }
        Ok(expanded)
    }
}

fn nginx_config_path(path: &Path) -> bool {
    path.starts_with(NGINX_ROOT)
        && !path.starts_with(MANAGED_DIRECTORY)
        && !denied(path)
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

fn include_paths(pattern: &Path) -> Result<Vec<PathBuf>, ()> {
    if pattern == Path::new(CERTBOT_TLS_OPTIONS) {
        return Ok(vec![pattern.to_path_buf()]);
    }
    let path = Path::new(NGINX_ROOT).join(pattern);
    if !nginx_config_path(&path) {
        return Err(());
    }
    let file = path.file_name().and_then(|name| name.to_str()).ok_or(())?;
    let parent = path.parent().ok_or(())?;
    if parent
        .to_string_lossy()
        .contains(['*', '?', '[', '$', '\\'])
        || file.contains(['?', '[', '$', '\\'])
    {
        return Err(());
    }
    let Some((prefix, suffix)) = file.split_once('*') else {
        return Ok(vec![path]);
    };
    if suffix.contains('*') || !nginx_config_path(&parent.canonicalize().map_err(|_| ())?) {
        return Err(());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(parent).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(())?;
        if (!name.starts_with('.') || prefix.starts_with('.'))
            && name.starts_with(prefix)
            && name.ends_with(suffix)
        {
            files.push(entry.path());
            if files.len() > 96 {
                return Err(());
            }
        }
    }
    files.sort_unstable();
    Ok(files)
}

fn managed_hostname(path: &Path) -> Option<&str> {
    if path.parent()? != Path::new(MANAGED_DIRECTORY) || path.extension()? != "conf" {
        return None;
    }
    path.file_stem()?
        .to_str()
        .filter(|name| valid_hostname(name))
}

pub(crate) fn read_snippet(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = SafeFsReader::read_remediation_input(
        path,
        |candidate| candidate == path && managed_hostname(candidate).is_some(),
        256,
        false,
    )
    .map_err(|_| "Cannot read managed Nginx snippet safely".to_string())?;
    if bytes == EMPTY_SNIPPET
        || [Framing::Deny, Framing::SameOrigin]
            .iter()
            .any(|framing| bytes == framing.snippet().as_bytes())
    {
        return Ok(bytes);
    }
    Err("The Nginx snippet contains unmanaged directives".into())
}

pub(crate) fn write_snippet(path: &Path, content: &[u8]) -> Result<(), String> {
    read_snippet(path)?;
    let parent = path.parent().ok_or("Missing managed directory")?;
    let temporary = parent.join(format!(
        ".new-{}-{}",
        managed_hostname(path).ok_or("Invalid snippet name")?,
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| "Cannot create managed Nginx snippet".to_string())?;
    let result = file
        .write_all(content)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|_| "Cannot replace managed Nginx snippet atomically".into())
}

fn parse_hosts(hosts: &[u8]) -> Result<BTreeMap<&str, u16>, ()> {
    let mut allowed = BTreeMap::new();
    for line in std::str::from_utf8(hosts).map_err(|_| ())?.lines() {
        let content = line.split('#').next().unwrap_or_default();
        let mut fields = content.split_ascii_whitespace();
        let Some(host) = fields.next() else {
            continue;
        };
        let port = fields
            .next()
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or(())?;
        if !valid_hostname(host)
            || fields.next().is_some()
            || allowed.insert(host, port).is_some()
            || allowed.len() > 24
        {
            return Err(());
        }
    }
    Ok(allowed)
}

pub fn targets() -> BTreeMap<String, LocalTarget> {
    fn load() -> Result<BTreeMap<String, LocalTarget>, ()> {
        let hosts = SafeFsReader::read_remediation_input(
            Path::new(HOSTS),
            |p| p == Path::new(HOSTS),
            8192,
            true,
        )
        .map_err(|_| ())?;
        let allowed = parse_hosts(&hosts)?;
        if allowed.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut reader = ConfigReader::default();
        let roots = reader.read(Path::new(CONFIG), 0)?;
        let digest = reader.digest.finalize();
        Ok(allowed
            .into_iter()
            .filter_map(|(host, port)| {
                let path = managed_path(host);
                if !safe_vhost(&roots, host, port, path.to_str()?) {
                    return None;
                }
                let mut version = Sha256::new();
                version.update(digest);
                version.update(host.as_bytes());
                version.update(port.to_be_bytes());
                Some((
                    host.to_string(),
                    LocalTarget {
                        fingerprint: format!("{:x}", version.finalize()),
                        port,
                    },
                ))
            })
            .collect())
    }
    load().unwrap_or_default()
}

pub(crate) fn probe(hostname: &str, port: u16) -> Result<BTreeMap<String, Vec<String>>, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| ())?;
                runtime.block_on(async {
                    let client = reqwest::Client::builder()
                        .timeout(Duration::from_secs(5))
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .resolve(hostname, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
                        .build()
                        .map_err(|_| ())?;
                    let response = client
                        .get(format!("https://{hostname}:{port}/"))
                        .send()
                        .await
                        .map_err(|_| ())?;
                    if !response.status().is_success() {
                        return Err(());
                    }
                    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (name, value) in response.headers() {
                        // These fields legitimately change across requests. Protect all other
                        // headers, including the existing CSP directives, without reporting values.
                        if matches!(
                            name.as_str(),
                            "date"
                                | "set-cookie"
                                | "x-request-id"
                                | "content-length"
                                | "x-response-time"
                        ) {
                            continue;
                        }
                        headers
                            .entry(name.to_string())
                            .or_default()
                            .push(value.to_str().map_err(|_| ())?.to_owned());
                    }
                    Ok(headers)
                })
            })
            .join()
            .unwrap_or(Err(()))
    })
    .map_err(|()| "HTTPS probe of the local Nginx virtual host failed".into())
}
