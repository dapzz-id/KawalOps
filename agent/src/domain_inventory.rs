use crate::remediation::nginx_clickjacking::{
    topology::{parse, tokenize},
    valid_hostname,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct VirtualHost {
    hostname: String,
    server: &'static str,
    port: u16,
    tls: bool,
    fingerprint: String,
}

fn listener_port(address: &str) -> Option<u16> {
    address
        .rsplit(':')
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
}

fn insert(
    hosts: &mut BTreeSet<VirtualHost>,
    names: &[&str],
    sockets: &[(u16, bool)],
    server: &'static str,
    fingerprint: &str,
) {
    for name in names {
        let hostname = name.trim_end_matches('.').to_ascii_lowercase();
        if !valid_hostname(&hostname)
            || !hostname.contains('.')
            || hostname.parse::<std::net::IpAddr>().is_ok()
        {
            continue;
        }
        for &(port, tls) in sockets {
            if hosts.len() >= 128 {
                return;
            }
            hosts.insert(VirtualHost {
                hostname: hostname.clone(),
                server,
                port,
                tls,
                fingerprint: fingerprint.to_owned(),
            });
        }
    }
}

fn nginx(content: &str, fingerprint: &str, hosts: &mut BTreeSet<VirtualHost>) {
    let Ok(tokens) = tokenize(content) else {
        return;
    };
    let Ok(nodes) = parse(&mut tokens.into_iter(), 0) else {
        return;
    };
    let servers = nodes.iter().filter(|node| node.is("server")).chain(
        nodes
            .iter()
            .filter(|node| node.is("http"))
            .flat_map(|node| node.children.as_deref().unwrap_or_default())
            .filter(|node| node.is("server")),
    );
    for server in servers {
        let Some(children) = &server.children else {
            continue;
        };
        let names: Vec<_> = children
            .iter()
            .filter(|node| node.is("server_name"))
            .flat_map(|node| &node.words[1..])
            .map(String::as_str)
            .collect();
        let sockets: Vec<_> = children
            .iter()
            .filter(|node| node.is("listen"))
            .filter_map(|node| {
                Some((
                    listener_port(node.words.get(1)?)?,
                    node.words[2..].iter().any(|word| word == "ssl"),
                ))
            })
            .collect();
        insert(hosts, &names, &sockets, "nginx", fingerprint);
    }
}

fn apache(content: &str, fingerprint: &str, hosts: &mut BTreeSet<VirtualHost>) {
    let mut block = false;
    let (mut names, mut ports) = (Vec::new(), Vec::new());
    let (mut tls, mut nested) = (false, 0usize);
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
    {
        let mut words = line.split_ascii_whitespace();
        let Some(directive) = words.next() else {
            continue;
        };
        if directive.eq_ignore_ascii_case("<VirtualHost")
            && line.ends_with('>')
            && !block
            && nested == 0
        {
            ports.extend(words.filter_map(|word| listener_port(word.trim_end_matches('>'))));
            block = true;
        } else if line.eq_ignore_ascii_case("</VirtualHost>") && block && nested == 0 {
            let sockets: Vec<_> = ports.iter().map(|port| (*port, tls)).collect();
            insert(hosts, &names, &sockets, "apache", fingerprint);
            names.clear();
            ports.clear();
            tls = false;
            block = false;
        } else if directive.starts_with("</") {
            nested = nested.saturating_sub(1);
        } else if directive.starts_with('<') {
            nested += 1;
        } else if block && nested == 0 {
            if directive.eq_ignore_ascii_case("ServerName") {
                names.extend(words.take(1));
            } else if directive.eq_ignore_ascii_case("ServerAlias") {
                names.extend(words);
            } else if directive.eq_ignore_ascii_case("SSLEngine") {
                tls = words
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("on"));
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn contains_https(hosts: &[VirtualHost], hostname: &str, fingerprint: &str) -> bool {
    let mut matching = hosts.iter().filter(|item| item.hostname == hostname && item.port == 443 && item.tls);
    matches!((matching.next(), matching.next()), (Some(host), None) if host.fingerprint == fingerprint)
}

pub fn collect() -> Vec<VirtualHost> {
    use std::{
        fs,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
        process::{Command, Stdio},
    };
    fn active(unit: &str) -> bool {
        Command::new("/usr/bin/timeout")
            .args(["2s", "/usr/bin/systemctl", "is-active", "--quiet", unit])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn read(path: &Path, root: &Path, exact: bool) -> Option<String> {
        let resolved = path.canonicalize().ok()?;
        if !resolved.starts_with(root) {
            return None;
        }
        if !exact {
            let name = resolved.file_name()?.to_str()?;
            if name.starts_with('.')
                || name.to_ascii_lowercase().ends_with(".env")
                || name.to_ascii_lowercase().ends_with(".key")
                || name.to_ascii_lowercase().ends_with(".pem")
                || name.to_ascii_lowercase().ends_with(".crt")
            {
                return None;
            }
            let subdir = resolved.parent()?.strip_prefix(root).ok()?;
            if !matches!(
                subdir.to_str()?,
                "sites-enabled" | "sites-available" | "conf.d"
            ) {
                return None;
            }
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&resolved)
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
            || metadata.len() > 65_536
        {
            return None;
        }
        let mut data = String::new();
        file.take(65_537).read_to_string(&mut data).ok()?;
        (data.len() <= 65_536).then_some(data)
    }

    let mut hosts = BTreeSet::new();
    let nginx_root = Path::new("/etc/nginx");
    if active("nginx.service") {
        if let Some(main) = read(&nginx_root.join("nginx.conf"), nginx_root, true) {
            nginx(&main, &digest(&main), &mut hosts);
            for (glob, dir, extension) in [
                ("/etc/nginx/conf.d/*.conf", "conf.d", true),
                ("/etc/nginx/sites-enabled/*", "sites-enabled", false),
            ] {
                let uses_directory = tokenize(&main)
                    .ok()
                    .and_then(|tokens| parse(&mut tokens.into_iter(), 0).ok())
                    .is_some_and(|nodes| {
                        nodes
                            .iter()
                            .filter(|node| node.is("http"))
                            .flat_map(|node| node.children.as_deref().unwrap_or_default())
                            .any(|node| {
                                node.is("include")
                                    && node.words.get(1).is_some_and(|word| word == glob)
                            })
                    });
                if uses_directory {
                    if let Ok(files) = fs::read_dir(nginx_root.join(dir)) {
                        for path in files
                            .take(64)
                            .filter_map(Result::ok)
                            .map(|entry| entry.path())
                        {
                            if extension
                                && path.extension().and_then(|ext| ext.to_str()) != Some("conf")
                            {
                                continue;
                            }
                            if let Some(content) = read(&path, nginx_root, false) {
                                nginx(&content, &digest(&content), &mut hosts);
                            }
                        }
                    }
                }
            }
        }
    }
    let apache_root = Path::new("/etc/apache2");
    if active("apache2.service") {
        if let Some(main) = read(&apache_root.join("apache2.conf"), apache_root, true) {
            let sites = main.lines().any(|line| {
                let words: Vec<_> = line.split_ascii_whitespace().collect();
                words.len() == 2
                    && words[0].eq_ignore_ascii_case("IncludeOptional")
                    && words[1] == "sites-enabled/*.conf"
            });
            if sites {
                if let Ok(files) = fs::read_dir(apache_root.join("sites-enabled")) {
                    for path in files
                        .take(64)
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                    {
                        if path.extension().and_then(|ext| ext.to_str()) != Some("conf") {
                            continue;
                        }
                        if let Some(content) = read(&path, apache_root, false) {
                            apache(&content, &digest(&content), &mut hosts);
                        }
                    }
                }
            }
        }
    }
    hosts.into_iter().collect()
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_explicit_names_without_exporting_config() {
        let mut hosts = BTreeSet::new();
        let content = "server { listen [::]:443 ssl; server_name Example.test www.example.test *.example.test; include /etc/letsencrypt/options-ssl-nginx.conf; }";
        nginx(content, &digest(content), &mut hosts);
        let content = "<VirtualHost *:8443>\n ServerName example.test\n ServerAlias api.example.test *.example.test\n SSLEngine on\n</VirtualHost>";
        apache(content, &digest(content), &mut hosts);
        assert_eq!(hosts.len(), 4);
        assert!(hosts
            .iter()
            .all(|item| item.tls && item.fingerprint.len() == 64));
        let result = serde_json::to_string(&hosts).unwrap();
        assert!(!result.contains("letsencrypt"));
        assert!(!result.contains('*'));
        assert!(result.contains("api.example.test"));
    }
}
