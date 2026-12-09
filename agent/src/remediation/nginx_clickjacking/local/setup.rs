use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    os::unix::fs::{chown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use crate::remediation::snapshot::{HostOps, SystemHostOps};
use sha2::Digest;

use super::{
    managed_path, nginx_config_path, parse_hosts, probe, read_snippet, safe_vhost, valid_hostname,
    ConfigReader, SafeFsReader, CONFIG, EMPTY_SNIPPET, HOSTS, MANAGED_DIRECTORY,
};

#[derive(PartialEq, Eq)]
struct FileChange {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    content: Vec<u8>,
    gid: u32,
    mode: u32,
}

impl FileChange {
    fn apply(&self) -> io::Result<()> {
        if self.previous.as_ref() == Some(&self.content) {
            return Ok(());
        }
        self.replace(&self.content)
    }

    fn rollback(&self) -> io::Result<()> {
        if let Some(previous) = &self.previous {
            self.replace(previous)
        } else {
            fs::remove_file(&self.path)
        }
    }

    fn replace(&self, bytes: &[u8]) -> io::Result<()> {
        let parent = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let basename = self.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let temporary = parent.join(format!(
            ".kawalops-{}-{}",
            std::process::id(),
            basename.to_string_lossy()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(bytes)?;
            chown(&temporary, Some(0), Some(self.gid))?;
            file.set_permissions(fs::Permissions::from_mode(self.mode))?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

#[derive(PartialEq, Eq)]
struct SetupPlan {
    origin_file: Option<FileChange>,
    snippet: Option<FileChange>,
    registry: FileChange,
    topology: [u8; 32],
}

fn file_metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_file()
                && meta.uid() == 0
                && meta.nlink() == 1
                && meta.mode() & 0o022 == 0 =>
        {
            Ok(Some(meta))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(format!(
            "Berkas tidak aman untuk diubah: {}",
            path.display()
        )),
    }
}

fn scan<'a>(
    prospective_file: Option<(&'a Path, &'a [u8])>,
    prospective_snippet: Option<&'a Path>,
) -> Result<(ConfigReader<'a>, Vec<super::Directive>), String> {
    let mut reader = ConfigReader {
        prospective_file,
        prospective_snippet,
        ..Default::default()
    };
    let roots = reader.read(Path::new(CONFIG), 0).map_err(|()| {
        "Topologi Nginx tidak dapat diperiksa dengan aman. Siapkan virtual host secara manual sesuai runbook.".to_owned()
    })?;
    Ok((reader, roots))
}

fn plan(hostname: &str, port: u16) -> Result<SetupPlan, String> {
    let registry_path = PathBuf::from(HOSTS);
    let config_dir = fs::symlink_metadata(registry_path.parent().ok_or("Invalid registry path")?)
        .map_err(|e| e.to_string())?;
    if !config_dir.is_dir() || config_dir.uid() != 0 || config_dir.mode() & 0o022 != 0 {
        return Err("Direktori konfigurasi agent harus dimiliki root.".into());
    }
    let registry_meta = file_metadata(&registry_path)?;
    let registry_previous = registry_meta
        .as_ref()
        .map(|_| {
            SafeFsReader::read_remediation_input(&registry_path, |p| p == registry_path, 8192, true)
        })
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut registry_content = registry_previous.clone().unwrap_or_default();
    let entries =
        parse_hosts(&registry_content).map_err(|()| "Daftar origin lokal tidak valid.")?;
    match entries.get(hostname) {
        Some(existing) if *existing != port => {
            return Err("Origin sudah terdaftar dengan port berbeda.".into())
        }
        Some(_) => {}
        None if entries.len() >= 24 => {
            return Err("Daftar origin lokal sudah mencapai 24 hostname.".into())
        }
        None => {
            if !registry_content.is_empty() && !registry_content.ends_with(b"\n") {
                registry_content.push(b'\n');
            }
            registry_content.extend_from_slice(format!("{hostname} {port}\n").as_bytes());
            if registry_content.len() > 8192 {
                return Err("Daftar origin lokal melebihi ukuran yang didukung.".into());
            }
        }
    }
    let registry = FileChange {
        path: registry_path,
        previous: registry_previous,
        content: registry_content,
        gid: registry_meta
            .as_ref()
            .map_or(config_dir.gid(), std::fs::Metadata::gid),
        mode: registry_meta
            .as_ref()
            .map_or(0o640, |meta| meta.mode() & 0o777),
    };

    let snippet_path = managed_path(hostname);
    let snippet_text = snippet_path.to_str().ok_or("Invalid snippet path")?;
    // An installed managed snippet can be owned by the agent after a successful repair.
    let needs_snippet = match fs::symlink_metadata(&snippet_path) {
        Ok(_) => {
            read_snippet(&snippet_path)?;
            false
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.to_string()),
    };
    let missing = needs_snippet.then_some(snippet_path.as_path());
    let (reader, roots) = scan(None, missing)?;
    let topology = reader.digest.finalize().into();
    let mut origin_file = None;
    if !safe_vhost(&roots, hostname, port, snippet_text) {
        for path in reader.sources {
            let before =
                SafeFsReader::read_remediation_input(&path, nginx_config_path, 128 * 1024, true)
                    .map_err(|e| e.to_string())?;
            let before_text = std::str::from_utf8(&before).map_err(|e| e.to_string())?;
            for (offset, indent) in
                super::super::topology::managed_include_offsets(before_text, hostname)
            {
                let mut after = before.clone();
                let line = format!("{indent}include {snippet_text};\n");
                after.splice(offset..offset, line.bytes());
                if scan(Some((&path, &after)), missing).is_ok_and(|(_, prospective)| {
                    safe_vhost(&prospective, hostname, port, snippet_text)
                }) {
                    if origin_file.is_some() {
                        return Err("Lebih dari satu konfigurasi cocok untuk origin.".into());
                    }
                    let meta =
                        file_metadata(&path)?.ok_or("Konfigurasi Nginx berubah saat diperiksa.")?;
                    origin_file = Some(FileChange {
                        path: path.clone(),
                        previous: Some(before.clone()),
                        content: after,
                        gid: meta.gid(),
                        mode: meta.mode() & 0o777,
                    });
                }
            }
        }
        if origin_file.is_none() {
            return Err("Tidak ditemukan virtual host HTTPS khusus hostname ini dengan topologi header yang aman.".into());
        }
    }
    let snippet = needs_snippet.then_some(FileChange {
        path: snippet_path,
        previous: None,
        content: EMPTY_SNIPPET.to_vec(),
        gid: config_dir.gid(),
        mode: 0o640,
    });
    Ok(SetupPlan {
        origin_file,
        snippet,
        registry,
        topology,
    })
}

pub fn prepare_origin(hostname: &str, port: u16) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 || !valid_hostname(hostname) || port == 0 {
        return Err("Setup Nginx memerlukan root lokal dan hostname HTTPS yang valid.".into());
    }
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "Konfirmasi harus dilakukan dari terminal lokal interaktif.")?;
    validate_nginx_service()?;
    let preview = plan(hostname, port)?;
    if preview.origin_file.is_none()
        && preview.snippet.is_none()
        && preview.registry.previous.as_ref() == Some(&preview.registry.content)
    {
        writeln!(tty, "Origin {hostname}:{port} sudah diizinkan.").map_err(|e| e.to_string())?;
        return Ok(());
    }
    probe(hostname, port)?;
    writeln!(tty, "Siapkan origin Nginx {hostname}:{port}.").map_err(|e| e.to_string())?;
    for change in preview
        .snippet
        .iter()
        .chain(preview.origin_file.iter())
        .chain([&preview.registry])
    {
        if change.previous.as_ref() != Some(&change.content) {
            writeln!(tty, "  {}", change.path.display()).map_err(|e| e.to_string())?;
        }
    }
    write!(
        tty,
        "Ketik ya untuk mengubah berkas di atas dan reload Nginx: "
    )
    .map_err(|e| e.to_string())?;
    tty.flush().map_err(|e| e.to_string())?;
    let mut response = String::new();
    BufReader::new(&tty)
        .read_line(&mut response)
        .map_err(|e| e.to_string())?;
    if response.trim() != "ya" {
        return Err("Konfirmasi ditolak. Konfigurasi Nginx tetap.".into());
    }

    let _lock = SystemHostOps.lock_nginx_config()?;
    validate_nginx_service()?;
    if plan(hostname, port)? != preview {
        return Err(
            "Konfigurasi berubah setelah pratinjau. Jalankan kembali perintah setup.".into(),
        );
    }
    let directory = Path::new(MANAGED_DIRECTORY);
    let created_directory = match fs::symlink_metadata(directory) {
        Ok(meta) if meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o002 == 0 => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o750)
                .create(directory)
                .map_err(|e| e.to_string())?;
            if let Err(error) = chown(directory, Some(0), Some(preview.registry.gid))
                .and_then(|_| fs::set_permissions(directory, fs::Permissions::from_mode(0o750)))
            {
                let _ = fs::remove_dir(directory);
                return Err(error.to_string());
            }
            true
        }
        _ => return Err("Direktori snippet Nginx tidak aman.".into()),
    };
    let mut applied = Vec::new();
    let mut reload_attempted = false;
    let result = (|| {
        for change in preview
            .snippet
            .iter()
            .chain(preview.origin_file.iter())
            .chain([&preview.registry])
        {
            if change.previous.as_ref() != Some(&change.content) {
                change.apply().map_err(|e| e.to_string())?;
                applied.push(change);
            }
        }
        if !nginx_test() {
            return Err("nginx -t gagal.".into());
        }
        reload_attempted = true;
        if !nginx_reload() {
            return Err("Reload Nginx gagal.".into());
        }
        probe(hostname, port)?;
        Ok::<(), String>(())
    })();
    if let Err(error) = result {
        let mut restored = true;
        for change in applied.into_iter().rev() {
            restored &= change.rollback().is_ok();
        }
        if created_directory {
            restored &= fs::remove_dir(directory).is_ok();
        }
        restored &= nginx_test() && (!reload_attempted || nginx_reload());
        let state = if restored {
            "Konfigurasi semula dipulihkan."
        } else {
            "Pemulihan belum terverifikasi. Periksa Nginx secara lokal."
        };
        return Err(format!("{error} {state}"));
    }
    writeln!(
        tty,
        "Origin {hostname}:{port} siap. Tunggu heartbeat lalu pilih Hubungkan origin."
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn validate_nginx_service() -> Result<(), String> {
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", "nginx.service"])
        .status()
        .is_ok_and(|status| status.success());
    let default_unit = Command::new("systemctl")
        .args(["show", "--property=ExecStart", "--value", "nginx.service"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .is_some_and(|unit| {
            unit.contains("path=/usr/sbin/nginx ")
                && !unit
                    .split_ascii_whitespace()
                    .any(|arg| arg.starts_with("-c") || arg.starts_with("-p"))
        });
    let default_config = Command::new("/usr/sbin/nginx")
        .arg("-V")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stderr).ok())
        .is_some_and(|version| {
            version
                .split_ascii_whitespace()
                .any(|arg| arg.trim_matches(['\'', '"']) == "--conf-path=/etc/nginx/nginx.conf")
        });
    if active && default_unit && default_config {
        Ok(())
    } else {
        Err("Setup otomatis memerlukan nginx.service aktif dengan konfigurasi default /etc/nginx/nginx.conf.".into())
    }
}

fn nginx_test() -> bool {
    Command::new("/usr/sbin/nginx")
        .args(["-t", "-c", CONFIG])
        .status()
        .is_ok_and(|s| s.success())
}

fn nginx_reload() -> bool {
    Command::new("systemctl")
        .args(["reload", "nginx.service"])
        .status()
        .is_ok_and(|s| s.success())
}
