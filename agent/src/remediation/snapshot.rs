use std::{collections::BTreeMap, path::{Path, PathBuf}};

use super::nginx_clickjacking::LocalTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct FileSnapshot {
    pub path: PathBuf,
    pub existed: bool,
    pub previous_bytes: Option<Vec<u8>>,
}

/// Abstract host operations (direct process `Command::args` execution without any shell,
/// config file snapshotting, and SSH listening port detection) allowing 100% deterministic
/// unit tests on Windows & Linux plus native OS execution on Ubuntu/Debian/RHEL/Amazon Linux.
pub trait HostOps: Send + Sync {
    fn run_command(&mut self, bin: &str, args: &[&str]) -> Result<CommandOutput, String>;
    fn read_file_bytes(&self, path: &Path) -> Result<Option<Vec<u8>>, String>;
    fn write_file_atomic(&mut self, path: &Path, content: &[u8]) -> Result<(), String>;
    fn remove_file_if_exists(&mut self, path: &Path) -> Result<(), String>;
    fn detect_ssh_ports(&self) -> Vec<u16>;
    fn nginx_target(&self, _hostname: &str) -> Result<LocalTarget, String> {
        Err("no local Nginx target".into())
    }
    fn lock_nginx_config(&self) -> Result<Option<std::fs::File>, String> {
        Ok(None)
    }
    fn nginx_https_headers(&mut self, _hostname: &str, _port: u16) -> Result<BTreeMap<String, Vec<String>>, String> {
        Err("cannot probe Nginx target".into())
    }
    fn nginx_validate(&mut self) -> bool {
        self.run_command("systemctl", &["start", "kawalops-nginx-validate.service"]).is_ok_and(|out| out.success)
    }
    fn nginx_reload(&mut self) -> bool {
        self.run_command("systemctl", &["reload", "nginx.service"]).is_ok_and(|out| out.success)
    }
}

pub fn capture_snapshot(host: &dyn HostOps, path: &Path) -> Result<FileSnapshot, String> {
    if crate::safe_fs_reader::denied(path) {
        return Err(format!("Denied path `{}` blocked by hardcoded deny-list", path.display()));
    }
    let existing = host.read_file_bytes(path)?;
    Ok(FileSnapshot {
        path: path.to_path_buf(),
        existed: existing.is_some(),
        previous_bytes: existing,
    })
}

pub fn restore_snapshot(host: &mut dyn HostOps, snap: &FileSnapshot) -> Result<(), String> {
    if snap.existed {
        if let Some(ref bytes) = snap.previous_bytes {
            host.write_file_atomic(&snap.path, bytes)?;
        }
    } else {
        host.remove_file_if_exists(&snap.path)?;
    }
    Ok(())
}

/// Native Linux host executor enforcing direct binary `Command::new(bin).args(args)`
/// (ZERO `sh -c`, ZERO shell interpolation) and hardcoded `SafeFsReader` deny-list.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct SystemHostOps;

#[cfg(target_os = "linux")]
impl HostOps for SystemHostOps {
    fn lock_nginx_config(&self) -> Result<Option<std::fs::File>, String> {
        use std::os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}};
        let state = std::fs::symlink_metadata("/var/lib/kawalops-agent")
            .map_err(|_| "Cannot inspect agent state directory".to_string())?;
        if !state.is_dir() || state.mode() & 0o077 != 0 {
            return Err("Agent state must be a private directory".into());
        }
        let file = std::fs::OpenOptions::new().write(true).create(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/var/lib/kawalops-agent/.nginx-remediation.lock")
            .map_err(|_| "Cannot open Nginx remediation lock".to_string())?;
        // The descriptor remains open until the playbook returns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("Nginx remediation lock is held".into());
        }
        let metadata = file.metadata().map_err(|_| "Cannot inspect lock file".to_string())?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err("Invalid Nginx remediation lock file".into());
        }
        if metadata.uid() == 0 && state.uid() != 0
            && unsafe { libc::fchown(file.as_raw_fd(), state.uid(), state.gid()) } != 0 {
            return Err("Cannot set ownership of Nginx remediation lock".into());
        }
        Ok(Some(file))
    }
    fn nginx_target(&self, hostname: &str) -> Result<LocalTarget, String> {
        super::nginx_clickjacking::local::targets().remove(hostname)
            .ok_or_else(|| "Nginx local binding is unavailable".into())
    }

    fn nginx_https_headers(&mut self, hostname: &str, port: u16) -> Result<BTreeMap<String, Vec<String>>, String> {
        super::nginx_clickjacking::local::probe(hostname, port)
    }

    fn run_command(&mut self, bin: &str, args: &[&str]) -> Result<CommandOutput, String> {
        // Reject any binary outside the hardcoded OS binary set
        if !matches!(
            bin,
            "apt-get" | "dnf" | "dpkg-query" | "rpm" | "sshd" | "nginx" | "ufw" | "firewall-cmd" | "systemctl"
        ) {
            return Err(format!("Binary `{bin}` is not allowlisted"));
        }

        let mut cmd = std::process::Command::new(bin);
        cmd.args(args);
        if bin == "apt-get" {
            cmd.env("DEBIAN_FRONTEND", "noninteractive");
        }
        let output = cmd
            .output()
            .map_err(|e| format!("failed spawning `{bin}`: {e}"))?;

        Ok(CommandOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    fn read_file_bytes(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        if path.parent() == Some(Path::new(super::nginx_clickjacking::MANAGED_DIRECTORY)) {
            return super::nginx_clickjacking::local::read_snippet(path).map(Some);
        }
        if crate::safe_fs_reader::denied(path) {
            return Err("Blocked by hardcoded file deny-list".to_string());
        }
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.to_string()),
        }
    }

    fn write_file_atomic(&mut self, path: &Path, content: &[u8]) -> Result<(), String> {
        if path.parent() == Some(Path::new(super::nginx_clickjacking::MANAGED_DIRECTORY)) {
            return super::nginx_clickjacking::local::write_snippet(path, content);
        }
        if crate::safe_fs_reader::denied(path) {
            return Err("Blocked write by hardcoded file deny-list".to_string());
        }
        let Some(parent) = path.parent() else {
            return Err("target config path missing parent".to_string());
        };
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let tmp = parent.join(format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("conf"),
            std::process::id()
        ));
        std::fs::write(&tmp, content).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn remove_file_if_exists(&mut self, path: &Path) -> Result<(), String> {
        if crate::safe_fs_reader::denied(path) {
            return Err("Blocked remove by hardcoded file deny-list".to_string());
        }
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.to_string()),
        }
    }

    fn detect_ssh_ports(&self) -> Vec<u16> {
        let mut ports = vec![22];
        if let Ok(cfg) = std::fs::read_to_string("/etc/ssh/sshd_config") {
            for port in parse_sshd_config_ports(&cfg) {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
        if let Ok(proc_tcp) = std::fs::read_to_string("/proc/net/tcp") {
            for p in parse_proc_net_listening_ports(&proc_tcp) {
                // Keep known SSH daemon ports if sshd_config didn't explicitly list them
                if p == 22 && !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
        ports
    }
}

pub fn parse_sshd_config_ports(config: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in config.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
            if key.eq_ignore_ascii_case("Port") {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        ports.push(p);
                    }
                }
            }
        }
    }
    ports
}

pub fn parse_proc_net_listening_ports(contents: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[3] == "0A" {
            // LISTEN state = 0A; local_address = hex_ip:hex_port
            if let Some((_, hex_port)) = cols[1].split_once(':') {
                if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                    if port > 0 && !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
    }
    ports
}
