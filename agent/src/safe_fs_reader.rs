use std::path::{Component, Path};
#[cfg(target_os = "linux")]
use std::{
    fs::File,
    io::{self, BufReader, Read},
};

pub struct SafeFsReader;

pub fn denied(path: &Path) -> bool {
    const PREFIXES: &[&str] = &[
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/var/lib/postgresql",
        "/var/lib/mysql",
        "/var/lib/mariadb",
        "/var/lib/mongodb",
        "/var/lib/redis",
    ];
    PREFIXES.iter().any(|prefix| path.starts_with(prefix))
        || path.components().any(|component| match component {
            Component::Normal(name) => {
                let name = name.to_string_lossy().to_ascii_lowercase();
                matches!(
                    name.as_str(),
                    ".ssh" | ".aws" | ".gcp" | ".azure" | "gcloud"
                ) || name.starts_with(".env.")
                    || [".env", ".pem", ".key"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
            }
            _ => false,
        })
}

#[cfg(any(test, target_os = "linux"))]
pub fn allowed_collection_input(candidate: &Path) -> bool {
    const INPUTS: &[&str] = &[
        "/proc/stat",
        "/proc/meminfo",
        "/proc/loadavg",
        "/proc/diskstats",
        "/proc/net/ip_tables_names",
        "/etc/os-release",
        "/usr/lib/os-release",
        "/etc/redhat-release",
        "/etc/system-release",
        "/var/lib/dpkg/status",
        "/etc/ssh/sshd_config",
        "/etc/login.defs",
        "/etc/pam.d/common-password",
        "/etc/pam.d/system-auth",
        "/etc/security/pwquality.conf",
        "/etc/ufw/ufw.conf",
        "/etc/firewalld/firewalld.conf",
        "/etc/nftables.conf",
    ];

    if INPUTS.iter().any(|input| candidate == Path::new(input)) {
        return true;
    }

    is_proc_comm(candidate)
        || is_own_proc_net_iptables_names(candidate)
        || is_sshd_dropin_conf(candidate)
        || is_system_python_metadata(candidate)
}

#[cfg(any(test, target_os = "linux"))]
/// Linux `/proc/net` is a kernel symlink to `self/net`, so `canonicalize()` resolves
/// `/proc/net/ip_tables_names` to `/proc/<own_pid>/net/ip_tables_names`.
fn is_own_proc_net_iptables_names(path: &Path) -> bool {
    let own_pid = std::process::id().to_string();
    let mut comps = path.components();
    matches!(
        (
            comps.next(),
            comps.next(),
            comps.next(),
            comps.next(),
            comps.next(),
            comps.next()
        ),
        (
            Some(Component::RootDir),
            Some(Component::Normal(proc_dir)),
            Some(Component::Normal(pid)),
            Some(Component::Normal(net_dir)),
            Some(Component::Normal(file_name)),
            None
        ) if proc_dir == "proc"
            && pid.to_str() == Some(own_pid.as_str())
            && net_dir == "net"
            && file_name == "ip_tables_names"
    )
}

#[cfg(any(test, target_os = "linux"))]
fn is_proc_comm(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next(), comps.next(), comps.next(), comps.next()),
        (
            Some(Component::RootDir),
            Some(Component::Normal(proc_dir)),
            Some(Component::Normal(pid)),
            Some(Component::Normal(comm)),
            None
        ) if proc_dir == "proc"
            && !pid.is_empty()
            && pid.to_string_lossy().bytes().all(|b| b.is_ascii_digit())
            && comm == "comm"
    )
}

#[cfg(any(test, target_os = "linux"))]
fn is_sshd_dropin_conf(path: &Path) -> bool {
    let parent = Path::new("/etc/ssh/sshd_config.d");
    path.parent() == Some(parent)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| !name.is_empty() && name.ends_with(".conf"))
}

#[cfg(any(test, target_os = "linux"))]
fn is_system_python_metadata(path: &Path) -> bool {
    let comps: Vec<&str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if !path.has_root() && !path.starts_with("/") {
        return false;
    }
    match comps.as_slice() {
        ["usr", "lib", py, "dist-packages", dist_info, "METADATA"]
        | ["usr", "local", "lib", py, "dist-packages", dist_info, "METADATA"] => {
            py.starts_with("python") && dist_info.ends_with(".dist-info")
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn violation() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "agent file access denied")
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSecurityMetadata {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub is_symlink: bool,
}

impl SafeFsReader {
    /// The installer writes only public metadata to this fixed, root-owned path.
    #[cfg(target_os = "linux")]
    pub fn read_ssh_host_profile(path: &Path) -> io::Result<Vec<u8>> {
        Self::read_remediation_input(
            path, |input| input == Path::new("/etc/kawalops-agent/ssh-host.json"), 512, true,
        )
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn read_remediation_input(
        path: &Path,
        allowed: impl Fn(&Path) -> bool,
        limit: usize,
        root_owned: bool,
    ) -> io::Result<Vec<u8>> {
        use std::os::unix::fs::MetadataExt;
        let file = Self::open(path, allowed)?;
        let meta = file.metadata()?;
        if (root_owned && meta.uid() != 0) || meta.mode() & 0o022 != 0 || meta.len() > limit as u64 {
            return Err(violation());
        }
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(violation());
        }
        Ok(bytes)
    }
    /// Only fixed collection inputs are eligible. Application files and customer data
    /// are outside this set regardless of their names or extensions.
    #[cfg(target_os = "linux")]
    pub fn read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        let mut file = Self::open(path, allowed_collection_input)?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "collection input exceeds limit",
            ));
        }
        Ok(bytes)
    }

    /// Streams an allowlisted file through `SafeFsReader::open` without buffering large
    /// package databases (such as `/var/lib/dpkg/status`) wholly in memory.
    #[cfg(target_os = "linux")]
    pub fn open_buffered(path: &Path, limit: u64) -> io::Result<BufReader<io::Take<File>>> {
        let file = Self::open(path, allowed_collection_input)?;
        Ok(BufReader::with_capacity(16 * 1024, file.take(limit)))
    }

    /// Reads ONLY filesystem metadata (`lstat` / `symlink_metadata`) for critical CIS
    /// permission checks without ever opening or reading file bytes (e.g. `/etc/shadow`).
    #[cfg(target_os = "linux")]
    pub fn metadata_only(path: &Path) -> io::Result<Option<FileSecurityMetadata>> {
        use std::os::unix::fs::MetadataExt;

        const CRITICAL_METADATA_PATHS: &[&str] = &[
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/ssh/sshd_config",
        ];
        if !CRITICAL_METADATA_PATHS
            .iter()
            .any(|allowed_path| path == Path::new(allowed_path))
        {
            return Err(violation());
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(FileSecurityMetadata {
                uid: meta.uid(),
                gid: meta.gid(),
                mode: meta.mode(),
                is_symlink: meta.file_type().is_symlink(),
            })),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    #[cfg(target_os = "linux")]
    fn open(path: &Path, allowed: impl Fn(&Path) -> bool) -> io::Result<File> {
        use std::{
            ffi::CString,
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::ffi::OsStrExt,
            },
        };

        if denied(path) || !allowed(path) {
            return Err(violation());
        }
        let canonical = path.canonicalize()?;
        if denied(&canonical) || !allowed(&canonical) {
            return Err(violation());
        }
        let mut handle = File::open("/")?;
        let mut components = canonical
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .peekable();
        while let Some(name) = components.next() {
            let name = CString::new(name.as_bytes()).map_err(|_| violation())?;
            let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
            if components.peek().is_some() {
                flags |= libc::O_DIRECTORY;
            }
            // Walk from a pinned parent directory, rejecting symlinks even after canonicalization.
            let fd = unsafe { libc::openat(handle.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // openat transferred ownership of a new descriptor.
            handle = unsafe { File::from_raw_fd(fd) };
        }
        if !handle.metadata()?.is_file() {
            return Err(violation());
        }
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_sensitive_paths_and_disallows_non_collection_inputs() {
        for path in [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/admin",
            "/home/test/.ssh/config",
            "/app/.env",
            "/app/prod.env",
            "/app/.env.local",
            "/app/cert.pem",
            "/app/priv.key",
            "/var/lib/postgresql/data",
            "/var/lib/mysql/data",
            "/var/lib/mariadb/data",
            "/var/lib/mongodb/db",
            "/var/lib/redis/dump.rdb",
            "/home/test/.aws/credentials",
            "/home/test/.gcp/config",
            "/home/test/.config/gcloud/credentials.db",
        ] {
            assert!(denied(Path::new(path)), "expected denied: {path}");
        }

        // Sensitive procfs / arbitrary app files must NEVER be allowlisted
        assert!(!allowed_collection_input(Path::new("/proc/123/environ")));
        assert!(!allowed_collection_input(Path::new("/proc/123/cmdline")));
        assert!(!allowed_collection_input(Path::new("/etc/shadow")));
        assert!(!allowed_collection_input(Path::new("/var/www/app/config.php")));
        assert!(!allowed_collection_input(Path::new(
            "/etc/ssh/sshd_config.d/secret.env"
        )));

        // Safe collection inputs are permitted unless denied
        assert!(!denied(Path::new("/etc/ssh/sshd_config")));
        assert!(allowed_collection_input(Path::new("/etc/ssh/sshd_config")));
        assert!(allowed_collection_input(Path::new("/proc/1234/comm")));
        assert!(allowed_collection_input(Path::new("/proc/loadavg")));
        assert!(allowed_collection_input(Path::new("/proc/net/ip_tables_names")));

        let own_pid = std::process::id();
        let own_iptables = format!("/proc/{own_pid}/net/ip_tables_names");
        let other_iptables = format!("/proc/{}/net/ip_tables_names", own_pid.saturating_add(1));
        let own_net_tcp = format!("/proc/{own_pid}/net/tcp");
        assert!(!denied(Path::new(&own_iptables)));
        assert!(allowed_collection_input(Path::new(&own_iptables)));
        assert!(!allowed_collection_input(Path::new(&other_iptables)));
        assert!(!allowed_collection_input(Path::new(&own_net_tcp)));

        assert!(allowed_collection_input(Path::new(
            "/etc/ssh/sshd_config.d/99-hardening.conf"
        )));
        assert!(allowed_collection_input(Path::new(
            "/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA"
        )));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn denies_symlink_to_sensitive_fixture_and_shadow_read() {
        use std::{fs, os::unix::fs::symlink};

        let dir = std::env::temp_dir().join(format!("kawalops-reader-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let secret = dir.join("fixture.env");
        let alias = dir.join("allowed");
        fs::write(&secret, "synthetic test data").unwrap();
        symlink(&secret, &alias).unwrap();
        let result = SafeFsReader::open(&alias, |path| path.starts_with(&dir));
        fs::remove_file(alias).unwrap();
        fs::remove_file(secret).unwrap();
        fs::remove_dir(dir).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

        let shadow_read = SafeFsReader::read(Path::new("/etc/shadow"), 1024);
        assert_eq!(shadow_read.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
