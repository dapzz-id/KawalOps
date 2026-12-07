#[cfg(target_os = "linux")]
use std::io;
#[cfg(any(test, target_os = "linux"))]
use std::path::{Component, Path};

pub struct SafeFsReader;

#[cfg(any(test, target_os = "linux"))]
fn denied(path: &Path) -> bool {
    const PREFIXES: &[&str] = &[
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/var/lib/postgresql",
        "/var/lib/mysql",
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

#[cfg(target_os = "linux")]
fn violation() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "agent file access denied")
}

impl SafeFsReader {
    /// Only fixed collection inputs are eligible. Application files and customer data
    /// are outside this set regardless of their names or extensions.
    #[cfg(target_os = "linux")]
    pub fn read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        use std::io::Read;

        const INPUTS: &[&str] = &[
            "/proc/stat",
            "/proc/meminfo",
            "/proc/diskstats",
            "/etc/os-release",
            "/usr/lib/os-release",
            "/var/lib/dpkg/status",
            "/etc/ssh/sshd_config",
            "/etc/login.defs",
            "/etc/pam.d/common-password",
            "/etc/pam.d/system-auth",
            "/etc/security/pwquality.conf",
        ];
        let allowed = |candidate: &Path| INPUTS.iter().any(|input| candidate == Path::new(input));
        let mut file = Self::open(path, allowed)?;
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

    #[cfg(target_os = "linux")]
    fn open(path: &Path, allowed: impl Fn(&Path) -> bool) -> io::Result<std::fs::File> {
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
        let mut handle = std::fs::File::open("/")?;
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
            handle = unsafe { std::fs::File::from_raw_fd(fd) };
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
    fn denies_sensitive_paths() {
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
            "/home/test/.aws/credentials",
            "/home/test/.gcp/config",
            "/home/test/.config/gcloud/credentials.db",
        ] {
            assert!(denied(Path::new(path)), "{path}");
        }
        assert!(!denied(Path::new("/etc/ssh/sshd_config")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn denies_symlink_to_sensitive_fixture() {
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
    }
}
