pub mod platform;
pub mod safe_fs_reader;
pub mod sbom_diff;

pub fn validate_readonly_args<I>(args: I) -> Result<(), &'static str>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut saw_flag = false;
    for arg in args {
        if arg.as_ref() != "--mode=readonly" || saw_flag {
            return Err("only --mode=readonly is supported");
        }
        saw_flag = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_readonly_args;

    #[test]
    fn rejects_non_readonly_or_remediation_flags() {
        assert!(validate_readonly_args::<[&str; 0]>([]).is_ok());
        assert!(validate_readonly_args(["--mode=readonly"]).is_ok());
        assert!(validate_readonly_args(["--mode=remediate-allowlisted"]).is_err());
        assert!(validate_readonly_args(["--mode=readonly", "--shell"]).is_err());
    }

    #[test]
    fn installer_and_systemd_unit_lock_readonly_and_30mb_cap() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let unit = std::fs::read_to_string(root.join("installer/kawalops-agent.service"))
            .expect("systemd service unit");
        assert!(unit.contains("ExecStart=/usr/local/bin/kawalops-agent --mode=readonly"));
        assert!(unit.contains("MemoryMax=30M"));
        assert!(unit.contains("User=kawalops-agent"));
        assert!(unit.contains("CapabilityBoundingSet=CAP_DAC_READ_SEARCH"));

        let installer = std::fs::read_to_string(root.join("installer/install-kawalops-agent.sh"))
            .expect("installer script");
        assert!(installer.contains("openssl pkeyutl -verify"));
        assert!(installer.contains("sha256sum"));
        assert!(installer.contains("--mode=readonly"));
        assert!(!installer.contains("--mode=remediate-allowlisted"));
    }
}
