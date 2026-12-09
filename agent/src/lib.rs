#[cfg(any(target_os = "linux", test))]
pub mod domain_inventory;
pub mod managed_ssh;
pub mod platform;
pub mod remediation;
pub mod safe_fs_reader;
pub mod sbom_diff;

pub use remediation::AgentRunMode;

/// Parses local CLI runtime mode flags.
/// Default installation and empty args ALWAYS run in strict `--mode=readonly`.
/// `--mode=remediate-allowlisted` is strictly local CLI opt-in (never remote/env-driven).
pub fn parse_agent_mode_args<I>(args: I) -> Result<AgentRunMode, &'static str>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut selected: Option<AgentRunMode> = None;
    for arg in args {
        let mode = match arg.as_ref() {
            "--mode=readonly" => AgentRunMode::ReadOnly,
            "--mode=remediate-allowlisted" => AgentRunMode::RemediateAllowlisted,
            _ => {
                return Err(
                    "only --mode=readonly (default) or local opt-in --mode=remediate-allowlisted are permitted",
                )
            }
        };
        if selected.is_some() {
            return Err("duplicate --mode flag is not permitted");
        }
        selected = Some(mode);
    }
    Ok(selected.unwrap_or(AgentRunMode::ReadOnly))
}

#[cfg(test)]
mod tests {
    use super::{parse_agent_mode_args, AgentRunMode};

    #[test]
    fn parses_readonly_default_and_local_remediate_opt_in_while_rejecting_shell_flags() {
        assert_eq!(
            parse_agent_mode_args::<[&str; 0]>([]),
            Ok(AgentRunMode::ReadOnly)
        );
        assert_eq!(
            parse_agent_mode_args(["--mode=readonly"]),
            Ok(AgentRunMode::ReadOnly)
        );
        assert_eq!(
            parse_agent_mode_args(["--mode=remediate-allowlisted"]),
            Ok(AgentRunMode::RemediateAllowlisted)
        );
        assert!(parse_agent_mode_args(["--mode=readonly", "--shell"]).is_err());
        assert!(parse_agent_mode_args(["--mode=readonly", "--mode=remediate-allowlisted"]).is_err());
        assert!(parse_agent_mode_args(["--mode=remote-shell"]).is_err());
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
        assert!(installer.contains("Ketik ya"));
        assert!(installer.contains("ExecStart=/usr/local/bin/kawalops-agent --mode=readonly"));
        assert!(installer.contains("offer_local_execution"));
    }
}
