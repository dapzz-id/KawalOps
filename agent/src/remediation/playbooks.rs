use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::remediation::snapshot::{capture_snapshot, restore_snapshot, HostOps};
use super::nginx_clickjacking::{self, ClickjackingParams};

pub const SSHD_HARDEN_PATH: &str = "/etc/ssh/sshd_config.d/99-kawalops.conf";
pub const NGINX_HEADERS_PATH: &str = "/etc/nginx/conf.d/kawalops-security-headers.conf";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PkgUpgradeParams {
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshHardenParams {
    pub permit_root_login: bool,
    pub password_authentication: bool,
    pub max_auth_tries: u8,
    #[serde(default)]
    pub ssh_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NginxHeadersParams {
    pub enable_hsts: bool,
    pub x_frame_options: String,
    pub x_content_type_options: bool,
    pub referrer_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleParams {
    pub action: String,
    pub port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceRestartParams {
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybookSpec {
    PkgUpgrade(PkgUpgradeParams),
    SshHarden(SshHardenParams),
    NginxHeaders(NginxHeadersParams),
    NginxClickjacking(ClickjackingParams),
    FirewallRule(FirewallRuleParams),
    ServiceRestart(ServiceRestartParams),
}

impl PlaybookSpec {
    pub fn id(&self) -> &'static str {
        match self {
            Self::PkgUpgrade(_) => "pkg.upgrade",
            Self::SshHarden(_) => "ssh.harden",
            Self::NginxHeaders(_) | Self::NginxClickjacking(_) => "nginx.headers",
            Self::FirewallRule(_) => "firewall.rule",
            Self::ServiceRestart(_) => "service.restart",
        }
    }

    pub fn canonical_params_json(&self) -> String {
        match self {
            Self::PkgUpgrade(p) => serde_json::to_string(p).expect("serializable"),
            Self::SshHarden(p) => serde_json::to_string(p).expect("serializable"),
            Self::NginxHeaders(p) => serde_json::to_string(p).expect("serializable"),
            Self::NginxClickjacking(p) => serde_json::to_string(&serde_json::to_value(p).expect("serializable")).expect("serializable"),
            Self::FirewallRule(p) => serde_json::to_string(p).expect("serializable"),
            Self::ServiceRestart(p) => serde_json::to_string(p).expect("serializable"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookOutcome {
    pub status: &'static str, // "completed" | "rolled_back" | "rejected" | "failed"
    pub before_state: String,
    pub after_state: String,
    pub rollback_performed: bool,
    pub error_message: Option<String>,
}

pub fn parse_and_validate_playbook(playbook_id: &str, params: &Value) -> Result<PlaybookSpec, String> {
    match playbook_id {
        "pkg.upgrade" => {
            let mut parsed: PkgUpgradeParams = serde_json::from_value(params.clone())
                .map_err(|e| format!("invalid pkg.upgrade params: {e}"))?;
            if parsed.packages.is_empty() || parsed.packages.len() > 10 {
                return Err("pkg.upgrade requires 1..=10 packages".to_string());
            }
            for pkg in &mut parsed.packages {
                let clean = pkg.trim();
                if !is_valid_package_name(clean) {
                    return Err(format!("rejected disallowed package identifier `{clean}`"));
                }
                *pkg = clean.to_string();
            }
            Ok(PlaybookSpec::PkgUpgrade(parsed))
        }
        "ssh.harden" => {
            let parsed: SshHardenParams = serde_json::from_value(params.clone())
                .map_err(|e| format!("invalid ssh.harden params: {e}"))?;
            if parsed.permit_root_login {
                return Err("ssh.harden requires permit_root_login=false".to_string());
            }
            if !(1..=6).contains(&parsed.max_auth_tries) {
                return Err("max_auth_tries out of 1..=6 range".to_string());
            }
            if let Some(port) = parsed.ssh_port {
                if port != 22 && port < 1024 {
                    return Err("ssh_port must be 22 or >= 1024".to_string());
                }
            }
            Ok(PlaybookSpec::SshHarden(parsed))
        }
        "nginx.headers" => {
            if params.get("binding_id").is_some() {
                let parsed: ClickjackingParams = serde_json::from_value(params.clone())
                    .map_err(|_| "invalid clickjacking parameters".to_string())?;
                if !nginx_clickjacking::valid_hostname(&parsed.hostname)
                    || !nginx_clickjacking::valid_fingerprint(&parsed.config_fingerprint) {
                    return Err("invalid clickjacking target".into());
                }
                return Ok(PlaybookSpec::NginxClickjacking(parsed));
            }
            let mut parsed: NginxHeadersParams = serde_json::from_value(params.clone())
                .map_err(|e| format!("invalid nginx.headers params: {e}"))?;
            parsed.x_frame_options = parsed.x_frame_options.trim().to_ascii_uppercase();
            if !matches!(parsed.x_frame_options.as_str(), "DENY" | "SAMEORIGIN") {
                return Err("invalid x_frame_options".to_string());
            }
            if !parsed.x_content_type_options {
                return Err("x_content_type_options must be true".to_string());
            }
            parsed.referrer_policy = parsed.referrer_policy.trim().to_ascii_lowercase();
            if !matches!(
                parsed.referrer_policy.as_str(),
                "strict-origin-when-cross-origin" | "no-referrer" | "same-origin"
            ) {
                return Err("invalid referrer_policy".to_string());
            }
            Ok(PlaybookSpec::NginxHeaders(parsed))
        }
        "firewall.rule" => {
            let mut parsed: FirewallRuleParams = serde_json::from_value(params.clone())
                .map_err(|e| format!("invalid firewall.rule params: {e}"))?;
            parsed.action = parsed.action.trim().to_ascii_lowercase();
            parsed.protocol = parsed.protocol.trim().to_ascii_lowercase();
            if !matches!(parsed.action.as_str(), "deny" | "allow") {
                return Err("invalid firewall action".to_string());
            }
            if !matches!(parsed.protocol.as_str(), "tcp" | "udp") {
                return Err("invalid firewall protocol".to_string());
            }
            if parsed.port == 0 {
                return Err("invalid firewall port 0".to_string());
            }
            Ok(PlaybookSpec::FirewallRule(parsed))
        }
        "service.restart" => {
            let mut parsed: ServiceRestartParams = serde_json::from_value(params.clone())
                .map_err(|e| format!("invalid service.restart params: {e}"))?;
            parsed.service_name = parsed.service_name.trim().to_ascii_lowercase();
            if !matches!(parsed.service_name.as_str(), "ssh" | "sshd" | "nginx") {
                return Err("disallowed service_name".to_string());
            }
            Ok(PlaybookSpec::ServiceRestart(parsed))
        }
        other => Err(format!("playbook `{other}` not in hardcoded allowlist")),
    }
}

pub fn is_valid_package_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

pub fn execute_playbook_with_rollback(
    spec: &PlaybookSpec,
    host: &mut dyn HostOps,
) -> PlaybookOutcome {
    match spec {
        PlaybookSpec::SshHarden(p) => execute_ssh_harden(p, host),
        PlaybookSpec::NginxHeaders(p) => execute_nginx_headers(p, host),
        PlaybookSpec::NginxClickjacking(p) => nginx_clickjacking::execute(p, host),
        PlaybookSpec::FirewallRule(p) => execute_firewall_rule(p, host),
        PlaybookSpec::PkgUpgrade(p) => execute_pkg_upgrade(p, host),
        PlaybookSpec::ServiceRestart(p) => execute_service_restart(p, host),
    }
}

fn execute_ssh_harden(p: &SshHardenParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    let target = Path::new(SSHD_HARDEN_PATH);
    let snap = match capture_snapshot(host, target) {
        Ok(s) => s,
        Err(err) => {
            return PlaybookOutcome {
                status: "failed",
                before_state: "snapshot_error".to_string(),
                after_state: "unchanged".to_string(),
                rollback_performed: false,
                error_message: Some(err),
            }
        }
    };
    let before_state = snap
        .previous_bytes
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_else(|| "<absent>".to_string());

    let mut content = format!(
        "# Managed by KawalOps Safe Remediation (ssh.harden)\nPermitRootLogin no\nPasswordAuthentication {}\nMaxAuthTries {}\n",
        if p.password_authentication { "yes" } else { "no" },
        p.max_auth_tries
    );
    if let Some(port) = p.ssh_port {
        content.push_str(&format!("Port {port}\n"));
    }

    if let Err(err) = host.write_file_atomic(target, content.as_bytes()) {
        return PlaybookOutcome {
            status: "failed",
            before_state,
            after_state: "write_failed".to_string(),
            rollback_performed: false,
            error_message: Some(err),
        };
    }

    // Dry-run syntax check BEFORE reload
    match host.run_command("sshd", &["-t"]) {
        Ok(out) if out.success => {}
        Ok(out) => {
            let _ = restore_snapshot(host, &snap);
            return PlaybookOutcome {
                status: "rolled_back",
                before_state: before_state.clone(),
                after_state: before_state,
                rollback_performed: true,
                error_message: Some(format!("sshd -t syntax dry-run failed: {}", out.stderr)),
            };
        }
        Err(err) => {
            let _ = restore_snapshot(host, &snap);
            return PlaybookOutcome {
                status: "rolled_back",
                before_state: before_state.clone(),
                after_state: before_state,
                rollback_performed: true,
                error_message: Some(format!("sshd -t execution error: {err}")),
            };
        }
    }

    // Post-change reload + healthcheck (try sshd, fallback ssh on Debian/Ubuntu)
    let reloaded = match host.run_command("systemctl", &["reload", "sshd"]) {
        Ok(r) if r.success => Ok("sshd"),
        _ => match host.run_command("systemctl", &["reload", "ssh"]) {
            Ok(r2) if r2.success => Ok("ssh"),
            Ok(r2) => Err(r2.stderr),
            Err(e) => Err(e),
        },
    };
    if let Err(err) = reloaded {
        let _ = restore_snapshot(host, &snap);
        return PlaybookOutcome {
            status: "rolled_back",
            before_state: before_state.clone(),
            after_state: before_state,
            rollback_performed: true,
            error_message: Some(format!("SSH service reload/healthcheck failed: {err}")),
        };
    }

    PlaybookOutcome {
        status: "completed",
        before_state,
        after_state: content,
        rollback_performed: false,
        error_message: None,
    }
}

fn execute_nginx_headers(p: &NginxHeadersParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    let target = Path::new(NGINX_HEADERS_PATH);
    let snap = match capture_snapshot(host, target) {
        Ok(s) => s,
        Err(err) => {
            return PlaybookOutcome {
                status: "failed",
                before_state: "snapshot_error".to_string(),
                after_state: "unchanged".to_string(),
                rollback_performed: false,
                error_message: Some(err),
            }
        }
    };
    let before_state = snap
        .previous_bytes
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_else(|| "<absent>".to_string());

    let mut content = String::from("# Managed by KawalOps Safe Remediation (nginx.headers)\n");
    if p.enable_hsts {
        content.push_str(
            "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n",
        );
    }
    content.push_str(&format!(
        "add_header X-Frame-Options \"{}\" always;\nadd_header X-Content-Type-Options \"nosniff\" always;\nadd_header Referrer-Policy \"{}\" always;\n",
        p.x_frame_options, p.referrer_policy
    ));

    if let Err(err) = host.write_file_atomic(target, content.as_bytes()) {
        return PlaybookOutcome {
            status: "failed",
            before_state,
            after_state: "write_failed".to_string(),
            rollback_performed: false,
            error_message: Some(err),
        };
    }

    // Mandatory `nginx -t` dry-run BEFORE reload
    match host.run_command("nginx", &["-t"]) {
        Ok(out) if out.success => {}
        Ok(out) => {
            let _ = restore_snapshot(host, &snap);
            return PlaybookOutcome {
                status: "rolled_back",
                before_state: before_state.clone(),
                after_state: before_state,
                rollback_performed: true,
                error_message: Some(format!("nginx -t dry-run failed: {}", out.stderr)),
            };
        }
        Err(err) => {
            let _ = restore_snapshot(host, &snap);
            return PlaybookOutcome {
                status: "rolled_back",
                before_state: before_state.clone(),
                after_state: before_state,
                rollback_performed: true,
                error_message: Some(format!("nginx -t execution error: {err}")),
            };
        }
    }

    // Reload + post-change active healthcheck
    let reload_ok = host
        .run_command("systemctl", &["reload", "nginx"])
        .is_ok_and(|r| r.success);
    let active_ok = host
        .run_command("systemctl", &["is-active", "--quiet", "nginx"])
        .is_ok_and(|r| r.success);
    if !reload_ok || !active_ok {
        let _ = restore_snapshot(host, &snap);
        let _ = host.run_command("systemctl", &["reload", "nginx"]);
        return PlaybookOutcome {
            status: "rolled_back",
            before_state: before_state.clone(),
            after_state: before_state,
            rollback_performed: true,
            error_message: Some("nginx post-change reload/healthcheck failed; rolled back".to_string()),
        };
    }

    PlaybookOutcome {
        status: "completed",
        before_state,
        after_state: content,
        rollback_performed: false,
        error_message: None,
    }
}

fn execute_firewall_rule(p: &FirewallRuleParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    // Anti-Lockout SSH protection before modifying firewall rules
    let ssh_ports = host.detect_ssh_ports();
    if p.action == "deny" && p.protocol == "tcp" && (p.port == 22 || ssh_ports.contains(&p.port)) {
        return PlaybookOutcome {
            status: "rejected",
            before_state: format!("active_ssh_ports={ssh_ports:?}"),
            after_state: "unchanged_anti_lockout".to_string(),
            rollback_performed: false,
            error_message: Some(format!(
                "anti_lockout_rejected: refusing to deny active SSH port {}/tcp",
                p.port
            )),
        };
    }

    let before_state = match host.run_command("ufw", &["status"]) {
        Ok(out) if out.success => out.stdout,
        _ => match host.run_command("firewall-cmd", &["--list-all"]) {
            Ok(out) if out.success => out.stdout,
            _ => "firewall_snapshot_unavailable".to_string(),
        },
    };

    let rule_spec = format!("{}/{}", p.port, p.protocol);
    let ufw_res = host.run_command("ufw", &[&p.action, &rule_spec]);
    if let Ok(out) = ufw_res {
        if out.success {
            let after = host
                .run_command("ufw", &["status"])
                .map(|s| s.stdout)
                .unwrap_or_else(|_| format!("ufw {} {}", p.action, rule_spec));
            return PlaybookOutcome {
                status: "completed",
                before_state,
                after_state: after,
                rollback_performed: false,
                error_message: None,
            };
        }
    }

    let fw_arg = if p.action == "allow" {
        format!("--add-port={rule_spec}")
    } else {
        format!("--remove-port={rule_spec}")
    };
    match host.run_command("firewall-cmd", &["--permanent", &fw_arg]) {
        Ok(out) if out.success => {
            let _ = host.run_command("firewall-cmd", &["--reload"]);
            let after = host
                .run_command("firewall-cmd", &["--list-all"])
                .map(|s| s.stdout)
                .unwrap_or_else(|_| fw_arg);
            PlaybookOutcome {
                status: "completed",
                before_state,
                after_state: after,
                rollback_performed: false,
                error_message: None,
            }
        }
        Ok(out) => PlaybookOutcome {
            status: "failed",
            before_state: before_state.clone(),
            after_state: before_state,
            rollback_performed: false,
            error_message: Some(format!("firewall rule failed: {}", out.stderr)),
        },
        Err(err) => PlaybookOutcome {
            status: "failed",
            before_state: before_state.clone(),
            after_state: before_state,
            rollback_performed: false,
            error_message: Some(err),
        },
    }
}

fn execute_pkg_upgrade(p: &PkgUpgradeParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    let mut pkg_refs: Vec<&str> = Vec::with_capacity(p.packages.len() + 4);
    for pkg in &p.packages {
        pkg_refs.push(pkg.as_str());
    }

    let mut before_args = vec!["-W", "-f=${Package}=${Version}\\n"];
    before_args.extend(pkg_refs.iter().copied());
    let before_state = match host.run_command("dpkg-query", &before_args) {
        Ok(out) if out.success => out.stdout,
        _ => {
            let mut rpm_args = vec!["-q"];
            rpm_args.extend(pkg_refs.iter().copied());
            host.run_command("rpm", &rpm_args)
                .map(|o| o.stdout)
                .unwrap_or_else(|_| "unknown_versions".to_string())
        }
    };

    let mut apt_args = vec!["install", "-y", "--only-upgrade", "--"];
    apt_args.extend(pkg_refs.iter().copied());
    let upgrade_res = match host.run_command("apt-get", &apt_args) {
        Ok(out) if out.success => Ok(()),
        _ => {
            let mut dnf_args = vec!["upgrade", "-y"];
            dnf_args.extend(pkg_refs.iter().copied());
            match host.run_command("dnf", &dnf_args) {
                Ok(out) if out.success => Ok(()),
                Ok(out) => Err(out.stderr),
                Err(e) => Err(e),
            }
        }
    };

    if let Err(err) = upgrade_res {
        return PlaybookOutcome {
            status: "failed",
            before_state: before_state.clone(),
            after_state: before_state,
            rollback_performed: false,
            error_message: Some(format!("package upgrade failed: {err}")),
        };
    }

    let after_state = host
        .run_command("dpkg-query", &before_args)
        .map(|o| o.stdout)
        .unwrap_or_else(|_| format!("upgraded:{:?}", p.packages));

    // Basic healthcheck on nginx if nginx was upgraded
    if p.packages.iter().any(|name| name.contains("nginx")) {
        let healthy = host
            .run_command("nginx", &["-t"])
            .is_ok_and(|o| o.success);
        if !healthy {
            return PlaybookOutcome {
                status: "rolled_back",
                before_state,
                after_state,
                rollback_performed: false,
                error_message: Some("nginx healthcheck failed after pkg.upgrade".to_string()),
            };
        }
    }

    PlaybookOutcome {
        status: "completed",
        before_state,
        after_state,
        rollback_performed: false,
        error_message: None,
    }
}

fn execute_service_restart(p: &ServiceRestartParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    let svc = p.service_name.as_str();
    let before_active = host
        .run_command("systemctl", &["is-active", svc])
        .map(|o| o.stdout)
        .unwrap_or_else(|_| "unknown".to_string());

    if svc == "nginx" {
        if let Ok(t) = host.run_command("nginx", &["-t"]) {
            if !t.success {
                return PlaybookOutcome {
                    status: "rolled_back",
                    before_state: before_active.clone(),
                    after_state: before_active,
                    rollback_performed: true,
                    error_message: Some("nginx -t pre-restart check failed".to_string()),
                };
            }
        }
    } else if svc == "ssh" || svc == "sshd" {
        if let Ok(t) = host.run_command("sshd", &["-t"]) {
            if !t.success {
                return PlaybookOutcome {
                    status: "rolled_back",
                    before_state: before_active.clone(),
                    after_state: before_active,
                    rollback_performed: true,
                    error_message: Some("sshd -t pre-restart check failed".to_string()),
                };
            }
        }
    }

    match host.run_command("systemctl", &["restart", svc]) {
        Ok(out) if out.success => {
            let post = host
                .run_command("systemctl", &["is-active", "--quiet", svc])
                .is_ok_and(|o| o.success);
            if !post {
                return PlaybookOutcome {
                    status: "failed",
                    before_state: before_active,
                    after_state: "inactive".to_string(),
                    rollback_performed: false,
                    error_message: Some(format!("service `{svc}` failed post-restart active healthcheck")),
                };
            }
            PlaybookOutcome {
                status: "completed",
                before_state: before_active,
                after_state: "active".to_string(),
                rollback_performed: false,
                error_message: None,
            }
        }
        Ok(out) => PlaybookOutcome {
            status: "failed",
            before_state: before_active.clone(),
            after_state: before_active,
            rollback_performed: false,
            error_message: Some(format!("systemctl restart {svc} failed: {}", out.stderr)),
        },
        Err(err) => PlaybookOutcome {
            status: "failed",
            before_state: before_active.clone(),
            after_state: before_active,
            rollback_performed: false,
            error_message: Some(err),
        },
    }
}
