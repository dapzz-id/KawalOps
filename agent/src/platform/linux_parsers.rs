use std::collections::{BTreeMap, HashSet};
use std::io::BufRead;

use super::{CisAuditReport, CisRule, CollectedPackage, PackageKey};
use crate::sbom_diff::is_valid_inventory_field;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub idle_all: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskIoTotals {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilePermissionSample {
    pub path: &'static str,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub is_symlink: bool,
}

pub fn parse_proc_stat_cpu(content: &str) -> Option<CpuTimes> {
    let first_line = content.lines().find(|line| line.starts_with("cpu "))?;
    let mut nums = first_line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok());

    let user = nums.next()?;
    let nice = nums.next()?;
    let system = nums.next()?;
    let idle = nums.next()?;
    let iowait = nums.next().unwrap_or(0);
    let irq = nums.next().unwrap_or(0);
    let softirq = nums.next().unwrap_or(0);
    let steal = nums.next().unwrap_or(0);

    let idle_all = idle.saturating_add(iowait);
    let non_idle = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    let total = idle_all.saturating_add(non_idle);
    Some(CpuTimes { idle_all, total })
}

pub fn compute_cpu_usage_pct(prev: CpuTimes, curr: CpuTimes) -> f32 {
    let total_delta = curr.total.saturating_sub(prev.total);
    if total_delta == 0 {
        return 0.0;
    }
    let idle_delta = curr.idle_all.saturating_sub(prev.idle_all);
    let active_delta = total_delta.saturating_sub(idle_delta);
    ((active_delta as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
}

pub fn parse_proc_meminfo_pct(content: &str) -> Option<f32> {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_available_kib: Option<u64> = None;
    let mut mem_free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_str) = parts.next() else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total_kib = Some(val),
            "MemAvailable:" => mem_available_kib = Some(val),
            "MemFree:" => mem_free_kib = val,
            "Buffers:" => buffers_kib = val,
            "Cached:" => cached_kib = val,
            _ => {}
        }
    }

    let total = mem_total_kib.filter(|&v| v > 0)?;
    let available =
        mem_available_kib.unwrap_or_else(|| mem_free_kib + buffers_kib + cached_kib);
    let used = total.saturating_sub(available);
    Some(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32)
}

pub fn parse_proc_loadavg_1m(content: &str) -> f32 {
    content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

fn is_whole_block_device(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("sr")
        || name.starts_with("fd")
        || name.starts_with("dm-")
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        return !rest.contains('p');
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.contains('p');
    }
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("hd")
    {
        return !name.bytes().last().is_some_and(|b| b.is_ascii_digit());
    }
    true
}

pub fn parse_proc_diskstats(content: &str) -> DiskIoTotals {
    let mut whole_totals = DiskIoTotals::default();
    let mut has_whole = false;
    let mut fallback_totals = DiskIoTotals::default();

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dev_name = cols[2];
        let Ok(sectors_read) = cols[5].parse::<u64>() else {
            continue;
        };
        let Ok(sectors_written) = cols[9].parse::<u64>() else {
            continue;
        };
        let read_bytes = sectors_read.saturating_mul(512);
        let write_bytes = sectors_written.saturating_mul(512);

        if is_whole_block_device(dev_name) {
            has_whole = true;
            whole_totals.read_bytes = whole_totals.read_bytes.saturating_add(read_bytes);
            whole_totals.write_bytes = whole_totals.write_bytes.saturating_add(write_bytes);
        } else if !dev_name.starts_with("loop") && !dev_name.starts_with("ram") {
            fallback_totals.read_bytes = fallback_totals.read_bytes.saturating_add(read_bytes);
            fallback_totals.write_bytes = fallback_totals.write_bytes.saturating_add(write_bytes);
        }
    }

    if has_whole {
        whole_totals
    } else {
        fallback_totals
    }
}

pub fn compute_disk_io_bps(prev: DiskIoTotals, curr: DiskIoTotals, elapsed_secs: f64) -> (i64, i64) {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return (0, 0);
    }
    let read_delta = curr.read_bytes.saturating_sub(prev.read_bytes) as f64;
    let write_delta = curr.write_bytes.saturating_sub(prev.write_bytes) as f64;
    let read_bps = (read_delta / elapsed_secs).round().clamp(0.0, i64::MAX as f64) as i64;
    let write_bps = (write_delta / elapsed_secs).round().clamp(0.0, i64::MAX as f64) as i64;
    (read_bps, write_bps)
}

pub fn parse_os_release_id(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ID=") {
            let unquoted = val.trim_matches('"').trim_matches('\'').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_ascii_lowercase());
            }
        }
    }
    None
}

pub fn parse_dpkg_status_stream<R: BufRead>(
    reader: R,
    active_names: &HashSet<String>,
) -> std::io::Result<Vec<CollectedPackage>> {
    let mut packages = BTreeMap::new();
    let mut name = String::new();
    let mut status = String::new();
    let mut arch = String::new();
    let mut version = String::new();

    let mut flush_stanza =
        |name: &mut String, status: &mut String, arch: &mut String, version: &mut String| {
            let is_installed = status.split_whitespace().any(|tok| tok == "installed")
                && !status.contains("deinstall")
                && !status.contains("not-installed");
            let arch_clean = if arch.is_empty() {
                "all".to_string()
            } else {
                arch.clone()
            };
            if is_installed
                && is_valid_inventory_field(name)
                && is_valid_inventory_field(&arch_clean)
                && is_valid_inventory_field(version)
            {
                let key = PackageKey {
                    ecosystem: "deb".to_string(),
                    name: name.clone(),
                    architecture: arch_clean,
                };
                let active = is_package_active(&key.name, active_names);
                packages.insert(
                    key.clone(),
                    CollectedPackage {
                        key,
                        version: version.clone(),
                        active,
                    },
                );
            }
            name.clear();
            status.clear();
            arch.clear();
            version.clear();
        };

    let mut line = String::new();
    let mut reader = reader;
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            if !name.is_empty() {
                flush_stanza(&mut name, &mut status, &mut arch, &mut version);
            }
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            flush_stanza(&mut name, &mut status, &mut arch, &mut version);
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("Package:") {
            name = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Status:") {
            status = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Architecture:") {
            arch = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Version:") {
            version = val.trim().to_string();
        }
    }

    Ok(packages.into_values().collect())
}

pub fn parse_rpm_query_output(
    content: &str,
    active_names: &HashSet<String>,
) -> Vec<CollectedPackage> {
    let mut packages = BTreeMap::new();
    for line in content.lines() {
        let mut parts = line.split('\t');
        let Some(name) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(evr) = parts.next().map(str::trim) else {
            continue;
        };
        let arch_raw = parts.next().map(str::trim).unwrap_or("noarch");
        let arch = if arch_raw.is_empty() || arch_raw == "(none)" {
            "noarch"
        } else {
            arch_raw
        };
        if !is_valid_inventory_field(name)
            || !is_valid_inventory_field(evr)
            || !is_valid_inventory_field(arch)
        {
            continue;
        }
        let key = PackageKey {
            ecosystem: "rpm".to_string(),
            name: name.to_string(),
            architecture: arch.to_string(),
        };
        let active = is_package_active(&key.name, active_names);
        packages.insert(
            key.clone(),
            CollectedPackage {
                key,
                version: evr.to_string(),
                active,
            },
        );
    }
    packages.into_values().collect()
}

pub fn parse_python_dist_info_metadata(content: &str) -> Option<(String, String)> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in content.lines() {
        if line.trim().is_empty() {
            break; // RFC822 header block ends at first blank line
        }
        if let Some(val) = line.strip_prefix("Name:") {
            let trimmed = val.trim().to_ascii_lowercase();
            if is_valid_inventory_field(&trimmed) {
                name = Some(trimmed);
            }
        } else if let Some(val) = line.strip_prefix("Version:") {
            let trimmed = val.trim().to_string();
            if is_valid_inventory_field(&trimmed) {
                version = Some(trimmed);
            }
        }
    }
    name.zip(version)
}

pub fn parse_runtime_version_output(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let cleaned = token.trim_start_matches('v').trim_end_matches(',');
        if cleaned.chars().next().is_some_and(|c| c.is_ascii_digit())
            && cleaned.contains('.')
            && is_valid_inventory_field(cleaned)
        {
            return Some(cleaned.to_string());
        }
    }
    None
}

pub fn is_package_active(package_name: &str, active_names: &HashSet<String>) -> bool {
    let lower = package_name.to_ascii_lowercase();
    if active_names.contains(&lower) {
        return true;
    }

    // Known OS package -> daemon/binary aliases
    let aliases: &[&str] = if lower.starts_with("openssh-server") || lower == "openssh" {
        &["sshd"]
    } else if lower.starts_with("nginx") {
        &["nginx"]
    } else if lower.starts_with("apache2") || lower.starts_with("httpd") {
        &["apache2", "httpd"]
    } else if lower.starts_with("postgresql") {
        &["postgres", "postgresql"]
    } else if lower.starts_with("mysql-server") || lower.starts_with("mysql-community-server") {
        &["mysqld"]
    } else if lower.starts_with("mariadb-server") {
        &["mariadbd", "mysqld"]
    } else if lower.starts_with("redis") {
        &["redis-server", "redis"]
    } else if lower == "openssl" || lower.starts_with("libssl") {
        &["openssl", "sshd", "nginx", "apache2", "httpd", "postgres"]
    } else if lower.starts_with("nodejs") {
        &["node", "nodejs"]
    } else if lower.starts_with("python3") || lower == "python" {
        &["python3", "python"]
    } else if lower.starts_with("docker") || lower.starts_with("containerd") {
        &["dockerd", "containerd"]
    } else {
        &[]
    };

    if aliases.iter().any(|alias| active_names.contains(*alias)) {
        return true;
    }

    // Strip common library/package suffixes (`-bin`, `-core`, `-common`) for direct daemon match
    for suffix in ["-bin", "-core", "-common", "-daemon"] {
        if let Some(stem) = lower.strip_suffix(suffix) {
            if active_names.contains(stem) {
                return true;
            }
        }
    }

    false
}

/// Evaluates `PermitRootLogin` across `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf`.
/// In OpenSSH, the first matching directive outside a `Match` block wins, and `Include`
/// statements bring drop-in `.conf` files in lexical order at the point of inclusion.
pub fn evaluate_sshd_permit_root_login(
    sshd_config: Option<&str>,
    dropin_confs: &[(String, String)],
) -> bool {
    let Some(main_cfg) = sshd_config else {
        return true; // sshd not installed
    };

    let mut effective_value: Option<String> = None;
    let mut in_match_block = false;
    let mut dropins_evaluated = false;

    for raw_line in main_cfg.lines() {
        let line = strip_ssh_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if keyword.eq_ignore_ascii_case("Match") {
            in_match_block = true;
            continue;
        }
        if in_match_block {
            continue;
        }
        if keyword.eq_ignore_ascii_case("Include") {
            let pattern = parts.next().unwrap_or("");
            if pattern.contains("sshd_config.d") && !dropins_evaluated {
                dropins_evaluated = true;
                if let Some(val) = first_permit_root_in_dropins(dropin_confs) {
                    effective_value = Some(val);
                    break;
                }
            }
        } else if keyword.eq_ignore_ascii_case("PermitRootLogin") {
            if let Some(val) = parts.next() {
                effective_value = Some(val.to_ascii_lowercase());
                break;
            }
        }
    }

    if effective_value.is_none() && !dropins_evaluated {
        effective_value = first_permit_root_in_dropins(dropin_confs);
    }

    matches!(effective_value.as_deref(), Some("no"))
}

fn first_permit_root_in_dropins(dropin_confs: &[(String, String)]) -> Option<String> {
    let mut sorted = dropin_confs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, cfg) in sorted {
        let mut in_match_block = false;
        for raw_line in cfg.lines() {
            let line = strip_ssh_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(keyword) = parts.next() else {
                continue;
            };
            if keyword.eq_ignore_ascii_case("Match") {
                in_match_block = true;
                continue;
            }
            if in_match_block {
                continue;
            }
            if keyword.eq_ignore_ascii_case("PermitRootLogin") {
                if let Some(val) = parts.next() {
                    return Some(val.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn strip_ssh_comment(line: &str) -> &str {
    let trimmed = line.trim();
    if trimmed.starts_with('#') {
        ""
    } else if let Some((before, _)) = trimmed.split_once('#') {
        before.trim()
    } else {
        trimmed
    }
}

pub fn evaluate_critical_file_permissions(samples: &[FilePermissionSample]) -> bool {
    for sample in samples {
        if sample.is_symlink || sample.uid != 0 {
            return false;
        }
        let perm = sample.mode & 0o777;
        match sample.path {
            "/etc/passwd" | "/etc/group" => {
                if sample.gid != 0 || (perm & 0o133) != 0 {
                    return false;
                }
            }
            "/etc/shadow" | "/etc/gshadow" => {
                // Allow 0000 (RHEL) or 0640 root:shadow (Debian/Ubuntu) or 0600 root:root;
                // forbid execute bits, group write, or any world access.
                if (perm & 0o137) != 0 {
                    return false;
                }
            }
            "/etc/ssh/sshd_config" => {
                if sample.gid != 0 || (perm & 0o177) != 0 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

pub fn evaluate_password_policy(
    pwquality_conf: Option<&str>,
    login_defs: Option<&str>,
    pam_files: &[&str],
) -> bool {
    let mut minlen: Option<u32> = None;
    let mut pam_pwquality_enabled = false;

    if let Some(cfg) = pwquality_conf {
        for raw_line in cfg.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("minlen") {
                    if let Ok(parsed) = v.trim().parse::<u32>() {
                        minlen = Some(parsed);
                    }
                }
            }
        }
    }

    for pam in pam_files {
        for raw_line in pam.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.contains("pam_pwquality.so") {
                pam_pwquality_enabled = true;
                for token in line.split_whitespace() {
                    if let Some(val) = token.strip_prefix("minlen=") {
                        if let Ok(parsed) = val.parse::<u32>() {
                            minlen = Some(minlen.map_or(parsed, |cur| cur.max(parsed)));
                        }
                    }
                }
            }
        }
    }

    let mut pass_max_days: Option<u32> = None;
    if let Some(defs) = login_defs {
        for raw_line in defs.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                if key == "PASS_MAX_DAYS" {
                    if let Ok(parsed) = val.parse::<u32>() {
                        pass_max_days = Some(parsed);
                    }
                }
            }
        }
    }

    pam_pwquality_enabled
        && minlen.is_some_and(|len| len >= 12)
        && pass_max_days.is_some_and(|days| (1..=365).contains(&days))
}

pub fn evaluate_ufw_conf_enabled(ufw_conf: Option<&str>) -> bool {
    let Some(cfg) = ufw_conf else {
        return false;
    };
    cfg.lines().any(|raw_line| {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        line.eq_ignore_ascii_case("ENABLED=yes")
    })
}

pub fn build_cis_report(
    ssh_ok: bool,
    file_perms_ok: bool,
    password_policy_ok: bool,
    local_firewall_ok: bool,
) -> CisAuditReport {
    let mut failed = Vec::new();
    if !ssh_ok {
        failed.push(CisRule::SshPermitRootLogin);
    }
    if !file_perms_ok {
        failed.push(CisRule::CriticalFilePermissions);
    }
    if !password_policy_ok {
        failed.push(CisRule::PasswordPolicy);
    }
    if !local_firewall_ok {
        failed.push(CisRule::LocalFirewall);
    }
    CisAuditReport { failed }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_proc_stat_meminfo_loadavg_and_diskstats_accurately() {
        let s1 = "cpu  1000 0 200 8800 0 0 0 0 0 0\n";
        let s2 = "cpu  1250 0 250 9500 0 0 0 0 0 0\n";
        let t1 = parse_proc_stat_cpu(s1).unwrap();
        let t2 = parse_proc_stat_cpu(s2).unwrap();
        let pct = compute_cpu_usage_pct(t1, t2);
        assert!((pct - 30.0).abs() < 0.01, "expected 30% cpu, got {pct}");

        let meminfo = "\
MemTotal:        4000000 kB
MemFree:          500000 kB
MemAvailable:    2500000 kB
";
        let ram = parse_proc_meminfo_pct(meminfo).unwrap();
        assert!((ram - 37.5).abs() < 0.01, "expected 37.5% ram, got {ram}");

        assert!((parse_proc_loadavg_1m("0.42 0.35 0.28 1/180 4123") - 0.42).abs() < 0.001);

        let d1 = "\
   8       0 sda 100 0 1000 0 50 0 2000 0 0 0 0
   8       1 sda1 100 0 1000 0 50 0 2000 0 0 0 0
   7       0 loop0 50 0 500 0 0 0 0 0 0 0 0
";
        let d2 = "\
   8       0 sda 105 0 1020 0 55 0 2040 0 0 0 0
   8       1 sda1 105 0 1020 0 55 0 2040 0 0 0 0
   7       0 loop0 80 0 900 0 0 0 0 0 0 0 0
";
        let (r_bps, w_bps) =
            compute_disk_io_bps(parse_proc_diskstats(d1), parse_proc_diskstats(d2), 10.0);
        // 20 sectors * 512 / 10s = 1024 B/s; 40 sectors * 512 / 10s = 2048 B/s (no double counting sda1!)
        assert_eq!(r_bps, 1024);
        assert_eq!(w_bps, 2048);
    }

    #[test]
    fn parses_dpkg_rpm_and_active_service_matching() {
        let active: HashSet<String> = ["sshd".into(), "nginx".into()].into_iter().collect();
        let dpkg_fixture = "\
Package: openssh-server
Status: install ok installed
Architecture: amd64
Version: 1:9.6p1-3ubuntu13.3

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2ubuntu10.4

Package: removed-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0.0
";
        let deb_pkgs = parse_dpkg_status_stream(Cursor::new(dpkg_fixture), &active).unwrap();
        assert_eq!(deb_pkgs.len(), 2);
        assert_eq!(deb_pkgs[0].key.ecosystem, "deb");
        assert_eq!(deb_pkgs[0].key.name, "curl");
        assert!(!deb_pkgs[0].active);
        assert_eq!(deb_pkgs[1].key.name, "openssh-server");
        assert!(deb_pkgs[1].active);

        let rpm_fixture = "nginx\t1:1.24.0-1.el9\tx86_64\nopenssl\t3.0.7-27.el9\tx86_64\nvim-minimal\t9.0-1.el9\tx86_64\n";
        let rpm_pkgs = parse_rpm_query_output(rpm_fixture, &active);
        assert_eq!(rpm_pkgs.len(), 3);
        assert!(rpm_pkgs.iter().find(|p| p.key.name == "nginx").unwrap().active);
        assert!(rpm_pkgs.iter().find(|p| p.key.name == "openssl").unwrap().active);
        assert!(!rpm_pkgs.iter().find(|p| p.key.name == "vim-minimal").unwrap().active);
    }

    #[test]
    fn evaluates_cis_rules_accurately() {
        assert!(!evaluate_sshd_permit_root_login(
            Some("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"),
            &[("50-cloud-init.conf".into(), "PermitRootLogin yes\n".into())]
        ));
        assert!(evaluate_sshd_permit_root_login(
            Some("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"),
            &[("10-hardening.conf".into(), "PermitRootLogin no\n".into())]
        ));
        assert!(evaluate_sshd_permit_root_login(
            Some("PermitRootLogin no\n"),
            &[]
        ));

        assert!(evaluate_critical_file_permissions(&[
            FilePermissionSample {
                path: "/etc/passwd",
                uid: 0,
                gid: 0,
                mode: 0o100644,
                is_symlink: false,
            },
            FilePermissionSample {
                path: "/etc/shadow",
                uid: 0,
                gid: 42,
                mode: 0o100640,
                is_symlink: false,
            },
            FilePermissionSample {
                path: "/etc/ssh/sshd_config",
                uid: 0,
                gid: 0,
                mode: 0o100600,
                is_symlink: false,
            },
        ]));
        assert!(!evaluate_critical_file_permissions(&[FilePermissionSample {
            path: "/etc/shadow",
            uid: 0,
            gid: 0,
            mode: 0o100644,
            is_symlink: false,
        }]));

        assert!(evaluate_password_policy(
            Some("minlen = 14\n"),
            Some("PASS_MAX_DAYS\t90\n"),
            &["password requisite pam_pwquality.so retry=3\n"]
        ));
        assert!(!evaluate_password_policy(
            Some("minlen = 8\n"),
            Some("PASS_MAX_DAYS\t99999\n"),
            &["password requisite pam_unix.so\n"]
        ));
        assert!(evaluate_ufw_conf_enabled(Some("ENABLED=yes\n")));
        assert!(!evaluate_ufw_conf_enabled(Some("ENABLED=no\n")));
    }
}
