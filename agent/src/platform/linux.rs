use std::{
    collections::{BTreeMap, HashSet},
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use super::{
    linux_parsers::{
        build_cis_report, compute_cpu_usage_pct, compute_disk_io_bps,
        evaluate_critical_file_permissions, evaluate_password_policy,
        evaluate_sshd_permit_root_login, evaluate_ufw_conf_enabled, parse_dpkg_status_stream,
        parse_os_release_id, parse_proc_diskstats, parse_proc_loadavg_1m, parse_proc_meminfo_pct,
        parse_proc_stat_cpu, parse_python_dist_info_metadata, parse_rpm_query_output,
        parse_runtime_version_output, CpuTimes, DiskIoTotals, FilePermissionSample,
    },
    CisAuditReport, CollectedPackage, HostMetrics, PackageKey, PlatformCollector,
};
use crate::{
    safe_fs_reader::{denied, SafeFsReader},
    sbom_diff::is_valid_inventory_field,
};

pub struct LinuxPlatformCollector {
    prev_cpu: Option<CpuTimes>,
    prev_disk: Option<DiskIoTotals>,
    prev_sample_at: Option<Instant>,
}

impl Default for LinuxPlatformCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxPlatformCollector {
    pub fn new() -> Self {
        let prev_cpu = read_text_limited(Path::new("/proc/stat"), 64 * 1024)
            .ok()
            .and_then(|s| parse_proc_stat_cpu(&s));
        let prev_disk = read_text_limited(Path::new("/proc/diskstats"), 256 * 1024)
            .ok()
            .map(|s| parse_proc_diskstats(&s));
        Self {
            prev_cpu,
            prev_disk,
            prev_sample_at: Some(Instant::now()),
        }
    }

    fn collect_active_process_and_service_names(&self) -> HashSet<String> {
        let mut active = HashSet::new();

        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let pid_str = name.to_string_lossy();
                if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let comm_path = Path::new("/proc").join(&name).join("comm");
                if let Ok(bytes) = SafeFsReader::read(&comm_path, 128) {
                    let proc_name = String::from_utf8_lossy(&bytes).trim().to_ascii_lowercase();
                    if !proc_name.is_empty() {
                        active.insert(proc_name);
                    }
                }
                let exe_path = Path::new("/proc").join(&name).join("exe");
                if let Ok(target) = fs::read_link(&exe_path) {
                    if let Some(bin_name) = target.file_name().and_then(|n| n.to_str()) {
                        let clean = bin_name
                            .trim_end_matches(" (deleted)")
                            .trim()
                            .to_ascii_lowercase();
                        if !clean.is_empty() {
                            active.insert(clean);
                        }
                    }
                }
            }
        }

        if let Some(output) = run_fixed_command(
            "/usr/bin/systemctl",
            &[
                "--no-pager",
                "--plain",
                "--state=active",
                "--type=service",
                "list-units",
                "--no-legend",
            ],
        )
        .or_else(|| {
            run_fixed_command(
                "systemctl",
                &[
                    "--no-pager",
                    "--plain",
                    "--state=active",
                    "--type=service",
                    "list-units",
                    "--no-legend",
                ],
            )
        }) {
            for line in output.lines() {
                if let Some(unit) = line.split_whitespace().next() {
                    let stem = unit.strip_suffix(".service").unwrap_or(unit);
                    if !stem.is_empty() {
                        active.insert(stem.to_ascii_lowercase());
                    }
                }
            }
        }

        active
    }

    fn collect_python_dist_packages(
        &self,
        active_names: &HashSet<String>,
        out: &mut BTreeMap<PackageKey, CollectedPackage>,
    ) {
        for base_root in ["/usr/lib", "/usr/local/lib"] {
            let Ok(lib_entries) = fs::read_dir(base_root) else {
                continue;
            };
            for py_entry in lib_entries.flatten() {
                let py_name = py_entry.file_name();
                if !py_name.to_string_lossy().starts_with("python") {
                    continue;
                }
                let dist_pkgs = py_entry.path().join("dist-packages");
                let Ok(pkg_entries) = fs::read_dir(&dist_pkgs) else {
                    continue;
                };
                for dist_entry in pkg_entries.flatten() {
                    if !dist_entry
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".dist-info")
                    {
                        continue;
                    }
                    let meta_path = dist_entry.path().join("METADATA");
                    if denied(&meta_path) {
                        continue;
                    }
                    if let Ok(raw) = read_text_limited(&meta_path, 64 * 1024) {
                        if let Some((name, version)) = parse_python_dist_info_metadata(&raw) {
                            let key = PackageKey {
                                ecosystem: "pypi".to_string(),
                                name,
                                architecture: "noarch".to_string(),
                            };
                            let active = active_names.contains("python3")
                                || active_names.contains("python")
                                || active_names.contains(&key.name);
                            out.insert(
                                key.clone(),
                                CollectedPackage {
                                    key,
                                    version,
                                    active,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    fn collect_system_runtime_binaries(
        &self,
        active_names: &HashSet<String>,
        out: &mut BTreeMap<PackageKey, CollectedPackage>,
    ) {
        let arch = std::env::consts::ARCH.to_string();
        let probes: &[(&str, &str, &[&str], &[&str])] = &[
            ("openssl", "/usr/bin/openssl", &["version"], &["openssl", "sshd", "nginx", "apache2", "httpd", "postgres"]),
            ("nodejs", "/usr/bin/node", &["--version"], &["node", "nodejs"]),
            ("python", "/usr/bin/python3", &["--version"], &["python3", "python"]),
        ];

        for &(name, bin_path, args, proc_aliases) in probes {
            if !Path::new(bin_path).exists() {
                continue;
            }
            if let Some(output) = run_fixed_command(bin_path, args) {
                if let Some(version) = parse_runtime_version_output(&output) {
                    if is_valid_inventory_field(name)
                        && is_valid_inventory_field(&arch)
                        && is_valid_inventory_field(&version)
                    {
                        let key = PackageKey {
                            ecosystem: "runtime".to_string(),
                            name: name.to_string(),
                            architecture: arch.clone(),
                        };
                        let active = proc_aliases.iter().any(|p| active_names.contains(*p));
                        out.insert(
                            key.clone(),
                            CollectedPackage {
                                key,
                                version,
                                active,
                            },
                        );
                    }
                }
            }
        }
    }
}

impl PlatformCollector for LinuxPlatformCollector {
    fn collect_metrics(&mut self, interval_seconds: i32) -> Result<HostMetrics, String> {
        let interval = interval_seconds.clamp(30, 60);

        if self.prev_cpu.is_none() || self.prev_disk.is_none() {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        let now = Instant::now();
        let elapsed_secs = self
            .prev_sample_at
            .map(|prev| now.duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);

        let stat_text =
            read_text_limited(Path::new("/proc/stat"), 64 * 1024).map_err(|e| e.to_string())?;
        let curr_cpu = parse_proc_stat_cpu(&stat_text)
            .ok_or_else(|| "failed to parse /proc/stat CPU counters".to_string())?;
        let cpu_usage_pct = self
            .prev_cpu
            .map(|prev| compute_cpu_usage_pct(prev, curr_cpu))
            .unwrap_or(0.0);
        self.prev_cpu = Some(curr_cpu);

        let meminfo_text = read_text_limited(Path::new("/proc/meminfo"), 64 * 1024)
            .map_err(|e| e.to_string())?;
        let ram_usage_pct = parse_proc_meminfo_pct(&meminfo_text)
            .ok_or_else(|| "failed to parse /proc/meminfo".to_string())?;

        let loadavg_text = read_text_limited(Path::new("/proc/loadavg"), 4096)
            .map_err(|e| e.to_string())?;
        let load_avg_1m = parse_proc_loadavg_1m(&loadavg_text);

        let diskstats_text = read_text_limited(Path::new("/proc/diskstats"), 256 * 1024)
            .map_err(|e| e.to_string())?;
        let curr_disk = parse_proc_diskstats(&diskstats_text);
        let (disk_read_bps, disk_write_bps) = self
            .prev_disk
            .map(|prev| compute_disk_io_bps(prev, curr_disk, elapsed_secs))
            .unwrap_or((0, 0));
        self.prev_disk = Some(curr_disk);
        self.prev_sample_at = Some(now);

        let disk_usage_pct = root_disk_usage_pct()?;
        let services_healthy = check_core_services_healthy();

        Ok(HostMetrics {
            interval_seconds: interval,
            cpu_usage_pct,
            ram_usage_pct,
            disk_usage_pct,
            disk_read_bps,
            disk_write_bps,
            load_avg_1m,
            services_healthy,
        })
    }

    fn collect_packages(&self) -> Result<Vec<CollectedPackage>, String> {
        let active_names = self.collect_active_process_and_service_names();
        let mut combined = BTreeMap::new();

        // Detect OS family safely via SafeFsReader (informational / logging-friendly)
        let _distro = read_text_limited(Path::new("/etc/os-release"), 16 * 1024)
            .or_else(|_| read_text_limited(Path::new("/usr/lib/os-release"), 16 * 1024))
            .ok()
            .and_then(|s| parse_os_release_id(&s));

        let dpkg_path = Path::new("/var/lib/dpkg/status");
        if dpkg_path.exists() {
            let reader = SafeFsReader::open_buffered(dpkg_path, 32 * 1024 * 1024)
                .map_err(|e| format!("failed reading dpkg inventory via SafeFsReader: {e}"))?;
            for pkg in parse_dpkg_status_stream(reader, &active_names)
                .map_err(|e| format!("failed parsing dpkg inventory: {e}"))?
            {
                combined.insert(pkg.key.clone(), pkg);
            }
        } else if let Some(rpm_out) = run_fixed_command(
            "/usr/bin/rpm",
            &["-qa", "--qf", "%{NAME}\t%{EVR}\t%{ARCH}\n"],
        )
        .or_else(|| run_fixed_command("rpm", &["-qa", "--qf", "%{NAME}\t%{EVR}\t%{ARCH}\n"]))
        {
            for pkg in parse_rpm_query_output(&rpm_out, &active_names) {
                combined.insert(pkg.key.clone(), pkg);
            }
        }

        self.collect_python_dist_packages(&active_names, &mut combined);
        self.collect_system_runtime_binaries(&active_names, &mut combined);

        Ok(combined.into_values().collect())
    }

    fn audit_cis(&self) -> Result<CisAuditReport, String> {
        // 1. SSH PermitRootLogin (strictly read-only via SafeFsReader)
        let sshd_main = read_optional_text(Path::new("/etc/ssh/sshd_config"), 256 * 1024)?;
        let mut dropins = Vec::new();
        if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                    continue;
                }
                if let Some(cfg) = read_optional_text(&path, 128 * 1024)? {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    dropins.push((fname, cfg));
                }
            }
        }
        let ssh_ok = evaluate_sshd_permit_root_login(sshd_main.as_deref(), &dropins);

        // 2. Critical file permissions (metadata ONLY — never opening or reading /etc/shadow bytes)
        let mut samples = Vec::new();
        for &critical_path in &[
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/ssh/sshd_config",
        ] {
            if let Some(meta) = SafeFsReader::metadata_only(Path::new(critical_path))
                .map_err(|e| format!("metadata check failed for {critical_path}: {e}"))?
            {
                samples.push(FilePermissionSample {
                    path: critical_path,
                    uid: meta.uid,
                    gid: meta.gid,
                    mode: meta.mode,
                    is_symlink: meta.is_symlink,
                });
            }
        }
        let file_perms_ok = evaluate_critical_file_permissions(&samples);

        // 3. Password & PAM policy (read-only via SafeFsReader)
        let pwquality =
            read_optional_text(Path::new("/etc/security/pwquality.conf"), 64 * 1024)?;
        let login_defs = read_optional_text(Path::new("/etc/login.defs"), 128 * 1024)?;
        let pam_debian =
            read_optional_text(Path::new("/etc/pam.d/common-password"), 64 * 1024)?;
        let pam_rhel = read_optional_text(Path::new("/etc/pam.d/system-auth"), 64 * 1024)?;
        let mut pam_refs = Vec::new();
        if let Some(ref text) = pam_debian {
            pam_refs.push(text.as_str());
        }
        if let Some(ref text) = pam_rhel {
            pam_refs.push(text.as_str());
        }
        let password_policy_ok =
            evaluate_password_policy(pwquality.as_deref(), login_defs.as_deref(), &pam_refs);

        // 4. Local firewall status (read-only via SafeFsReader & systemd active check)
        let ufw_conf = read_optional_text(Path::new("/etc/ufw/ufw.conf"), 16 * 1024)?;
        let iptables_names =
            read_optional_text(Path::new("/proc/net/ip_tables_names"), 16 * 1024)?;
        let local_firewall_ok = evaluate_ufw_conf_enabled(ufw_conf.as_deref())
            || any_systemd_unit_active(&["ufw", "firewalld", "nftables", "netfilter-persistent"])
            || iptables_names
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

        Ok(build_cis_report(
            ssh_ok,
            file_perms_ok,
            password_policy_ok,
            local_firewall_ok,
        ))
    }
}

fn read_text_limited(path: &Path, limit: usize) -> std::io::Result<String> {
    let bytes = SafeFsReader::read(path, limit)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_optional_text(path: &Path, limit: usize) -> Result<Option<String>, String> {
    match SafeFsReader::read(path, limit) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            // PermissionDenied can happen if a symlink points to denied target or missing cap;
            // only treat NotFound as absent, re-propagate PermissionDenied from denied targets!
            if err.kind() == std::io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(format!("denied reading {}: {err}", path.display()))
            }
        }
        Err(err) => Err(format!("error reading {}: {err}", path.display())),
    }
}

fn root_disk_usage_pct() -> Result<f32, String> {
    let c_root = CString::new("/").map_err(|e| e.to_string())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_root.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "statvfs(/) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let used = stat.f_blocks.saturating_sub(stat.f_bfree);
    let usable_total = used.saturating_add(stat.f_bavail);
    if usable_total == 0 {
        return Ok(0.0);
    }
    Ok(((used as f64 / usable_total as f64) * 100.0).clamp(0.0, 100.0) as f32)
}

fn run_fixed_command(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn any_systemd_unit_active(units: &[&str]) -> bool {
    units.iter().any(|unit| {
        Command::new("/usr/bin/systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .or_else(|_| Command::new("systemctl").args(["is-active", "--quiet", unit]).status())
            .is_ok_and(|s| s.success())
    })
}

fn check_core_services_healthy() -> bool {
    let output = Command::new("/usr/bin/systemctl")
        .args([
            "--no-pager",
            "--plain",
            "--state=failed",
            "--type=service",
            "list-units",
            "--no-legend",
        ])
        .output()
        .or_else(|_| {
            Command::new("systemctl")
                .args([
                    "--no-pager",
                    "--plain",
                    "--state=failed",
                    "--type=service",
                    "list-units",
                    "--no-legend",
                ])
                .output()
        });

    match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        _ => true,
    }
}

pub fn ensure_canonical_path_allowed_for_file(_path: &PathBuf) {}
