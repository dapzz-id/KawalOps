use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    playbooks::PlaybookOutcome,
    snapshot::{capture_snapshot, restore_snapshot, HostOps},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClickjackingParams {
    pub binding_id: Uuid,
    pub finding_id: Uuid,
    pub hostname: String,
    pub config_fingerprint: String,
    pub framing: Framing,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Framing {
    Deny,
    SameOrigin,
}

impl Framing {
    fn directives(self) -> (&'static str, &'static str) {
        match self {
            Self::Deny => ("DENY", "'none'"),
            Self::SameOrigin => ("SAMEORIGIN", "'self'"),
        }
    }

    fn snippet(self) -> String {
        let (xfo, ancestors) = self.directives();
        format!("# KawalOps managed clickjacking defense\nadd_header X-Frame-Options {xfo} always;\nadd_header Content-Security-Policy \"frame-ancestors {ancestors}\" always;\n")
    }
}

pub fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

pub fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub struct LocalTarget {
    pub fingerprint: String,
    pub port: u16,
}

pub const MANAGED_DIRECTORY: &str = "/etc/nginx/kawalops-managed";

pub fn managed_path(host: &str) -> PathBuf {
    Path::new(MANAGED_DIRECTORY).join(format!("{host}.conf"))
}

fn has_frame_policy(value: &str) -> bool {
    value.split([',', ';']).any(|clause| {
        clause
            .split_ascii_whitespace()
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
    })
}

fn probe_headers(
    host: &mut dyn HostOps,
    params: &ClickjackingParams,
    port: u16,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut headers = host.nginx_https_headers(&params.hostname, port)?;
    for values in headers.values_mut() {
        values.sort_unstable();
    }
    Ok(headers)
}

pub fn execute(params: &ClickjackingParams, host: &mut dyn HostOps) -> PlaybookOutcome {
    let blocked = |reason: &str| PlaybookOutcome {
        status: "rejected".into(),
        before_state: "unchanged".into(),
        after_state: "unchanged".into(),
        rollback_performed: false,
        error_message: Some(reason.into()),
    };
    let Ok(_lock) = host.lock_nginx_config() else {
        return blocked("nginx_configuration_busy");
    };
    let target = match host.nginx_target(&params.hostname) {
        Ok(target) if target.fingerprint == params.config_fingerprint => target,
        _ => return blocked("local_nginx_target_changed_or_unsupported"),
    };
    let Ok(snapshot) = capture_snapshot(host, &managed_path(&params.hostname)) else {
        return blocked("cannot_snapshot_nginx_snippet");
    };
    let (xfo, ancestors) = params.framing.directives();
    let snippet = params.framing.snippet();
    let Ok(before) = probe_headers(host, params, target.port) else {
        return blocked("nginx_origin_probe_failed");
    };
    let mut expected = before.clone();
    let unchanged = snapshot.previous_bytes.as_deref() == Some(snippet.as_bytes());
    if !unchanged {
        if before.contains_key("x-frame-options")
            || before
                .get("content-security-policy")
                .is_some_and(|csp| csp.iter().any(|value| has_frame_policy(value)))
        {
            return blocked("origin_has_conflicting_framing_policy");
        }
        expected.insert("x-frame-options".into(), vec![xfo.into()]);
        let csp = expected
            .entry("content-security-policy".into())
            .or_default();
        csp.push(format!("frame-ancestors {ancestors}"));
        csp.sort_unstable();
    }
    if unchanged {
        let correct = before
            .get("x-frame-options")
            .is_some_and(|values| values == &[xfo])
            && before.get("content-security-policy").is_some_and(|values| {
                let desired = format!("frame-ancestors {ancestors}");
                values
                    .iter()
                    .filter(|value| has_frame_policy(value))
                    .eq([&desired])
            });
        return if correct {
            completed()
        } else {
            blocked("existing_snippet_not_effective")
        };
    }
    // Verify the immutable host binding again immediately before replacing the managed file.
    if !host
        .nginx_target(&params.hostname)
        .is_ok_and(|current| current.fingerprint == target.fingerprint)
    {
        return blocked("local_nginx_target_changed_or_unsupported");
    }
    if host
        .write_file_atomic(&snapshot.path, snippet.as_bytes())
        .is_err()
    {
        return blocked("cannot_write_nginx_snippet");
    }
    let valid = host.nginx_validate();
    let reloaded = valid && host.nginx_reload();
    if reloaded && probe_headers(host, params, target.port).is_ok_and(|after| after == expected) {
        return completed();
    }
    let restored = restore_snapshot(host, &snapshot).is_ok()
        && host.nginx_validate()
        && (!valid || host.nginx_reload())
        && probe_headers(host, params, target.port).is_ok_and(|restored| restored == before);
    PlaybookOutcome {
        status: if restored { "rolled_back" } else { "failed" }.into(),
        before_state: "origin_headers_checked".into(),
        after_state: if restored {
            "snapshot_restored"
        } else {
            "rollback_not_verified"
        }
        .into(),
        rollback_performed: restored,
        error_message: Some("nginx_validation_reload_or_header_verification_failed".into()),
    }
}

fn completed() -> PlaybookOutcome {
    PlaybookOutcome {
        status: "completed".into(),
        before_state: "origin_headers_checked".into(),
        after_state: "clickjacking_headers_verified_at_origin".into(),
        rollback_performed: false,
        error_message: None,
    }
}

#[cfg(target_os = "linux")]
pub mod local;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod topology;
