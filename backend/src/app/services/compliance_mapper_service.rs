use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::services::secret_redaction_service::SecretRedactionService;

pub const DISCLAIMER_VERSION: &str = "v1-automated-vs-ptaas";

pub const PTAAS_DISCLAIMER_HEADING: &str = "SCOPE & PTaaS POSITIONING DISCLAIMER";

pub const PTAAS_DISCLAIMER_BODY: &str = "KawalOps executes Continuous Automated Security & Vulnerability Testing across server agents, external web/network/API surfaces, and mobile static artifacts. Regulatory control mappings (UU PDP, ISO/IEC 27001:2022, OJK/BI POJK 11/2022) indicate automated technical readiness only and DO NOT substitute for manual Penetration Testing as a Service (PTaaS) or formal compliance certification audits.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceFramework {
    TechnicalSummary,
    ExecutiveTechnical,
    UuPdp,
    Iso27001,
    OjkBi,
}

impl ComplianceFramework {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "technical_summary" => Some(Self::TechnicalSummary),
            "executive_technical" => Some(Self::ExecutiveTechnical),
            "uu_pdp" => Some(Self::UuPdp),
            "iso_27001" => Some(Self::Iso27001),
            "ojk_bi" => Some(Self::OjkBi),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TechnicalSummary => "technical_summary",
            Self::ExecutiveTechnical => "executive_technical",
            Self::UuPdp => "uu_pdp",
            Self::Iso27001 => "iso_27001",
            Self::OjkBi => "ojk_bi",
        }
    }

    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::TechnicalSummary => "Technical Vulnerability & Hardening Summary",
            Self::ExecutiveTechnical => "Executive & Technical Security Posture Report",
            Self::UuPdp => "UU PDP Compliance Assessment (UU No. 27 Tahun 2022)",
            Self::Iso27001 => "ISO/IEC 27001:2022 Annex A Technical Readiness",
            Self::OjkBi => "OJK & Bank Indonesia Cyber Resilience (POJK 11/2022)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceFindingInput {
    pub id: Uuid,
    pub asset_name: String,
    pub asset_identifier: String,
    pub asset_type: String,
    pub title: String,
    pub fingerprint: String,
    pub severity: String,
    pub exposure: String,
    pub status: String,
    pub contextual_risk_score: f64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceRemediationInput {
    pub playbook_id: String,
    pub status: String,
    pub rollback_performed: bool,
    pub before_state: Option<String>,
    pub after_state: Option<String>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct ComplianceSnapshotInput {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub report_id: Uuid,
    pub title: String,
    pub framework: ComplianceFramework,
    pub plan_code: String,
    pub retention_days: i32,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub active_servers: i64,
    pub offline_servers: i64,
    pub verified_domains: i64,
    pub verified_apis: i64,
    pub mobile_apps: i64,
    pub posture_score: f64,
    pub external_scans_completed: i64,
    pub mobile_scans_completed: i64,
    pub findings: Vec<ComplianceFindingInput>,
    pub remediations: Vec<ComplianceRemediationInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlComplianceStatus {
    Compliant,
    Attention,
    Gap,
}

impl ControlComplianceStatus {
    pub const fn badge_label(&self) -> &'static str {
        match self {
            Self::Compliant => "COMPLIANT",
            Self::Attention => "ATTENTION",
            Self::Gap => "GAP",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedControlRow {
    pub standard: String,
    pub control_id: String,
    pub control_title: String,
    pub status: ControlComplianceStatus,
    pub active_finding_count: usize,
    pub critical_high_count: usize,
    pub resolved_count: usize,
    pub sample_evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedFindingSummary {
    pub asset_name: String,
    pub asset_type: String,
    pub title: String,
    pub severity: String,
    pub exposure: String,
    pub status: String,
    pub contextual_risk_score: f64,
    pub mapped_controls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceSummaryMetrics {
    pub posture_score: f64,
    pub active_servers: i64,
    pub offline_servers: i64,
    pub verified_domains: i64,
    pub verified_apis: i64,
    pub mobile_apps: i64,
    pub external_scans_completed: i64,
    pub mobile_scans_completed: i64,
    pub total_findings: usize,
    pub open_critical: usize,
    pub open_high: usize,
    pub open_medium: usize,
    pub open_low: usize,
    pub open_info: usize,
    pub resolved_total: usize,
    pub remediations_completed: usize,
    pub remediations_rolled_back: usize,
    pub controls_total: usize,
    pub controls_gap: usize,
    pub controls_attention: usize,
    pub controls_compliant: usize,
    pub redactions_applied: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledComplianceReport {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub report_id: Uuid,
    pub title: String,
    pub framework: ComplianceFramework,
    pub framework_display: String,
    pub plan_code: String,
    pub retention_days: i32,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub disclaimer_version: String,
    pub disclaimer_heading: String,
    pub disclaimer_body: String,
    pub summary: ComplianceSummaryMetrics,
    pub control_mappings: Vec<MappedControlRow>,
    pub findings: Vec<RedactedFindingSummary>,
    pub remediations: Vec<ComplianceRemediationInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityDomain {
    VulnerabilityManagement,
    ConfigurationHardening,
    NetworkAndTransport,
    ApplicationAndApi,
    MobileAndSecrets,
}

struct ControlSpec {
    standard: &'static str,
    control_id: &'static str,
    control_title: &'static str,
    domains: &'static [SecurityDomain],
}

pub struct ComplianceMapperService;

impl ComplianceMapperService {
    /// Deterministically maps findings and remediation state onto regulatory controls
    /// (UU PDP, ISO/IEC 27001:2022, OJK/BI) while running DLP secret/PII redaction on all text.
    pub fn compile(input: ComplianceSnapshotInput) -> CompiledComplianceReport {
        let mut redactions = 0usize;
        let redact = |raw: &str, count: &mut usize| -> String {
            let r = SecretRedactionService::redact_with_report(raw);
            *count += r.redactions_applied;
            r.redacted
        };

        let tenant_name = redact(&input.tenant_name, &mut redactions);
        let tenant_slug = redact(&input.tenant_slug, &mut redactions);
        let report_title = redact(&input.title, &mut redactions);

        let control_specs = controls_for_framework(input.framework);

        let mut open_critical = 0usize;
        let mut open_high = 0usize;
        let mut open_medium = 0usize;
        let mut open_low = 0usize;
        let mut open_info = 0usize;
        let mut resolved_total = 0usize;

        let mut redacted_findings = Vec::with_capacity(input.findings.len());
        let mut finding_domains = Vec::with_capacity(input.findings.len());

        for f in &input.findings {
            let is_active = matches!(f.status.as_str(), "open" | "in_progress");
            if is_active {
                match f.severity.as_str() {
                    "critical" => open_critical += 1,
                    "high" => open_high += 1,
                    "medium" => open_medium += 1,
                    "low" => open_low += 1,
                    _ => open_info += 1,
                }
            } else if matches!(
                f.status.as_str(),
                "resolved" | "false_positive" | "accepted_risk"
            ) {
                resolved_total += 1;
            }

            let safe_asset = redact(&f.asset_name, &mut redactions);
            let safe_title = redact(&f.title, &mut redactions);
            let _safe_ident = redact(&f.asset_identifier, &mut redactions);
            let _safe_reason = f.reason.as_deref().map(|r| redact(r, &mut redactions));

            let domain = classify_domain(&f.asset_type, &f.fingerprint, &safe_title);
            let mapped_controls: Vec<String> = control_specs
                .iter()
                .filter(|c| c.domains.contains(&domain))
                .map(|c| c.control_id.to_string())
                .collect();

            finding_domains.push((domain, is_active, f.severity.clone(), safe_title.clone()));
            redacted_findings.push(RedactedFindingSummary {
                asset_name: safe_asset,
                asset_type: f.asset_type.clone(),
                title: safe_title,
                severity: f.severity.clone(),
                exposure: f.exposure.clone(),
                status: f.status.clone(),
                contextual_risk_score: f.contextual_risk_score,
                mapped_controls,
            });
        }

        let remediations_completed = input
            .remediations
            .iter()
            .filter(|r| r.status == "completed")
            .count();
        let remediations_rolled_back = input
            .remediations
            .iter()
            .filter(|r| r.status == "rolled_back" || r.rollback_performed)
            .count();

        let redacted_remediations: Vec<ComplianceRemediationInput> = input
            .remediations
            .iter()
            .map(|r| ComplianceRemediationInput {
                playbook_id: r.playbook_id.clone(),
                status: r.status.clone(),
                rollback_performed: r.rollback_performed,
                before_state: r.before_state.as_deref().map(|s| redact(s, &mut redactions)),
                after_state: r.after_state.as_deref().map(|s| redact(s, &mut redactions)),
                completed_at: r.completed_at,
            })
            .collect();

        let mut control_mappings = Vec::with_capacity(control_specs.len());
        let mut controls_gap = 0usize;
        let mut controls_attention = 0usize;
        let mut controls_compliant = 0usize;

        for spec in control_specs {
            let mut active_finding_count = 0usize;
            let mut critical_high_count = 0usize;
            let mut resolved_count = 0usize;
            let mut evidence_titles: Vec<String> = Vec::new();

            for (domain, is_active, severity, safe_title) in &finding_domains {
                if !spec.domains.contains(domain) {
                    continue;
                }
                if *is_active {
                    active_finding_count += 1;
                    if matches!(severity.as_str(), "critical" | "high") {
                        critical_high_count += 1;
                    }
                    if evidence_titles.len() < 2 {
                        evidence_titles.push(safe_title.clone());
                    }
                } else {
                    resolved_count += 1;
                }
            }

            let status = if critical_high_count > 0 {
                controls_gap += 1;
                ControlComplianceStatus::Gap
            } else if active_finding_count > 0 {
                controls_attention += 1;
                ControlComplianceStatus::Attention
            } else {
                controls_compliant += 1;
                ControlComplianceStatus::Compliant
            };

            let sample_evidence = if evidence_titles.is_empty() {
                if resolved_count > 0 {
                    format!("{resolved_count} historical finding(s) resolved/mitigated")
                } else {
                    "No open automated findings violating this control".to_string()
                }
            } else {
                evidence_titles.join("; ")
            };

            control_mappings.push(MappedControlRow {
                standard: spec.standard.to_string(),
                control_id: spec.control_id.to_string(),
                control_title: spec.control_title.to_string(),
                status,
                active_finding_count,
                critical_high_count,
                resolved_count,
                sample_evidence,
            });
        }

        let summary = ComplianceSummaryMetrics {
            posture_score: input.posture_score,
            active_servers: input.active_servers,
            offline_servers: input.offline_servers,
            verified_domains: input.verified_domains,
            verified_apis: input.verified_apis,
            mobile_apps: input.mobile_apps,
            external_scans_completed: input.external_scans_completed,
            mobile_scans_completed: input.mobile_scans_completed,
            total_findings: redacted_findings.len(),
            open_critical,
            open_high,
            open_medium,
            open_low,
            open_info,
            resolved_total,
            remediations_completed,
            remediations_rolled_back,
            controls_total: control_mappings.len(),
            controls_gap,
            controls_attention,
            controls_compliant,
            redactions_applied: redactions,
        };

        CompiledComplianceReport {
            tenant_id: input.tenant_id,
            tenant_name,
            tenant_slug,
            report_id: input.report_id,
            title: report_title,
            framework: input.framework,
            framework_display: input.framework.display_name().to_string(),
            plan_code: input.plan_code,
            retention_days: input.retention_days,
            generated_at: input.generated_at,
            expires_at: input.expires_at,
            disclaimer_version: DISCLAIMER_VERSION.to_string(),
            disclaimer_heading: PTAAS_DISCLAIMER_HEADING.to_string(),
            disclaimer_body: PTAAS_DISCLAIMER_BODY.to_string(),
            summary,
            control_mappings,
            findings: redacted_findings,
            remediations: redacted_remediations,
        }
    }
}

fn classify_domain(asset_type: &str, fingerprint: &str, title: &str) -> SecurityDomain {
    let fp = fingerprint.to_ascii_lowercase();
    let tl = title.to_ascii_lowercase();

    if asset_type == "mobile_app"
        || fp.starts_with("mobile:")
        || fp.contains("apk")
        || fp.contains("ipa")
        || tl.contains("secret")
        || tl.contains("cleartext")
        || tl.contains("debuggable")
        || tl.contains("allowbackup")
    {
        return SecurityDomain::MobileAndSecrets;
    }

    if fp.starts_with("dast:")
        || fp.starts_with("api:")
        || asset_type == "api_endpoint"
        || tl.contains("openapi")
        || tl.contains("cors")
        || tl.contains("jwt")
        || tl.contains("ssrf")
    {
        return SecurityDomain::ApplicationAndApi;
    }

    if fp.starts_with("cis:")
        || fp.starts_with("ssh.")
        || fp.starts_with("nginx.")
        || fp.starts_with("firewall.")
        || tl.contains("cis")
        || tl.contains("hardening")
        || tl.contains("header")
        || tl.contains("ssh")
    {
        return SecurityDomain::ConfigurationHardening;
    }

    if fp.starts_with("tls:")
        || fp.starts_with("port:")
        || fp.starts_with("dns:")
        || fp.starts_with("net:")
        || tl.contains("tls")
        || tl.contains("certificate")
        || tl.contains("spf")
        || tl.contains("dmarc")
        || tl.contains("open port")
    {
        return SecurityDomain::NetworkAndTransport;
    }

    SecurityDomain::VulnerabilityManagement
}

fn controls_for_framework(framework: ComplianceFramework) -> &'static [ControlSpec] {
    match framework {
        ComplianceFramework::TechnicalSummary => &[
            ControlSpec {
                standard: "TECH",
                control_id: "TECH-VULN-01",
                control_title: "OS Package & CVE Patch Hygiene",
                domains: &[SecurityDomain::VulnerabilityManagement],
            },
            ControlSpec {
                standard: "TECH",
                control_id: "TECH-CONF-02",
                control_title: "Host CIS Hardening & Header Security",
                domains: &[SecurityDomain::ConfigurationHardening],
            },
            ControlSpec {
                standard: "TECH",
                control_id: "TECH-NET-03",
                control_title: "External Surface, DNS, & TLS Posture",
                domains: &[SecurityDomain::NetworkAndTransport],
            },
            ControlSpec {
                standard: "TECH",
                control_id: "TECH-APP-04",
                control_title: "API DAST & Mobile Static Hygiene",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
        ],
        ComplianceFramework::ExecutiveTechnical => &[
            ControlSpec {
                standard: "EXEC",
                control_id: "EXEC-01",
                control_title: "Critical Exposure & Attack Surface Reduction",
                domains: &[
                    SecurityDomain::VulnerabilityManagement,
                    SecurityDomain::NetworkAndTransport,
                ],
            },
            ControlSpec {
                standard: "EXEC",
                control_id: "EXEC-02",
                control_title: "Server Hardening & Safe Allowlisted Remediation",
                domains: &[SecurityDomain::ConfigurationHardening],
            },
            ControlSpec {
                standard: "EXEC",
                control_id: "EXEC-03",
                control_title: "Digital Channel (Web/API/Mobile) Protection",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
        ],
        ComplianceFramework::UuPdp => &[
            ControlSpec {
                standard: "UU PDP",
                control_id: "UU-PDP-PS35",
                control_title: "Pasal 35: Perlindungan Keamanan Data Pribadi (Enkripsi & Transport)",
                domains: &[
                    SecurityDomain::NetworkAndTransport,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
            ControlSpec {
                standard: "UU PDP",
                control_id: "UU-PDP-PS36",
                control_title: "Pasal 36: Integritas Pemrosesan & Pencegahan Kebocoran API/Kredensial",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
            ControlSpec {
                standard: "UU PDP",
                control_id: "UU-PDP-PS39",
                control_title: "Pasal 39: Pencegahan Akses Tidak Sah & Pengamanan Sistem Elektronik",
                domains: &[
                    SecurityDomain::ConfigurationHardening,
                    SecurityDomain::VulnerabilityManagement,
                ],
            },
            ControlSpec {
                standard: "UU PDP",
                control_id: "UU-PDP-PS46",
                control_title: "Pasal 46: Mitigasi Insiden & Penambalan Kerentanan Kritis",
                domains: &[
                    SecurityDomain::VulnerabilityManagement,
                    SecurityDomain::ApplicationAndApi,
                ],
            },
        ],
        ComplianceFramework::Iso27001 => &[
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.5.15",
                control_title: "Access Control & Exposed Credential Prevention",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.8.8",
                control_title: "Management of Technical Vulnerabilities",
                domains: &[SecurityDomain::VulnerabilityManagement],
            },
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.8.9",
                control_title: "Configuration Management (CIS Benchmarks & Hardening)",
                domains: &[SecurityDomain::ConfigurationHardening],
            },
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.8.20",
                control_title: "Networks Security & Attack Surface Exposure",
                domains: &[SecurityDomain::NetworkAndTransport],
            },
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.8.24",
                control_title: "Use of Cryptography (TLS & Mobile Transport Security)",
                domains: &[
                    SecurityDomain::NetworkAndTransport,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
            ControlSpec {
                standard: "ISO 27001",
                control_id: "A.8.26",
                control_title: "Application Security Requirements (Web, API, & Mobile Static)",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
        ],
        ComplianceFramework::OjkBi => &[
            ControlSpec {
                standard: "OJK/BI",
                control_id: "POJK11-PS22",
                control_title: "Pasal 22: Ketahanan Siber & Pemantauan Risiko Berkelanjutan",
                domains: &[
                    SecurityDomain::VulnerabilityManagement,
                    SecurityDomain::NetworkAndTransport,
                ],
            },
            ControlSpec {
                standard: "OJK/BI",
                control_id: "POJK11-PS23",
                control_title: "Pasal 23: Pengamanan Konfigurasi Infrastruktur & Jaringan",
                domains: &[
                    SecurityDomain::ConfigurationHardening,
                    SecurityDomain::NetworkAndTransport,
                ],
            },
            ControlSpec {
                standard: "OJK/BI",
                control_id: "POJK11-PS24",
                control_title: "Pasal 24: Penilaian Kerentanan Berkala & Pelaksanaan Remediasi",
                domains: &[SecurityDomain::VulnerabilityManagement],
            },
            ControlSpec {
                standard: "OJK/BI",
                control_id: "POJK11-PS26",
                control_title: "Pasal 26: Keamanan Kanal Digital, API Terbuka, & Aplikasi Mobile",
                domains: &[
                    SecurityDomain::ApplicationAndApi,
                    SecurityDomain::MobileAndSecrets,
                ],
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(framework: ComplianceFramework) -> ComplianceSnapshotInput {
        let now = Utc::now();
        ComplianceSnapshotInput {
            tenant_id: Uuid::new_v4(),
            tenant_name: "PT Kawal FinTech".to_string(),
            tenant_slug: "pt-kawal-fintech".to_string(),
            report_id: Uuid::new_v4(),
            title: format!("Audit {}", framework.as_str()),
            framework,
            plan_code: "pro".to_string(),
            retention_days: 180,
            generated_at: now,
            expires_at: now + chrono::Duration::days(180),
            active_servers: 3,
            offline_servers: 0,
            verified_domains: 2,
            verified_apis: 1,
            mobile_apps: 1,
            posture_score: 76.5,
            external_scans_completed: 2,
            mobile_scans_completed: 1,
            findings: vec![
                ComplianceFindingInput {
                    id: Uuid::new_v4(),
                    asset_name: "prod-api-01".to_string(),
                    asset_identifier: "api.example.com".to_string(),
                    asset_type: "api_endpoint".to_string(),
                    title: "Unauthenticated endpoint leaked api_key=sk_live_ABCDEF1234567890".to_string(),
                    fingerprint: "dast:auth:public".to_string(),
                    severity: "critical".to_string(),
                    exposure: "public_and_active_confirmed".to_string(),
                    status: "open".to_string(),
                    contextual_risk_score: 9.6,
                    reason: Some("contact dev@internal.corp".to_string()),
                },
                ComplianceFindingInput {
                    id: Uuid::new_v4(),
                    asset_name: "prod-web-01".to_string(),
                    asset_identifier: "10.20.30.40".to_string(),
                    asset_type: "server".to_string(),
                    title: "OpenSSL CVE-2024-9999 outdated package".to_string(),
                    fingerprint: "cve:CVE-2024-9999".to_string(),
                    severity: "high".to_string(),
                    exposure: "public_exposed".to_string(),
                    status: "resolved".to_string(),
                    contextual_risk_score: 8.1,
                    reason: None,
                },
            ],
            remediations: vec![ComplianceRemediationInput {
                playbook_id: "pkg.upgrade".to_string(),
                status: "completed".to_string(),
                rollback_performed: false,
                before_state: Some("openssl=3.0.2 token=Bearer secretToken1234567890".to_string()),
                after_state: Some("openssl=3.0.14".to_string()),
                completed_at: Some(now),
            }],
        }
    }

    #[test]
    fn maps_uu_pdp_iso_ojk_controls_and_redacts_all_secrets() {
        for fw in [
            ComplianceFramework::UuPdp,
            ComplianceFramework::Iso27001,
            ComplianceFramework::OjkBi,
        ] {
            let compiled = ComplianceMapperService::compile(sample_snapshot(fw));
            assert!(!compiled.control_mappings.is_empty());
            assert_eq!(compiled.disclaimer_version, DISCLAIMER_VERSION);
            assert!(compiled.disclaimer_body.contains("PTaaS"));
            assert!(compiled.summary.redactions_applied >= 3);
            let serialized = serde_json::to_string(&compiled).unwrap();
            assert!(!serialized.contains("sk_live_ABCDEF1234567890"));
            assert!(!serialized.contains("dev@internal.corp"));
            assert!(!serialized.contains("secretToken1234567890"));
            assert!(
                compiled
                    .control_mappings
                    .iter()
                    .any(|c| c.status == ControlComplianceStatus::Gap),
                "Critical open API finding must flag Gap in {:?}",
                fw
            );
        }
    }
}
