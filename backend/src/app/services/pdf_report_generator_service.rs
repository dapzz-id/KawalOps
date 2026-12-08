use std::fmt::Write as _;

use crate::app::services::compliance_mapper_service::{
    CompiledComplianceReport, ControlComplianceStatus,
};

const PAGE_WIDTH_PT: f32 = 595.0; // A4 width (pt)
const PAGE_HEIGHT_PT: f32 = 842.0; // A4 height (pt)
const MARGIN_X: f32 = 42.0;
const TOP_Y: f32 = 790.0;
const BOTTOM_Y: f32 = 58.0;
const CONTENT_WIDTH: f32 = PAGE_WIDTH_PT - 2.0 * MARGIN_X;
const MAX_RENDERED_FINDINGS: usize = 100;

/// Pure-Rust, zero-Chromium PDF 1.4 compliance report renderer.
/// Produces standard ISO-32000 PDF bytes directly in bounded RAM using built-in
/// Type1 Helvetica / Helvetica-Bold / Courier fonts without touching VPS disk.
pub struct PdfReportGeneratorService;

impl PdfReportGeneratorService {
    pub fn render_pdf(report: &CompiledComplianceReport) -> Vec<u8> {
        let mut builder = PageStreamBuilder::new(
            report.title.clone(),
            report.framework_display.clone(),
            report.generated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        );

        builder.draw_cover_header(report);
        builder.draw_disclaimer_box(&report.disclaimer_heading, &report.disclaimer_body);
        builder.draw_kpi_summary(report);
        builder.draw_controls_section(report);
        builder.draw_findings_section(report);
        builder.draw_remediations_section(report);

        let pages = builder.finish_pages();
        encode_pdf_1_4(&pages)
    }
}

struct PageStreamBuilder {
    title: String,
    framework_display: String,
    generated_label: String,
    pages: Vec<String>,
    current: String,
    y: f32,
}

impl PageStreamBuilder {
    fn new(title: String, framework_display: String, generated_label: String) -> Self {
        let mut s = Self {
            title,
            framework_display,
            generated_label,
            pages: Vec::new(),
            current: String::with_capacity(8192),
            y: TOP_Y,
        };
        s.start_first_page();
        s
    }

    fn start_first_page(&mut self) {
        self.y = TOP_Y;
    }

    fn start_continuation_page(&mut self) {
        let old = std::mem::take(&mut self.current);
        if !old.is_empty() {
            self.pages.push(old);
        }
        self.y = TOP_Y;
        // Slim running top bar
        self.fill_rect(MARGIN_X, self.y + 8.0, CONTENT_WIDTH, 20.0, 0.09, 0.14, 0.24);
        self.draw_text(
            "/F2",
            8.5,
            MARGIN_X + 8.0,
            self.y + 14.0,
            1.0,
            1.0,
            1.0,
            &format!("KAWALOPS | {} — {}", self.framework_display, self.title),
        );
        self.y -= 18.0;
    }

    fn ensure_space(&mut self, required_pt: f32) {
        if self.y - required_pt < BOTTOM_Y {
            self.start_continuation_page();
        }
    }

    fn finish_pages(mut self) -> Vec<String> {
        if !self.current.is_empty() {
            self.pages.push(self.current);
        }
        let total = self.pages.len().max(1);
        for (idx, page_stream) in self.pages.iter_mut().enumerate() {
            let page_no = idx + 1;
            let footer = format!(
                "0.82 0.85 0.90 RG 0.6 w {x1:.1} {ly:.1} m {x2:.1} {ly:.1} l S\n\
                 BT /F1 8 Tf 0.35 0.40 0.48 rg 1 0 0 1 {x1:.1} 30.0 Tm ({left}) Tj ET\n\
                 BT /F2 8 Tf 0.25 0.30 0.38 rg 1 0 0 1 482.0 30.0 Tm (Page {p} of {t}) Tj ET\n",
                x1 = MARGIN_X,
                x2 = PAGE_WIDTH_PT - MARGIN_X,
                ly = 44.0,
                left = pdf_escape(&format!(
                    "Confidential Compliance Artifact | Generated {}",
                    self.generated_label
                )),
                p = page_no,
                t = total
            );
            page_stream.push_str(&footer);
        }
        self.pages
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, g: f32, b: f32) {
        let _ = writeln!(
            self.current,
            "{r:.3} {g:.3} {b:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, g: f32, b: f32, lw: f32) {
        let _ = writeln!(
            self.current,
            "{r:.3} {g:.3} {b:.3} RG {lw:.2} w {x:.2} {y:.2} {w:.2} {h:.2} re S"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_text(
        &mut self,
        font_ref: &str,
        size: f32,
        x: f32,
        y: f32,
        r: f32,
        g: f32,
        b: f32,
        text: &str,
    ) {
        let _ = writeln!(
            self.current,
            "BT {font_ref} {size:.1} Tf {r:.3} {g:.3} {b:.3} rg 1 0 0 1 {x:.2} {y:.2} Tm ({}) Tj ET",
            pdf_escape(text)
        );
    }

    fn draw_section_heading(&mut self, title: &str) {
        self.ensure_space(34.0);
        self.fill_rect(MARGIN_X, self.y - 16.0, 4.0, 14.0, 0.11, 0.42, 0.85);
        self.draw_text(
            "/F2",
            11.0,
            MARGIN_X + 10.0,
            self.y - 13.0,
            0.09,
            0.14,
            0.24,
            title,
        );
        self.y -= 24.0;
    }

    fn draw_cover_header(&mut self, report: &CompiledComplianceReport) {
        let banner_h = 82.0;
        let banner_y = self.y - banner_h + 12.0;
        self.fill_rect(MARGIN_X, banner_y, CONTENT_WIDTH, banner_h, 0.09, 0.14, 0.24);

        self.draw_text(
            "/F2",
            14.5,
            MARGIN_X + 14.0,
            banner_y + 56.0,
            1.0,
            1.0,
            1.0,
            &format!("KAWALOPS — {}", report.framework_display),
        );
        self.draw_text(
            "/F1",
            10.0,
            MARGIN_X + 14.0,
            banner_y + 39.0,
            0.84,
            0.90,
            0.98,
            &format!("{}  |  Tenant: {} ({})", report.title, report.tenant_name, report.tenant_slug),
        );
        self.draw_text(
            "/F3",
            8.0,
            MARGIN_X + 14.0,
            banner_y + 22.0,
            0.70,
            0.80,
            0.94,
            &format!(
                "Report ID: {} | Plan: {} | Retention: {}d | DLP Redactions: {}",
                report.report_id,
                report.plan_code.to_ascii_uppercase(),
                report.retention_days,
                report.summary.redactions_applied
            ),
        );
        self.draw_text(
            "/F3",
            8.0,
            MARGIN_X + 14.0,
            banner_y + 9.0,
            0.70,
            0.80,
            0.94,
            &format!(
                "Generated: {} | Expires: {} | Disclaimer: {}",
                report.generated_at.format("%Y-%m-%d %H:%M UTC"),
                report.expires_at.format("%Y-%m-%d %H:%M UTC"),
                report.disclaimer_version
            ),
        );

        self.y = banner_y - 14.0;
    }

    fn draw_disclaimer_box(&mut self, heading: &str, body: &str) {
        let lines = wrap_text(body, 96);
        let box_h = 26.0 + (lines.len() as f32) * 11.5;
        self.ensure_space(box_h + 10.0);
        let box_y = self.y - box_h;

        self.fill_rect(MARGIN_X, box_y, CONTENT_WIDTH, box_h, 0.98, 0.95, 0.89);
        self.stroke_rect(MARGIN_X, box_y, CONTENT_WIDTH, box_h, 0.80, 0.56, 0.14, 0.9);
        self.draw_text(
            "/F2",
            8.8,
            MARGIN_X + 10.0,
            self.y - 14.0,
            0.55,
            0.33,
            0.03,
            heading,
        );
        let mut ty = self.y - 27.0;
        for line in lines {
            self.draw_text("/F1", 8.0, MARGIN_X + 10.0, ty, 0.25, 0.20, 0.12, &line);
            ty -= 11.5;
        }
        self.y = box_y - 14.0;
    }

    fn draw_kpi_summary(&mut self, report: &CompiledComplianceReport) {
        self.draw_section_heading("1. EXECUTIVE SECURITY POSTURE & ASSET KPI SUMMARY");
        self.ensure_space(76.0);
        let box_h = 68.0;
        let box_y = self.y - box_h;
        self.fill_rect(MARGIN_X, box_y, CONTENT_WIDTH, box_h, 0.95, 0.97, 0.99);
        self.stroke_rect(MARGIN_X, box_y, CONTENT_WIDTH, box_h, 0.80, 0.85, 0.91, 0.7);

        let s = &report.summary;
        self.draw_text(
            "/F2",
            10.0,
            MARGIN_X + 12.0,
            self.y - 18.0,
            0.09,
            0.14,
            0.24,
            &format!(
                "Security Posture Score: {:.1}/100   |   Total Findings: {}   |   Resolved/Closed: {}",
                s.posture_score, s.total_findings, s.resolved_total
            ),
        );
        self.draw_text(
            "/F1",
            8.8,
            MARGIN_X + 12.0,
            self.y - 34.0,
            0.18,
            0.24,
            0.33,
            &format!(
                "Assets: {} Active / {} Offline Servers | {} Verified Domains | {} Verified APIs | {} Mobile Apps",
                s.active_servers, s.offline_servers, s.verified_domains, s.verified_apis, s.mobile_apps
            ),
        );
        self.draw_text(
            "/F1",
            8.8,
            MARGIN_X + 12.0,
            self.y - 49.0,
            0.18,
            0.24,
            0.33,
            &format!(
                "Active Findings -> Critical: {} | High: {} | Medium: {} | Low: {} | Info: {}",
                s.open_critical, s.open_high, s.open_medium, s.open_low, s.open_info
            ),
        );
        self.draw_text(
            "/F1",
            8.8,
            MARGIN_X + 12.0,
            self.y - 62.0,
            0.18,
            0.24,
            0.33,
            &format!(
                "Phase 2 Telemetry -> Ext Scans: {} | Mobile Scans: {} | Remediations Completed: {} | Auto-Rolled Back: {}",
                s.external_scans_completed,
                s.mobile_scans_completed,
                s.remediations_completed,
                s.remediations_rolled_back
            ),
        );

        self.y = box_y - 16.0;
    }

    fn draw_controls_section(&mut self, report: &CompiledComplianceReport) {
        self.draw_section_heading(&format!(
            "2. REGULATORY CONTROL MAPPING ({} CONTROLS: {} COMPLIANT / {} ATTENTION / {} GAP)",
            report.summary.controls_total,
            report.summary.controls_compliant,
            report.summary.controls_attention,
            report.summary.controls_gap,
        ));

        for row in &report.control_mappings {
            let evidence_lines = wrap_text(&format!("Evidence: {}", row.sample_evidence), 92);
            let row_h = 28.0 + (evidence_lines.len() as f32) * 10.5;
            self.ensure_space(row_h + 6.0);
            let row_y = self.y - row_h;

            self.stroke_rect(MARGIN_X, row_y, CONTENT_WIDTH, row_h, 0.84, 0.87, 0.92, 0.5);
            let (br, bg, bb) = match row.status {
                ControlComplianceStatus::Compliant => (0.10, 0.52, 0.28),
                ControlComplianceStatus::Attention => (0.76, 0.45, 0.05),
                ControlComplianceStatus::Gap => (0.74, 0.14, 0.14),
            };
            self.fill_rect(MARGIN_X + CONTENT_WIDTH - 82.0, self.y - 17.0, 74.0, 13.0, br, bg, bb);
            self.draw_text(
                "/F2",
                7.6,
                MARGIN_X + CONTENT_WIDTH - 77.0,
                self.y - 13.5,
                1.0,
                1.0,
                1.0,
                row.status.badge_label(),
            );
            self.draw_text(
                "/F2",
                8.8,
                MARGIN_X + 8.0,
                self.y - 13.5,
                0.09,
                0.14,
                0.24,
                &format!(
                    "[{}] {} (Open: {}, Crit/High: {}, Resolved: {})",
                    row.control_id,
                    truncate_str(&row.control_title, 58),
                    row.active_finding_count,
                    row.critical_high_count,
                    row.resolved_count
                ),
            );
            let mut ty = self.y - 26.0;
            for line in evidence_lines {
                self.draw_text("/F1", 7.8, MARGIN_X + 10.0, ty, 0.30, 0.35, 0.43, &line);
                ty -= 10.5;
            }
            self.y = row_y - 5.0;
        }
        self.y -= 10.0;
    }

    fn draw_findings_section(&mut self, report: &CompiledComplianceReport) {
        self.draw_section_heading("3. DLP-REDACTED VULNERABILITY & EXPOSURE FINDINGS LEDGER");
        if report.findings.is_empty() {
            self.ensure_space(22.0);
            self.draw_text(
                "/F1",
                9.0,
                MARGIN_X + 8.0,
                self.y - 12.0,
                0.22,
                0.28,
                0.36,
                "No findings recorded for this tenant during the reporting period.",
            );
            self.y -= 24.0;
            return;
        }

        for (idx, f) in report.findings.iter().take(MAX_RENDERED_FINDINGS).enumerate() {
            let controls = if f.mapped_controls.is_empty() {
                "GENERAL".to_string()
            } else {
                f.mapped_controls.join(", ")
            };
            let header = format!(
                "{}. [{}] [{}] {} ({}) | Score: {:.1} | Exposure: {}",
                idx + 1,
                f.severity.to_ascii_uppercase(),
                f.status.to_ascii_uppercase(),
                f.asset_name,
                f.asset_type,
                f.contextual_risk_score,
                f.exposure
            );
            let title_lines = wrap_text(&format!("{}  [Controls: {}]", f.title, controls), 94);
            let item_h = 16.0 + (title_lines.len() as f32) * 10.5;
            self.ensure_space(item_h + 6.0);

            self.draw_text("/F2", 8.2, MARGIN_X + 6.0, self.y - 10.0, 0.11, 0.17, 0.28, &truncate_str(&header, 98));
            let mut ty = self.y - 21.0;
            for line in title_lines {
                self.draw_text("/F1", 7.9, MARGIN_X + 14.0, ty, 0.25, 0.30, 0.38, &line);
                ty -= 10.5;
            }
            self.y -= item_h + 4.0;
        }
        self.y -= 8.0;
    }

    fn draw_remediations_section(&mut self, report: &CompiledComplianceReport) {
        self.draw_section_heading("4. ALLOWLISTED SAFE AGENT REMEDIATION & ROLLBACK LOG");
        if report.remediations.is_empty() {
            self.ensure_space(20.0);
            self.draw_text(
                "/F1",
                8.8,
                MARGIN_X + 6.0,
                self.y - 12.0,
                0.25,
                0.30,
                0.38,
                "No allowlisted remediation jobs recorded for this tenant.",
            );
            self.y -= 22.0;
            return;
        }

        for r in report.remediations.iter().take(25) {
            let ts = r
                .completed_at
                .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "pending".to_string());
            let summary = format!(
                "Playbook: {} | Status: {} | Rollback: {} | Timestamp: {}",
                r.playbook_id,
                r.status,
                if r.rollback_performed { "YES" } else { "NO" },
                ts
            );
            let before = r.before_state.as_deref().unwrap_or("-");
            let after = r.after_state.as_deref().unwrap_or("-");
            let state_line = format!("Before: {}  ->  After: {}", truncate_str(before, 42), truncate_str(after, 42));

            self.ensure_space(28.0);
            self.draw_text("/F2", 8.2, MARGIN_X + 6.0, self.y - 10.0, 0.11, 0.17, 0.28, &summary);
            self.draw_text("/F3", 7.6, MARGIN_X + 12.0, self.y - 21.0, 0.30, 0.35, 0.43, &state_line);
            self.y -= 28.0;
        }
    }
}

fn encode_pdf_1_4(pages: &[String]) -> Vec<u8> {
    let page_count = pages.len().max(1);
    let mut objects: Vec<String> = Vec::with_capacity(5 + page_count * 2);

    // Object 1: Catalog
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());

    // Object 2: Pages root (Page objects sit at 6, 8, 10, ...)
    let mut kids = String::new();
    for i in 0..page_count {
        let page_obj_id = 6 + i * 2;
        if !kids.is_empty() {
            kids.push(' ');
        }
        let _ = write!(kids, "{page_obj_id} 0 R");
    }
    objects.push(format!("<< /Type /Pages /Kids [ {kids} ] /Count {page_count} >>"));

    // Objects 3, 4, 5: Standard 14 Type1 Fonts
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_string());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".to_string());

    // Pairs of (Page, Content Stream)
    for (i, stream) in pages.iter().enumerate() {
        let content_obj_id = 7 + i * 2;
        let page_obj = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH_PT:.0} {PAGE_HEIGHT_PT:.0}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_obj_id} 0 R >>"
        );
        let content_obj = format!(
            "<< /Length {} >>\nstream\n{stream}endstream",
            stream.len()
        );
        objects.push(page_obj);
        objects.push(content_obj);
    }

    let mut out = Vec::with_capacity(16 * 1024);
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = Vec::with_capacity(objects.len());
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        let obj_num = idx + 1;
        out.extend_from_slice(format!("{obj_num} 0 obj\n{body}\nendobj\n").as_bytes());
    }

    let xref_offset = out.len();
    let total_entries = objects.len() + 1;
    out.extend_from_slice(format!("xref\n0 {total_entries}\n0000000000 65535 f\r\n").as_bytes());
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {total_entries} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

fn pdf_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let mapped = match ch {
            '\u{2014}' | '\u{2013}' => '-',
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201C}' | '\u{201D}' => '"',
            '\r' | '\n' | '\t' => ' ',
            c if c.is_ascii() && !c.is_ascii_control() => c,
            _ => '?',
        };
        match mapped {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            other => out.push(other),
        }
    }
    out
}

fn truncate_str(raw: &str, max_chars: usize) -> String {
    let count = raw.chars().count();
    if count <= max_chars {
        raw.to_string()
    } else {
        let keep = max_chars.saturating_sub(3);
        let prefix: String = raw.chars().take(keep).collect();
        format!("{prefix}...")
    }
}

fn wrap_text(raw: &str, max_cols: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in raw.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= max_cols {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;
    use crate::app::services::compliance_mapper_service::{
        ComplianceFindingInput, ComplianceFramework, ComplianceMapperService,
        ComplianceSnapshotInput,
    };

    #[test]
    fn generates_valid_multipage_pdf_1_4_with_exact_xref_and_no_leaked_secrets() {
        let now = Utc::now();
        let findings: Vec<ComplianceFindingInput> = (0..45)
            .map(|i| ComplianceFindingInput {
                id: Uuid::new_v4(),
                asset_name: format!("srv-{i:02}"),
                asset_identifier: format!("srv-{i:02}.internal"),
                asset_type: if i % 2 == 0 { "server" } else { "api_endpoint" }.to_string(),
                title: format!(
                    "Finding #{i} leaked_jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456 on TLS"
                ),
                fingerprint: if i % 2 == 0 {
                    format!("cis:check-{i}")
                } else {
                    format!("dast:cors-{i}")
                },
                severity: if i < 5 { "critical" } else { "medium" }.to_string(),
                exposure: "public_exposed".to_string(),
                status: "open".to_string(),
                contextual_risk_score: 8.5,
                reason: None,
            })
            .collect();

        let compiled = ComplianceMapperService::compile(ComplianceSnapshotInput {
            tenant_id: Uuid::new_v4(),
            tenant_name: "PT Bank Nusantara".to_string(),
            tenant_slug: "pt-bank-nusantara".to_string(),
            report_id: Uuid::new_v4(),
            title: "OJK & ISO Audit Q4".to_string(),
            framework: ComplianceFramework::OjkBi,
            plan_code: "pro".to_string(),
            retention_days: 180,
            generated_at: now,
            expires_at: now + chrono::Duration::days(180),
            active_servers: 12,
            offline_servers: 1,
            verified_domains: 4,
            verified_apis: 3,
            mobile_apps: 2,
            posture_score: 64.2,
            external_scans_completed: 6,
            mobile_scans_completed: 2,
            findings,
            remediations: Vec::new(),
        });

        let pdf = PdfReportGeneratorService::render_pdf(&compiled);
        let text = String::from_utf8_lossy(&pdf);

        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        assert!(text.contains("KAWALOPS"));
        assert!(text.contains("POJK11-PS22"));
        assert!(text.contains("PTaaS"));
        assert!(text.contains("Page 2 of"));
        // Verify raw JWT secret never entered rendered PDF bytes
        assert!(!text.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));

        // Verify byte-exact xref table offsets (using raw byte positions, not lossy UTF-8 text)
        let xref_pos = pdf
            .windows(5)
            .position(|w| w == b"xref\n")
            .expect("xref marker");
        let startxref_pos = pdf
            .windows(10)
            .position(|w| w == b"startxref\n")
            .expect("startxref marker");
        let startxref_val: usize = std::str::from_utf8(&pdf[startxref_pos + 10..])
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(startxref_val, xref_pos);

        let trailer_pos = pdf
            .windows(8)
            .position(|w| w == b"trailer\n")
            .expect("trailer marker");
        let xref_section = std::str::from_utf8(&pdf[xref_pos..trailer_pos]).unwrap();
        let mut obj_index = 0usize;
        for line in xref_section.lines().skip(2) {
            if obj_index > 0 {
                let offset: usize = line[..10].parse().unwrap();
                let expected_hdr = format!("{obj_index} 0 obj\n");
                assert!(
                    pdf[offset..].starts_with(expected_hdr.as_bytes()),
                    "xref offset {offset} must point to `{expected_hdr}`"
                );
            }
            obj_index += 1;
        }
        assert!(obj_index >= 8);
    }
}
