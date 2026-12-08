use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct CreateComplianceReportRequest {
    pub framework: String,
    pub title: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReportFilter {
    pub framework: Option<String>,
    pub status: Option<String>,
}
