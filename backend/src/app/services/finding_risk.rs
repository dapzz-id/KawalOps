use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum Environment {
    Production,
    Staging,
    QA,
}

impl Environment {
    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "Production" => Some(Self::Production),
            "Staging" => Some(Self::Staging),
            "QA" => Some(Self::QA),
            _ => None,
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Self::Production => 3,
            Self::Staging => 2,
            Self::QA => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    PublicAndActiveConfirmed,
    PublicExposed,
    InternalOnly,
    InactivePackageConfirmed,
}

impl Exposure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicAndActiveConfirmed => "public_and_active_confirmed",
            Self::PublicExposed => "public_exposed",
            Self::InternalOnly => "internal_only",
            Self::InactivePackageConfirmed => "inactive_package_confirmed",
        }
    }
}

pub fn contextual_risk(
    cvss: Option<f64>,
    severity: Severity,
    environment: Environment,
    exposure: Exposure,
) -> Option<(f64, Severity)> {
    let base = cvss.unwrap_or(match severity {
        Severity::Critical => 9.0,
        Severity::High => 7.5,
        Severity::Medium => 5.0,
        Severity::Low => 2.5,
        Severity::Info => 0.0,
    });
    if !(0.0..=10.0).contains(&base) {
        return None;
    }
    let environment_modifier = match environment {
        Environment::Production => 1.0,
        Environment::Staging => 0.0,
        Environment::QA => -0.5,
    };
    let exposure_modifier = match exposure {
        Exposure::PublicAndActiveConfirmed => 1.5,
        Exposure::PublicExposed => 0.5,
        Exposure::InternalOnly => 0.0,
        Exposure::InactivePackageConfirmed => -1.5,
    };
    let score = (base + environment_modifier + exposure_modifier).clamp(0.0, 10.0);
    let contextual_severity = match score {
        9.0.. => Severity::Critical,
        7.0.. => Severity::High,
        4.0.. => Severity::Medium,
        0.0 => Severity::Info,
        _ => Severity::Low,
    };
    Some((score, contextual_severity))
}

pub fn asset_posture_score(critical: u32, high: u32, medium: u32, low: u32) -> u32 {
    let penalty = critical.saturating_mul(15).min(60)
        + high.saturating_mul(8).min(40)
        + medium.saturating_mul(3).min(25)
        + low.min(10);
    100_u32.saturating_sub(penalty)
}

pub fn weighted_posture(scores: impl IntoIterator<Item = (Environment, u32)>) -> (f64, bool) {
    let mut total = 0.0;
    let mut weight_sum = 0.0;
    for (environment, score) in scores {
        let weight = f64::from(environment.weight());
        weight_sum += weight;
        total += f64::from(score) * weight;
    }
    if weight_sum == 0.0 {
        return (100.0, false);
    }
    (total / weight_sum, true)
}
