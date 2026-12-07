use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::app::http::middleware::rbac_guard::allows;
use crate::app::services::finding_risk::{contextual_risk, Environment, Exposure, Severity};

pub struct NewFinding<'a> {
    pub title: &'a str,
    pub fingerprint: &'a str,
    pub base_cvss: Option<f64>,
    pub source_severity: Severity,
    pub exposure: Exposure,
}

/// Store a finding inside the caller's tenant transaction. PostgreSQL enqueues
/// notifications when a new critical Production finding is written.
pub async fn record(
    tx: &mut Transaction<'_, Postgres>,
    asset_id: Uuid,
    input: NewFinding<'_>,
) -> Result<Option<Uuid>, sqlx::Error> {
    let environment: String =
        sqlx::query_scalar("SELECT environment FROM assets WHERE id = $1 FOR SHARE")
            .bind(asset_id)
            .fetch_one(&mut **tx)
            .await?;
    let environment = Environment::from_database(&environment)
        .ok_or_else(|| sqlx::Error::Protocol("Invalid asset environment".to_owned()))?;
    let (score, severity) = contextual_risk(
        input.base_cvss,
        input.source_severity,
        environment,
        input.exposure,
    )
    .ok_or_else(|| sqlx::Error::Protocol("Invalid base CVSS".to_owned()))?;
    sqlx::query_scalar("INSERT INTO findings (tenant_id, asset_id, title, fingerprint, base_cvss, source_severity, exposure, contextual_risk_score, severity)
        VALUES (app_current_tenant_id(), $1, $2, $3, $4::float8::numeric, $5, $6, $7::float8::numeric, $8)
        ON CONFLICT (tenant_id, asset_id, fingerprint) DO NOTHING RETURNING id")
        .bind(asset_id).bind(input.title).bind(input.fingerprint).bind(input.base_cvss)
        .bind(input.source_severity.as_str()).bind(input.exposure.as_str()).bind(score).bind(severity.as_str())
        .fetch_optional(&mut **tx).await
}

pub async fn recompute_for_environment(
    tx: &mut Transaction<'_, Postgres>,
    asset: Uuid,
    environment: Environment,
) -> Result<(), sqlx::Error> {
    type FindingSource = (Uuid, Option<f64>, String, String);
    let mut cursor: Option<Uuid> = None;
    loop {
        let batch: Vec<FindingSource> = sqlx::query_as(
            "SELECT id, base_cvss::float8, source_severity, exposure FROM findings
             WHERE asset_id = $1 AND ($2::uuid IS NULL OR id > $2) ORDER BY id LIMIT 200",
        )
        .bind(asset)
        .bind(cursor)
        .fetch_all(&mut **tx)
        .await?;
        if batch.is_empty() {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(batch.len());
        let mut scores = Vec::with_capacity(batch.len());
        let mut severities = Vec::with_capacity(batch.len());
        for (id, cvss, source, exposure) in batch {
            let source = serde_json::from_value(serde_json::Value::String(source))
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
            let exposure = serde_json::from_value(serde_json::Value::String(exposure))
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
            let (score, severity) = contextual_risk(cvss, source, environment, exposure)
                .ok_or_else(|| sqlx::Error::Protocol("Invalid base CVSS".to_owned()))?;
            ids.push(id);
            scores.push(score);
            severities.push(severity.as_str());
        }
        cursor = ids.last().copied();
        sqlx::query("UPDATE findings f SET contextual_risk_score = input.score::numeric, severity = input.severity, updated_at = now()
             FROM unnest($1::uuid[], $2::float8[], $3::text[]) AS input(id, score, severity) WHERE f.id = input.id")
            .bind(ids).bind(scores).bind(severities).execute(&mut **tx).await?;
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    InProgress,
    Resolved,
    FalsePositive,
    AcceptedRisk,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TriageError {
    Forbidden,
    InvalidTransition,
    ReasonRequired,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Resolved => "resolved",
            Self::FalsePositive => "false_positive",
            Self::AcceptedRisk => "accepted_risk",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        [
            Self::Open,
            Self::InProgress,
            Self::Resolved,
            Self::FalsePositive,
            Self::AcceptedRisk,
        ]
        .into_iter()
        .find(|status| status.as_str() == value)
    }

    pub fn validate_transition(
        self,
        next: Self,
        role: &str,
        reason: Option<&str>,
    ) -> Result<bool, TriageError> {
        use FindingStatus::*;

        let disposition = matches!(self, FalsePositive | AcceptedRisk)
            || matches!(next, FalsePositive | AcceptedRisk);
        if !allows(role, "finding.triage") || (disposition && !allows(role, "finding.disposition"))
        {
            return Err(TriageError::Forbidden);
        }
        if self == next {
            return Ok(false);
        }
        match (self, next) {
            (Open, InProgress | Resolved | FalsePositive | AcceptedRisk)
            | (InProgress, Open | Resolved | FalsePositive | AcceptedRisk)
            | (Resolved, Open | InProgress)
            | (FalsePositive | AcceptedRisk, Open) => {}
            _ => return Err(TriageError::InvalidTransition),
        }
        if matches!(next, FalsePositive | AcceptedRisk)
            && !reason.is_some_and(|value| !value.trim().is_empty())
        {
            return Err(TriageError::ReasonRequired);
        }
        Ok(true)
    }
}
