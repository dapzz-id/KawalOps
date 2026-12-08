use axum::{
    body::Bytes,
    extract::{Path, Query, State},
};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            middleware::auth_jwt::AuthJwt,
            requests::copilot_request::{
                normalize_locale, CopilotGenerateRequest, CopilotLocaleQuery,
            },
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::copilot_service::{CopilotResultPayload, CopilotService},
    },
    bootstrap::app_state::AppState,
};

pub async fn generate(
    State(state): State<AppState>,
    session: AuthJwt,
    Path(finding_id): Path<Uuid>,
    body: Bytes,
) -> ApiResult<CopilotResultPayload> {
    session.require("finding.triage")?;

    let req: CopilotGenerateRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CopilotGenerateRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| ApiError::invalid("Invalid Copilot JSON payload"))?
    };

    let locale = normalize_locale(req.locale.as_deref())?;
    let force_refresh = req.refresh.unwrap_or(false);
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let tenant_id = session.claims.active_tenant_id;
    let user_id = session.claims.sub;

    let result = CopilotService::generate_guidance_for_finding(
        pool,
        state.llm_client.as_ref(),
        &state.config.ai,
        session.tx,
        tenant_id,
        user_id,
        finding_id,
        locale,
        force_refresh,
    )
    .await?;

    success(result)
}

pub async fn get_saved(
    mut session: AuthJwt,
    Path(finding_id): Path<Uuid>,
    Query(query): Query<CopilotLocaleQuery>,
) -> ApiResult<CopilotResultPayload> {
    session.require("finding.read")?;
    let locale = normalize_locale(query.locale.as_deref())?;
    let tenant_id = session.claims.active_tenant_id;

    let saved = CopilotService::get_saved_guidance(&mut session.tx, tenant_id, finding_id, locale)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;

    success(saved)
}
