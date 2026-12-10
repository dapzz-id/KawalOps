use axum::{
    extract::{ws::WebSocketUpgrade, Path, State},
    http::{header::ORIGIN, HeaderMap},
    response::Response,
};
use uuid::Uuid;

use crate::{
    app::{http::resources::control_plane::ApiError, services::browser_ssh_service},
    bootstrap::app_state::AppState,
};

pub async fn upgrade(
    State(state): State<AppState>,
    Path(asset): Path<Uuid>,
    headers: HeaderMap,
    web_socket: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if !state.browser_ssh.has_endpoint(asset) && !state.browser_ssh.agent_relay_enabled() {
        return Err(ApiError::NOT_FOUND);
    }
    if headers.get(ORIGIN).and_then(|value| value.to_str().ok())
        != Some(state.config.app.frontend_url.trim_end_matches('/'))
    {
        return Err(ApiError::FORBIDDEN);
    }
    Ok(web_socket
        .max_frame_size(32 * 1024)
        .max_message_size(32 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(64 * 1024)
        .on_upgrade(move |socket| browser_ssh_service::accept(socket, state, asset)))
}

#[cfg(target_os = "linux")]
pub async fn agent_upgrade(
    State(state): State<AppState>,
    Path((tenant, agent, connection)): Path<(Uuid, Uuid, Uuid)>,
    mut request: axum::extract::Request,
) -> Result<Response, ApiError> {
    use axum::{
        http::{
            header::{CONNECTION, UPGRADE},
            StatusCode,
        },
        response::IntoResponse,
    };
    use browser_ssh_service::outbound::{certificate_current, PROTOCOL};

    if !state.browser_ssh.agent_relay_enabled() {
        return Err(ApiError::NOT_FOUND);
    }
    if request
        .headers()
        .get(UPGRADE)
        .and_then(|value| value.to_str().ok())
        != Some(PROTOCOL)
    {
        return Err(ApiError::invalid("Invalid SSH agent transport"));
    }
    let (mut tx, fingerprint) =
        super::agent_controller::authenticated(&state, request.headers(), tenant, agent).await?;
    if !certificate_current(&mut tx, agent, &fingerprint).await? {
        return Err(ApiError::FORBIDDEN);
    }
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM managed_ssh_connections c
            JOIN server_agents s ON (s.tenant_id,s.id)=(c.tenant_id,c.agent_id)
            JOIN assets a ON (a.tenant_id,a.id)=(c.tenant_id,c.asset_id)
            JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id,d.id)=(c.tenant_id,c.asset_id,c.device_id)
            WHERE c.id=$1 AND s.id=$2 AND c.agent_relay AND c.expires_at>now() AND c.certificate IS NOT NULL
              AND a.status='active' AND a.archived_at IS NULL AND s.revoked_at IS NULL AND NOT s.retirement_only
              AND s.browser_ssh_agent_relay AND s.managed_ssh_issuer=c.issuer
              AND s.browser_ssh_host_pin=c.issuer->>'host_key_fingerprint' AND d.revoked_at IS NULL
        )",
    ).bind(connection).bind(agent).fetch_one(&mut *tx).await?;
    if !permitted {
        return Err(ApiError::FORBIDDEN);
    }
    tx.commit().await?;

    let _permit = state
        .browser_ssh
        .outbound
        .handshakes
        .try_acquire()
        .map_err(|_| ApiError::RATE_LIMITED)?;
    let upgrade = hyper::upgrade::on(&mut request);
    let send = state
        .browser_ssh
        .outbound
        .claim((tenant, agent, connection))
        .await
        .ok_or(ApiError::NOT_FOUND)?;
    tokio::spawn(async move {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), upgrade).await
        {
            let _ = send.send((hyper_util::rt::TokioIo::new(stream), fingerprint));
        }
    });
    Ok((
        StatusCode::SWITCHING_PROTOCOLS,
        [(CONNECTION, "upgrade"), (UPGRADE, PROTOCOL)],
    )
        .into_response())
}
