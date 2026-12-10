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
    if !state.browser_ssh.has_endpoint(asset) {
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
