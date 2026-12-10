#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::{collections::HashMap, net::SocketAddr};

use axum::extract::ws::WebSocket;
use serde::Deserialize;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{app::services::ssrf_guard_service::SsrfGuardService, bootstrap::app_state::AppState};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    address: SocketAddr,
    host_key_fingerprint: String,
}

pub(crate) struct BrowserSsh {
    endpoints: HashMap<Uuid, Endpoint>,
    sockets: Semaphore,
    #[cfg(target_os = "linux")]
    pub(crate) outbound: outbound::AgentRelay,
    #[cfg(target_os = "linux")]
    active: Mutex<ActiveSessions>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct ActiveSessions {
    tenants: HashMap<Uuid, u8>,
    operators: HashMap<Uuid, u8>,
}

#[cfg(target_os = "linux")]
struct SessionSlot<'a> {
    pool: &'a BrowserSsh,
    tenant: Uuid,
    operator: Uuid,
}

#[cfg(target_os = "linux")]
impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        let Ok(mut slots) = self.pool.active.lock() else {
            return;
        };
        release(&mut slots.tenants, self.tenant);
        release(&mut slots.operators, self.operator);
    }
}

#[cfg(target_os = "linux")]
fn release(slots: &mut HashMap<Uuid, u8>, id: Uuid) {
    if let Some(count) = slots.get_mut(&id) {
        *count -= 1;
        if *count == 0 {
            slots.remove(&id);
        }
    }
}

impl BrowserSsh {
    pub(crate) fn from_env() -> Self {
        let enabled = std::env::var("BROWSER_SSH_ENABLED").as_deref() == Ok("true");
        let raw = std::env::var("BROWSER_SSH_ENDPOINTS").unwrap_or_default();
        let endpoints = if cfg!(target_os = "linux") && enabled {
            match parse_endpoints(&raw) {
                Some(endpoints) => endpoints,
                None => {
                    tracing::warn!(
                        "Browser SSH disabled because its endpoint configuration is invalid"
                    );
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };
        Self {
            endpoints,
            sockets: Semaphore::new(8),
            #[cfg(target_os = "linux")]
            outbound: outbound::AgentRelay::new(enabled && std::env::var("BROWSER_SSH_AGENT_RELAY_ENABLED").as_deref() == Ok("true")),
            #[cfg(target_os = "linux")]
            active: Mutex::default(),
        }
    }

    pub(crate) fn agent_relay_enabled(&self) -> bool {
        #[cfg(target_os = "linux")]
        { self.outbound.enabled }
        #[cfg(not(target_os = "linux"))]
        { false }
    }

    pub(crate) fn has_endpoint(&self, asset: Uuid) -> bool {
        self.endpoints.contains_key(&asset)
    }

    #[cfg(target_os = "linux")]
    fn reserve(&self, tenant: Uuid, operator: Uuid) -> Option<SessionSlot<'_>> {
        let mut slots = self.active.lock().ok()?;
        if slots.tenants.get(&tenant).copied().unwrap_or(0) >= 3
            || slots.operators.get(&operator).copied().unwrap_or(0) >= 1
        {
            return None;
        }
        *slots.tenants.entry(tenant).or_default() += 1;
        *slots.operators.entry(operator).or_default() += 1;
        Some(SessionSlot {
            pool: self,
            tenant,
            operator,
        })
    }
}

fn parse_endpoints(raw: &str) -> Option<HashMap<Uuid, Endpoint>> {
    let endpoints: HashMap<Uuid, Endpoint> = serde_json::from_str(raw).ok()?;
    if endpoints.len() > 64
        || endpoints.iter().any(|(asset, entry)| {
            asset.is_nil()
                || entry.address.port() == 0
                || SsrfGuardService::validate_ip(entry.address.ip()).is_err()
                || match entry.address.ip() {
                    // IPv6 transition ranges can encode another destination.
                    std::net::IpAddr::V6(ip) => {
                        let [first, second, ..] = ip.segments();
                        first & 0xe000 != 0x2000
                            || first == 0x2002
                            || (first == 0x2001 && second < 0x0200)
                    }
                    std::net::IpAddr::V4(_) => false,
                }
                || !entry
                    .host_key_fingerprint
                    .parse::<ssh_key::Fingerprint>()
                    .is_ok_and(|pin| pin.algorithm() == ssh_key::HashAlg::Sha256)
        })
    {
        return None;
    }
    Some(endpoints)
}

pub(crate) async fn accept(socket: WebSocket, state: AppState, asset: Uuid) {
    let policy = state.browser_ssh.clone();
    let Ok(_socket_slot) = policy.sockets.try_acquire() else {
        return;
    };
    let endpoint = policy.endpoints.get(&asset).cloned();
    if endpoint.is_none() && !policy.agent_relay_enabled() { return; }
    #[cfg(target_os = "linux")]
    linux::run(socket, state, asset, endpoint).await;
    #[cfg(not(target_os = "linux"))]
    drop((socket, state, asset, endpoint));
}

#[cfg(target_os = "linux")]
pub(crate) mod outbound;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use axum::extract::ws::{Message, WebSocket};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::signature::{UnparsedPublicKey, ED25519};
    use serde_json::json;
    use std::time::Duration;
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::UnixStream,
        time::{self, Instant},
    };

    use crate::app::{
        http::{
            controllers::auth_controller::audit,
            middleware::{auth_jwt::AuthJwt, tenant_rls::begin_tenant_rls_transaction},
        },
        services::auth_service::SessionClaims,
    };

    const CLAIM_TIMEOUT: Duration = Duration::from_secs(5);
    const IO_TIMEOUT: Duration = Duration::from_secs(3);
    const SESSION_LIMIT: Duration = Duration::from_secs(15 * 60);
    const IDLE_LIMIT: Duration = Duration::from_secs(3 * 60);

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Claim {
        bearer: String,
        connection_id: Uuid,
        signature: String,
    }

    const ELIGIBLE: &str = "SELECT d.public_key, d.id, s.id
        FROM managed_ssh_connections c
        JOIN assets a ON (a.tenant_id,a.id) = (c.tenant_id,c.asset_id)
        JOIN server_agents s ON (s.tenant_id,s.id) = (c.tenant_id,c.agent_id)
        JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id,d.id) = (c.tenant_id,c.asset_id,c.device_id)
        JOIN user_sessions u ON (u.tenant_id,u.id,u.user_id) = (c.tenant_id,c.session_id,c.operator_id)
        JOIN users usr ON usr.id = u.user_id
        JOIN tenant_memberships m ON (m.tenant_id,m.user_id) = (u.tenant_id,u.user_id)
        WHERE c.asset_id = $1 AND c.id = $2 AND c.operator_id = $3 AND c.session_id = $4
          AND ((c.agent_relay AND $5::text IS NULL AND s.browser_ssh_agent_relay
                  AND s.browser_ssh_host_pin=c.issuer->>'host_key_fingerprint')
               OR (NOT c.agent_relay AND c.issuer->>'host_key_fingerprint'=$5 AND c.issuer->>'port'=$6))
          AND m.role = $7 AND m.status = 'active'
          AND u.expires_at > now() AND u.revoked_at IS NULL AND u.mfa_verified_at IS NOT NULL
          AND u.session_version = usr.session_version
          AND a.status = 'active' AND a.archived_at IS NULL AND a.identifier = c.host AND s.revoked_at IS NULL AND NOT s.retirement_only
          AND d.revoked_at IS NULL AND s.managed_ssh_issuer = c.issuer
          AND s.last_heartbeat_at > now() - interval '3 minutes' AND c.certificate IS NOT NULL
          AND (CASE WHEN $8 THEN c.browser_consumed_at IS NULL AND c.expires_at > now()
                    ELSE c.browser_consumed_at IS NOT NULL END)";

    struct Binding {
        asset: Uuid,
        connection: Uuid,
        claims: SessionClaims,
        endpoint: Option<Endpoint>,
        agent_certificate: Option<(Uuid, [u8; 32])>,
    }

    impl Binding {
        async fn eligible(
            &self,
            tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            claim: bool,
        ) -> Result<Option<(Vec<u8>, Uuid, Uuid)>, sqlx::Error> {
            // Keep asset/agent/device rows stable while consuming and auditing the ticket.
            let lock_query;
            let query = if claim {
                lock_query = format!("{ELIGIBLE} FOR SHARE OF a, s, d, u, m FOR UPDATE OF c");
                lock_query.as_str()
            } else {
                ELIGIBLE
            };
            sqlx::query_as(query)
                .bind(self.asset)
                .bind(self.connection)
                .bind(self.claims.sub)
                .bind(self.claims.sid)
                .bind(self.endpoint.as_ref().map(|endpoint| endpoint.host_key_fingerprint.as_str()))
                .bind(self.endpoint.as_ref().map(|endpoint| endpoint.address.port().to_string()))
                .bind(&self.claims.role)
                .bind(claim)
                .fetch_optional(&mut **tx)
                .await
        }

        async fn still_valid(&self, state: &AppState) -> bool {
            if self.claims.exp <= chrono::Utc::now().timestamp() {
                return false;
            }
            let Some(pool) = state.db_pool.as_ref() else {
                return false;
            };
            let Ok(mut tx) = begin_tenant_rls_transaction(pool, self.claims.active_tenant_id).await
            else {
                return false;
            };
            if !self.eligible(&mut tx, false).await.is_ok_and(|key| key.is_some()) { return false; }
            if let Some((agent, fingerprint)) = self.agent_certificate {
                return outbound::certificate_current(&mut tx, agent, &fingerprint).await.unwrap_or(false);
            }
            true
        }

        async fn audit_closed(&self, state: &AppState, device: Uuid, result: &str) {
            let Some(pool) = state.db_pool.as_ref() else {
                return;
            };
            let tenant = self.claims.active_tenant_id;
            if let Ok(mut tx) = begin_tenant_rls_transaction(pool, tenant).await {
                if audit(
                    &mut tx,
                    tenant,
                    self.claims.sub,
                    "browser_ssh.transport_closed",
                    Some(self.asset),
                    json!({"connection_id": self.connection, "device_id": device, "result": result}),
                )
                .await
                .is_ok()
                {
                    let _ = tx.commit().await;
                }
            }
        }
    }

    pub(super) async fn run(
        mut socket: WebSocket,
        state: AppState,
        asset: Uuid,
        endpoint: Option<Endpoint>,
    ) {
        let Ok(Some(Ok(Message::Text(text)))) = time::timeout(CLAIM_TIMEOUT, socket.recv()).await
        else {
            return;
        };
        let Ok(claim) = serde_json::from_str::<Claim>(&text) else {
            return;
        };
        drop(text);
        let Ok(mut session) = AuthJwt::from_bearer(&state, &claim.bearer).await else {
            return;
        };
        if session.require("agent.enroll").is_err() || claim.signature.len() != 86 {
            return;
        }
        let mut binding = Binding {
            asset,
            connection: claim.connection_id,
            claims: session.claims,
            endpoint: None,
            agent_certificate: None,
        };
        let Some(_session_slot) = state
            .browser_ssh
            .reserve(binding.claims.active_tenant_id, binding.claims.sub)
        else {
            let _ = status(&mut socket, "capacity").await;
            return;
        };
        let mut eligible = Ok(None);
        if state.browser_ssh.agent_relay_enabled() {
            eligible = binding.eligible(&mut session.tx, true).await;
        }
        if matches!(eligible, Ok(None)) && endpoint.is_some() {
            binding.endpoint = endpoint;
            eligible = binding.eligible(&mut session.tx, true).await;
        }
        let Ok(Some((public, device, agent))) = eligible else {
            let _ = status(&mut socket, "authorization").await;
            return;
        };
        let Ok(signature) = URL_SAFE_NO_PAD.decode(claim.signature) else {
            return;
        };
        let proof = format!(
            "kawalops-browser-ssh-v1|{}|{}",
            binding.asset, binding.connection
        );
        if UnparsedPublicKey::new(&ED25519, public)
            .verify(proof.as_bytes(), &signature)
            .is_err()
        {
            let _ = status(&mut socket, "authorization").await;
            return;
        }
        if sqlx::query(
            "UPDATE managed_ssh_connections SET browser_consumed_at = now() WHERE id = $1",
        )
        .bind(binding.connection)
        .execute(&mut *session.tx)
        .await
        .is_err()
        {
            return;
        }
        if audit(
            &mut session.tx,
            binding.claims.active_tenant_id,
            binding.claims.sub,
            "browser_ssh.transport_authorized",
            Some(asset),
            json!({"connection_id": binding.connection, "device_id": device}),
        )
        .await
        .is_err()
        {
            return;
        }
        if session.tx.commit().await.is_err() {
            return;
        }

        let result = if binding.endpoint.is_some() {
            let local_endpoint = format!("/run/kawalops-browser-ssh/{asset}.sock");
            match time::timeout(IO_TIMEOUT, UnixStream::connect(local_endpoint)).await {
                Ok(Ok(stream)) if status(&mut socket, "ready").await =>
                    relay(&mut socket, stream, &state, &binding).await,
                _ => "unreachable",
            }
        } else {
            let key = (binding.claims.active_tenant_id, agent, binding.connection);
            match state.browser_ssh.outbound.wait(key).await {
                Some((stream, fingerprint)) => {
                    binding.agent_certificate = Some((agent, fingerprint));
                    if !time::timeout(IO_TIMEOUT, binding.still_valid(&state)).await.unwrap_or(false) {
                        "revoked"
                    } else if status(&mut socket, "ready").await {
                        relay(&mut socket, stream, &state, &binding).await
                    } else {
                        "disconnected"
                    }
                }
                None => "unreachable",
            }
        };
        let _ = status(&mut socket, result).await;
        let _ = time::timeout(IO_TIMEOUT, socket.close()).await;
        let _ = time::timeout(IO_TIMEOUT, binding.audit_closed(&state, device, result)).await;
    }

    async fn status(socket: &mut WebSocket, code: &str) -> bool {
        time::timeout(
            IO_TIMEOUT,
            socket.send(Message::Text(json!({"status": code}).to_string())),
        )
        .await
        .is_ok_and(|result| result.is_ok())
    }

    struct RateWindow {
        started: Instant,
        bytes: usize,
    }

    impl RateWindow {
        fn new() -> Self {
            Self {
                started: Instant::now(),
                bytes: 0,
            }
        }

        fn allow(&mut self, size: usize) -> bool {
            if self.started.elapsed() >= Duration::from_secs(1) {
                self.started = Instant::now();
                self.bytes = 0;
            }
            self.bytes += size;
            self.bytes <= 1024 * 1024
        }
    }

    async fn relay(
        socket: &mut WebSocket,
        mut upstream: impl AsyncRead + AsyncWrite + Unpin,
        state: &AppState,
        binding: &Binding,
    ) -> &'static str {
        let started = Instant::now();
        let mut last_input = started;
        let mut interval = time::interval(Duration::from_secs(3));
        let mut from_host = [0; 16 * 1024];
        let mut upload = RateWindow::new();
        let mut download = RateWindow::new();
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if started.elapsed() >= SESSION_LIMIT || last_input.elapsed() >= IDLE_LIMIT { return "timeout"; }
                    if !time::timeout(IO_TIMEOUT, binding.still_valid(state)).await.unwrap_or(false) { return "revoked"; }
                }
                input = socket.recv() => match input {
                    Some(Ok(Message::Binary(frame))) if !frame.is_empty() => {
                        if !upload.allow(frame.len()) { return "rate"; }
                        last_input = Instant::now();
                        if !time::timeout(IO_TIMEOUT, upstream.write_all(&frame)).await.is_ok_and(|x| x.is_ok()) {
                            return "disconnected";
                        }
                    }
                    Some(Ok(Message::Pong(_) | Message::Ping(_))) => {}
                    _ => return "disconnected",
                },
                result = upstream.read(&mut from_host) => match result {
                    Ok(n) if n != 0 => {
                        if !download.allow(n) { return "rate"; }
                        if !time::timeout(IO_TIMEOUT, socket.send(Message::Binary(from_host[..n].to_vec())))
                            .await.is_ok_and(|x| x.is_ok()) { return "disconnected"; }
                    }
                    _ => return "closed",
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_config_rejects_private_and_ipv6_transition_targets() {
        let asset = Uuid::new_v4();
        let pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for address in [
            "127.0.0.1:22",
            "169.254.169.254:22",
            "[2002:7f00:1::]:22",
            "203.0.113.5:22",
        ] {
            assert!(parse_endpoints(
                &serde_json::json!({(asset.to_string()): {
                    "address": address, "host_key_fingerprint": pin
                }})
                .to_string()
            )
            .is_none());
        }
        assert!(parse_endpoints(
            &serde_json::json!({(asset.to_string()): {
                "address": "1.1.1.1:22", "host_key_fingerprint": pin
            }})
            .to_string()
        )
        .unwrap()
        .contains_key(&asset));
    }
}
