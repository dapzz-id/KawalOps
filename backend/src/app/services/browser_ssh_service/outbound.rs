use hyper_util::rt::TokioIo;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::{
    sync::{oneshot, Semaphore},
    time,
};
use uuid::Uuid;

pub(crate) const PROTOCOL: &str = "kawalops-ssh";
pub(crate) type Key = (Uuid, Uuid, Uuid);
type Transport = (TokioIo<hyper::upgrade::Upgraded>, [u8; 32]);

pub(crate) struct AgentRelay {
    pub(crate) enabled: bool,
    pub(crate) handshakes: Semaphore,
    pending: Mutex<HashMap<Key, oneshot::Sender<Transport>>>,
}

impl AgentRelay {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            handshakes: Semaphore::new(8),
            pending: Mutex::default(),
        }
    }

    pub(super) async fn wait(&self, key: Key) -> Option<Transport> {
        let (send, receive) = oneshot::channel();
        {
            let mut pending = self.pending.lock().ok()?;
            if pending.len() >= 8 || pending.contains_key(&key) {
                return None;
            }
            pending.insert(key, send);
        }
        struct Remove<'a>(&'a AgentRelay, Key);
        impl Drop for Remove<'_> {
            fn drop(&mut self) {
                if let Ok(mut pending) = self.0.pending.lock() {
                    pending.remove(&self.1);
                }
            }
        }
        let _remove = Remove(self, key);
        time::timeout(Duration::from_secs(10), receive)
            .await
            .ok()?
            .ok()
    }

    pub(crate) async fn claim(&self, key: Key) -> Option<oneshot::Sender<Transport>> {
        time::timeout(Duration::from_secs(18), async {
            loop {
                if let Some(send) = self.pending.lock().ok()?.remove(&key) {
                    return (!send.is_closed()).then_some(send);
                }
                time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .ok()
        .flatten()
    }
}

pub(crate) async fn certificate_current(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent: Uuid,
    fingerprint: &[u8; 32],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_certificates WHERE agent_id=$1 AND fingerprint=$2
          AND expires_at>now() AND revoked_at IS NULL AND superseded_at IS NULL)",
    )
    .bind(agent)
    .bind(fingerprint.as_slice())
    .fetch_one(&mut **tx)
    .await
}
