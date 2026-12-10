use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub struct CertificateAuthority {
    certificate: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl CertificateAuthority {
    pub fn from_pem(cert: &str, key: &str) -> Result<Self, rcgen::Error> {
        let key = rcgen::KeyPair::from_pem(key)?;
        let certificate = rcgen::CertificateParams::from_ca_cert_pem(cert)?.self_signed(&key)?;
        Ok(Self { certificate, key })
    }

    pub fn sign(
        &self,
        csr: &str,
        tenant: Uuid,
        agent: Uuid,
    ) -> Result<rcgen::Certificate, rcgen::Error> {
        let mut request = rcgen::CertificateSigningRequestParams::from_pem(csr)?;
        let now = time::OffsetDateTime::now_utc();
        let mut params = rcgen::CertificateParams::default();
        params.not_before = now;
        params.not_after = now + time::Duration::days(30);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("{tenant}/{agent}"));
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        request.params = params;
        request.signed_by(&self.certificate, &self.key)
    }
}

pub async fn record_certificate(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    agent: Uuid,
    certificate: &rcgen::Certificate,
) -> Result<(), sqlx::Error> {
    let fingerprint = Sha256::digest(certificate.der().as_ref());
    sqlx::query(
        "INSERT INTO agent_certificates (tenant_id, agent_id, fingerprint, expires_at)
         VALUES ($1, $2, $3, now() + interval '30 days')",
    )
    .bind(tenant)
    .bind(agent)
    .bind(&fingerprint[..])
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn issue_enrollment_token(
    tx: &mut Transaction<'_, Postgres>,
    asset_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    let mut secret = [0_u8; 32];
    OsRng.fill_bytes(&mut secret);
    let token = URL_SAFE_NO_PAD.encode(secret);
    let created = sqlx::query(
        "INSERT INTO agent_enrollment_tokens (tenant_id, asset_id, token_hash, expires_at)
         SELECT tenant_id, id, digest($2::text, 'sha256'), now() + interval '15 minutes'
         FROM assets WHERE id = $1 AND asset_type = 'server' AND status = 'pending_enrollment' AND archived_at IS NULL",
    )
    .bind(asset_id)
    .bind(&token)
    .execute(&mut **tx)
    .await?;
    Ok((created.rows_affected() == 1).then_some(token))
}

/// The caller commits token consumption only after successful agent and certificate creation.
pub async fn consume_enrollment_token(
    tx: &mut Transaction<'_, Postgres>,
    token: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE agent_enrollment_tokens SET consumed_at = now()
         WHERE token_hash = digest($1::text, 'sha256') AND consumed_at IS NULL
           AND revoked_at IS NULL AND expires_at > now()
         RETURNING asset_id",
    )
    .bind(token)
    .fetch_optional(&mut **tx)
    .await
}

/// Checks a fingerprint obtained from the verified client certificate at the TLS boundary.
/// The caller must open the transaction in the tenant authenticated by that certificate.
pub async fn accept_certificate(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    fingerprint: &[u8; 32],
) -> Result<bool, sqlx::Error> {
    let agent: Option<Uuid> = sqlx::query_scalar(
        "SELECT agent.id FROM server_agents agent
         JOIN assets asset ON (asset.tenant_id, asset.id) = (agent.tenant_id, agent.asset_id)
         WHERE agent.id = $1 AND agent.revoked_at IS NULL FOR UPDATE OF asset",
    )
    .bind(agent_id)
    .fetch_optional(&mut **tx)
    .await?;
    if agent.is_none() {
        return Ok(false);
    }
    let current: Option<bool> = sqlx::query_scalar(
        "SELECT superseded_at IS NULL
         FROM agent_certificates
         WHERE agent_id = $1 AND fingerprint = $2 AND revoked_at IS NULL
           AND expires_at > now()
           AND (superseded_at IS NULL OR superseded_at > now() - interval '5 minutes')",
    )
    .bind(agent_id)
    .bind(fingerprint.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    if current == Some(true) {
        sqlx::query(
            "UPDATE agent_certificates SET revoked_at = now()
             WHERE agent_id = $1 AND revoked_at IS NULL AND superseded_at IS NOT NULL",
        )
        .bind(agent_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(current.is_some())
}
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
