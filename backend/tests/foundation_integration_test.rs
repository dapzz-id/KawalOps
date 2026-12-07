use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use kawalops_backend::{
    app::{
        http::{
            controllers::health_controller::HealthStatusResource,
            requests::presign_request::{R2DownloadPresignRequest, R2UploadPresignRequest},
            resources::api_response::ApiResponse,
        },
        jobs::worker::{JobQueueWorker, CLAIM_NEXT_JOB_SQL},
        models::server_metric::daily_partition_table_name,
        services::r2_presign_service::{R2PresignError, R2PresignService},
    },
    bootstrap::{app_state::AppState, router::build_router},
    config::{
        ai::AiConfig,
        app::AppConfig,
        belibayar::{BeliBayarConfig, BeliBayarFeeMode},
        database::DatabaseConfig,
        storage_r2::StorageR2Config,
        Config,
    },
};
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn agent_mtls_enrollment_rotation_and_revocation() {
    use flate2::{write::GzEncoder, Compression};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use kawalops_backend::{
        app::{
            http::{
                controllers::agent_controller::{revoke, AgentAuth},
                middleware::{auth_jwt::AuthJwt, tenant_rls::begin_tenant_rls_transaction},
            },
            services::{
                agent_mtls_service::{issue_enrollment_token, CertificateAuthority},
                auth_service::{AuthService, SessionClaims},
            },
        },
        bootstrap::database::connect_lazy_pool,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use serde_json::{json, Value};
    use std::{convert::Infallible, io::Write, sync::Arc};
    use tokio::net::TcpListener;
    use tokio_rustls::{
        rustls::{
            pki_types::PrivateKeyDer, server::WebPkiClientVerifier, RootCertStore, ServerConfig,
        },
        TlsAcceptor,
    };

    let mut config = sample_test_config();
    config.database.url = std::env::var("KAWALOPS_TEST_DATABASE_URL").unwrap();
    let pool = connect_lazy_pool(&config.database).unwrap();
    let tenant = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, slug) VALUES ($1, 'TLS test', $1::uuid::text)",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    let asset: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'TLS test', 'test', 'server', 'QA', 'pending_enrollment') RETURNING id",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let token = issue_enrollment_token(&mut tx, asset)
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&server_key, &ca, &ca_key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls =
        ServerConfig::builder_with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .with_client_cert_verifier(
                WebPkiClientVerifier::builder(Arc::new(roots))
                    .allow_unauthenticated()
                    .build()
                    .unwrap(),
            )
            .with_single_cert(
                vec![server_cert.der().clone()],
                PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
            )
            .unwrap();
    let proxy_secret = "a".repeat(64);
    let mut state = AppState::new(config, Some(pool.clone())).unwrap();
    state.agent_auth = Some(Arc::new(
        AgentAuth::new(
            CertificateAuthority::from_pem(&ca.pem(), &ca_key.serialize_pem()).unwrap(),
            proxy_secret.clone(),
        )
        .unwrap(),
    ));
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let proxy = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, router, proxy_secret) =
                (acceptor.clone(), router.clone(), proxy_secret.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let cert = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|certificate| {
                        use base64::{engine::general_purpose::STANDARD, Engine};
                        let pem = format!(
                            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                            STANDARD.encode(certificate)
                        );
                        url::form_urlencoded::byte_serialize(pem.as_bytes())
                            .collect::<String>()
                            .replace('+', "%20")
                    });
                let handler = service_fn(move |mut request: Request<hyper::body::Incoming>| {
                    request
                        .headers_mut()
                        .remove("x-kawalops-client-certificate");
                    request
                        .headers_mut()
                        .insert("x-kawalops-agent-proxy", proxy_secret.parse().unwrap());
                    if let Some(cert) = &cert {
                        request
                            .headers_mut()
                            .insert("x-kawalops-client-certificate", cert.parse().unwrap());
                    }
                    let router = router.clone();
                    async move {
                        Ok::<_, Infallible>(router.oneshot(request.map(Body::new)).await.unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), handler)
                    .await;
            });
        }
    });

    let make_client = |identity| {
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .add_root_certificate(reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap());
        if let Some(identity) = identity {
            client = client.identity(identity);
        }
        client.build().unwrap()
    };
    let first_key = KeyPair::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&first_key)
        .unwrap()
        .pem()
        .unwrap();
    let anonymous = make_client(None);
    let enroll_payload = json!({"tenant_id":tenant,"token":token,"csr":csr});
    let enrollment = anonymous
        .post(format!("{origin}/agent/v1/enroll"))
        .json(&enroll_payload)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        anonymous
            .post(format!("{origin}/agent/v1/enroll"))
            .json(&enroll_payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let agent = enrollment["data"]["agent_id"].as_str().unwrap();
    let endpoint = format!("{origin}/agent/v1/{tenant}/{agent}");
    let first_cert = enrollment["data"]["certificate"].as_str().unwrap();
    let identity = |cert: &str, key: &KeyPair| {
        reqwest::Identity::from_pem(format!("{cert}\n{}", key.serialize_pem()).as_bytes()).unwrap()
    };
    let first = make_client(Some(identity(first_cert, &first_key)));
    assert_eq!(
        anonymous
            .post(format!("{endpoint}/confirm"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(
        json!({
           "interval_seconds":30, "cpu_usage_pct":1, "ram_usage_pct":2, "disk_usage_pct":3,
           "disk_read_bps":4, "disk_write_bps":5, "load_avg_1m":0.1, "services_healthy":true
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        first
            .post(format!("{endpoint}/heartbeat"))
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(gzip.finish().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let inventory = json!({
        "base_hash":null, "remove":[],
        "upsert":[{"key":{"ecosystem":"deb","name":"fixture","architecture":"amd64"},
                   "version":"1.0","active":true}]
    });
    let compressed = zstd::encode_all(inventory.to_string().as_bytes(), 1).unwrap();
    let inventory_response = first
        .post(format!("{endpoint}/sbom"))
        .header("content-type", "application/json")
        .header("content-encoding", "zstd")
        .body(compressed)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let hash = inventory_response["data"]["inventory_hash"]
        .as_str()
        .unwrap();
    assert_eq!(hash.len(), 64);
    let diff = json!({"base_hash":hash,"remove":[{"ecosystem":"deb","name":"fixture","architecture":"amd64"}],"upsert":[]});
    assert_eq!(
        first
            .post(format!("{endpoint}/sbom"))
            .json(&diff)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        first
            .post(format!("{endpoint}/sbom"))
            .json(&diff)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let mut sbom_tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let queued_cve_jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE job_type = 'cve.match_agent' AND payload->>'agent_id' = $1",
    )
    .bind(agent)
    .fetch_one(&mut *sbom_tx)
    .await
    .unwrap();
    assert_eq!(queued_cve_jobs, 1);
    sbom_tx.rollback().await.unwrap();
    assert_eq!(
        first
            .post(format!("{endpoint}/cis"))
            .json(&json!({"failed":["ssh_permit_root_login"]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        first
            .post(format!("{endpoint}/cis"))
            .json(&json!({"failed":[]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let cis_status: String = sqlx::query_scalar(
        "SELECT status FROM findings WHERE asset_id = $1 AND fingerprint = 'cis:ssh-permit-root-login'",
    )
    .bind(asset)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(cis_status, "resolved");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM server_metrics WHERE server_id = $1")
            .bind(asset)
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        1
    );
    sqlx::query("UPDATE agent_certificates SET expires_at = now() + interval '6 days'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let second_key = KeyPair::generate().unwrap();
    let second_csr = CertificateParams::default()
        .serialize_request(&second_key)
        .unwrap()
        .pem()
        .unwrap();
    let rotation = first
        .post(format!("{endpoint}/rotate"))
        .json(&json!({"csr":second_csr}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let repeated = first
        .post(format!("{endpoint}/rotate"))
        .json(&json!({"csr":second_csr}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        rotation["data"]["certificate"],
        repeated["data"]["certificate"]
    );
    assert_eq!(
        first
            .post(format!("{endpoint}/confirm"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let second = make_client(Some(identity(
        rotation["data"]["certificate"].as_str().unwrap(),
        &second_key,
    )));
    assert_eq!(
        second
            .post(format!("{endpoint}/confirm"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        first
            .post(format!("{endpoint}/confirm"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let session = AuthJwt {
        claims: SessionClaims {
            sub: Uuid::new_v4(),
            active_tenant_id: tenant,
            sid: Uuid::new_v4(),
            role: "owner".into(),
            mfa: true,
            exp: chrono::Utc::now().timestamp() + 300,
            iss: AuthService::ISSUER.into(),
        },
        tx: begin_tenant_rls_transaction(&pool, tenant).await.unwrap(),
    };
    assert!(revoke(session, axum::extract::Path(asset)).await.is_ok());
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM assets WHERE id = $1")
        .bind(asset)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(status, "revoked");
    tx.rollback().await.unwrap();
    assert_eq!(
        second
            .post(format!("{endpoint}/confirm"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    proxy.abort();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn control_plane_http_enforces_mfa_roles_and_tenant_rls() {
    use chrono::{Duration, Utc};
    use kawalops_backend::{
        app::{
            http::middleware::tenant_rls::begin_tenant_rls_transaction,
            services::auth_service::SessionClaims,
        },
        bootstrap::database::connect_lazy_pool,
    };
    use serde_json::{json, Value};

    async fn request(
        app: &axum::Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .uri(path)
            .method(method)
            .header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).expect("API JSON response"),
        )
    }

    fn totp(secret: &str) -> String {
        use hmac::{Hmac, Mac};
        let secret = data_encoding::BASE32_NOPAD
            .decode(secret.as_bytes())
            .unwrap();
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&secret).unwrap();
        mac.update(&(Utc::now().timestamp() as u64 / 30).to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let index = (digest[19] & 15) as usize;
        let value = u32::from_be_bytes(digest[index..index + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", value % 1_000_000)
    }

    let mut config = sample_test_config();
    config.database.url =
        std::env::var("KAWALOPS_TEST_DATABASE_URL").expect("migrated test database URL");
    let pool = connect_lazy_pool(&config.database).unwrap();
    let state = AppState::new(config, Some(pool.clone()))
        .unwrap()
        .with_control_plane(&[2; 32], &[3; 32]);
    let auth = state.auth.clone().unwrap();
    let app = build_router(state);
    let suffix = Uuid::new_v4();
    let (status, registered) = request(&app, "POST", "/api/v1/auth/register", None, json!({"email": format!("a-{suffix}@example.test"), "password": "integration test password", "organization_name": "Test A", "organization_slug": format!("a-{suffix}")})).await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    let challenge = registered["data"]["token"].as_str().unwrap();
    for path in ["/api/v1/assets", "/api/v1/findings", "/api/v1/audit-logs"] {
        let (status, response) = request(&app, "GET", path, Some(challenge), Value::Null).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(response["error"]["code"], "mfa_required");
    }
    let (status, setup) = request(
        &app,
        "POST",
        "/api/v1/auth/mfa/setup",
        Some(challenge),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let code = totp(setup["data"]["totp_secret"].as_str().unwrap());
    let (status, verified) = request(
        &app,
        "POST",
        "/api/v1/auth/mfa/verify",
        Some(challenge),
        json!({"code": code}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(
        verified["data"]["recovery_codes"].as_array().unwrap().len(),
        10
    );
    let token = verified["data"]["token"].as_str().unwrap();
    let owner = auth.verify(token).unwrap();
    assert_eq!(owner.role, "owner");

    let tenant_b = Uuid::new_v4();
    let asset_b = Uuid::new_v4();
    let finding_b = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    sqlx::query("INSERT INTO tenants (tenant_id, name, slug) VALUES ($1, 'B', $2)")
        .bind(tenant_b)
        .bind(format!("b-{suffix}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO assets (tenant_id, id, name, identifier, asset_type, environment, status) VALUES ($1, $2, 'B', 'server-b', 'server', 'Production', 'active')")
        .bind(tenant_b).bind(asset_b).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO findings (tenant_id, id, asset_id, title, source_severity, exposure, contextual_risk_score, severity, fingerprint) VALUES ($1, $2, $3, 'B', 'critical', 'internal_only', 9, 'critical', 'b')")
        .bind(tenant_b).bind(finding_b).bind(asset_b).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    for (method, path, body) in [
        ("GET", format!("/api/v1/assets/{asset_b}"), Value::Null),
        (
            "DELETE",
            format!("/api/v1/assets/{asset_b}"),
            json!({"confirm":true}),
        ),
        ("GET", format!("/api/v1/findings/{finding_b}"), Value::Null),
        (
            "PATCH",
            format!("/api/v1/findings/{finding_b}/status"),
            json!({"status":"resolved"}),
        ),
    ] {
        let (status, body) = request(&app, method, &path, Some(token), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
    }

    let mut tx = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, 'read_only_auditor', 'active')")
        .bind(tenant_b).bind(owner.sub).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "UPDATE users SET tenant_locators = array_append(tenant_locators, $2) WHERE id = $1",
    )
    .bind(owner.sub)
    .bind(tenant_b)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (status, switched) = request(
        &app,
        "POST",
        "/api/v1/auth/switch-tenant",
        Some(token),
        json!({"tenant_id": tenant_b}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    let switched = switched["data"]["token"].as_str().unwrap();
    let switched_claims = auth.verify(switched).unwrap();
    assert_eq!(switched_claims.active_tenant_id, tenant_b);
    assert_eq!(switched_claims.role, "read_only_auditor");
    let (status, _) = request(
        &app,
        "GET",
        &format!("/api/v1/assets/{asset_b}"),
        Some(switched),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/api/v1/assets/{asset_b}"),
        Some(switched),
        json!({"confirm":true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let asset_input = json!({"asset_type":"server", "name":"Test A", "identifier":"server-a", "environment":"Production"});
    let (status, asset) = request(
        &app,
        "POST",
        "/api/v1/assets",
        Some(token),
        asset_input.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{asset}");
    assert_eq!(asset["data"]["asset_score"], 100);
    let asset_a: Uuid = asset["data"]["id"].as_str().unwrap().parse().unwrap();
    let (enroll_status, enroll_resp) = request(
        &app,
        "POST",
        &format!("/api/v1/assets/{asset_a}/agent/enrollment-token"),
        Some(token),
        Value::Null,
    )
    .await;
    assert_eq!(enroll_status, StatusCode::OK, "{enroll_resp}");
    assert!(!enroll_resp["data"]["token"].as_str().unwrap().is_empty());
    assert_eq!(enroll_resp["data"]["expires_in_seconds"], 900);
    assert_eq!(enroll_resp["data"]["install"]["mode"], "readonly");
    assert!(enroll_resp["data"]["install"]["installer_url"]
        .as_str()
        .unwrap()
        .contains("X-Amz-Signature="));
    assert!(enroll_resp["data"]["install"]["arch_urls"]["x86_64"]["sig_url"]
        .as_str()
        .unwrap()
        .contains("kawalops-agent.sig"));
    assert!(enroll_resp["data"]["install"]["one_line_command"]
        .as_str()
        .unwrap()
        .contains("--mode=readonly"));
    let finding_a = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, owner.active_tenant_id)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET status = 'active' WHERE id = $1")
        .bind(asset_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET status = 'offline' WHERE id = $1")
        .bind(asset_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO findings (tenant_id, id, asset_id, title, source_severity, exposure, contextual_risk_score, severity, fingerprint) VALUES ($1, $2, $3, 'A', 'critical', 'internal_only', 9, 'critical', 'a')")
        .bind(owner.active_tenant_id).bind(finding_a).bind(asset_a).execute(&mut *tx).await.unwrap();
    let mut role_tokens = Vec::new();
    for role in ["admin", "security_analyst", "devops", "read_only_auditor"] {
        let user = Uuid::new_v4();
        let sid = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email, password_hash, tenant_locators) VALUES ($1, $2, 'fixture', ARRAY[$3])")
            .bind(user).bind(format!("{role}-{suffix}@example.test")).bind(owner.active_tenant_id).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, $3, 'active')")
            .bind(owner.active_tenant_id).bind(user).bind(role).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO user_sessions (tenant_id, id, user_id, session_version, expires_at, mfa_verified_at) VALUES ($1, $2, $3, 0, now() + interval '1 hour', now())")
            .bind(owner.active_tenant_id).bind(sid).bind(user).execute(&mut *tx).await.unwrap();
        let claims = SessionClaims {
            sub: user,
            sid,
            role: role.to_owned(),
            mfa: true,
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            ..owner.clone()
        };
        role_tokens.push((role, auth.issue(&claims).unwrap()));
    }
    tx.commit().await.unwrap();
    let (status, kpi) = request(
        &app,
        "GET",
        "/api/v1/dashboard/kpi",
        Some(token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{kpi}");
    assert_eq!(kpi["data"]["security_posture_score"], 85.0);
    assert_eq!(kpi["data"]["servers"]["offline"], 1);

    let path = format!("/api/v1/findings/{finding_a}/status");
    for (role, token) in role_tokens {
        let (read, _) = request(&app, "GET", "/api/v1/assets", Some(&token), Value::Null).await;
        assert_eq!(read, StatusCode::OK, "{role}");
        let (audit, _) =
            request(&app, "GET", "/api/v1/audit-logs", Some(&token), Value::Null).await;
        assert_eq!(
            audit,
            if role == "devops" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            },
            "{role}"
        );
        let (triage, body) = request(
            &app,
            "PATCH",
            &path,
            Some(&token),
            json!({"status":"accepted_risk","reason":"fixture"}),
        )
        .await;
        assert_eq!(
            triage,
            if matches!(role, "admin" | "security_analyst") {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            },
            "{role}: {body}"
        );
        let (delete, _) = request(
            &app,
            "DELETE",
            &format!("/api/v1/assets/{asset_a}"),
            Some(&token),
            json!({"confirm":false}),
        )
        .await;
        assert_eq!(
            delete,
            if role == "admin" {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::FORBIDDEN
            },
            "{role}"
        );
    }
    let (deleted, response) = request(
        &app,
        "DELETE",
        &format!("/api/v1/assets/{asset_a}"),
        Some(token),
        json!({"confirm":true}),
    )
    .await;
    assert_eq!(deleted, StatusCode::OK, "{response}");
    let (read, _) = request(
        &app,
        "GET",
        &format!("/api/v1/findings/{finding_a}"),
        Some(token),
        Value::Null,
    )
    .await;
    assert_eq!(read, StatusCode::NOT_FOUND);

    let (reset, body) = request(
        &app,
        "POST",
        &format!("/api/v1/team/members/{}/mfa/reset", owner.sub),
        Some(token),
        Value::Null,
    )
    .await;
    assert_eq!(reset, StatusCode::OK, "{body}");
    for stale_token in [token, switched] {
        let (status, _) = request(
            &app,
            "GET",
            "/api/v1/assets",
            Some(stale_token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

fn sample_test_config() -> Config {
    Config {
        app: AppConfig {
            name: "KawalOps".to_string(),
            env: "test".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            log_level: "info".to_string(),
            scanner_max_concurrency: 1,
            metrics_raw_retention_days: 14,
        },
        database: DatabaseConfig {
            url: "postgres://kawalops_app:test@127.0.0.1:5432/kawalops".to_string(),
            migration_url: None,
            max_connections: 10,
            min_connections: 1,
            acquire_timeout_seconds: 5,
        },
        storage_r2: StorageR2Config {
            account_id: "acct_test_123".to_string(),
            endpoint_url: "https://acct_test_123.r2.cloudflarestorage.com".to_string(),
            bucket_name: "kawalops-private".to_string(),
            access_key_id: "R2TESTACCESSKEY12345".to_string(),
            secret_access_key: "r2_test_secret_access_key_67890_abcdef".to_string(),
            region: "auto".to_string(),
            presign_ttl_seconds: 600,
            max_upload_bytes: 50 * 1024 * 1024, // 50 MiB
        },
        belibayar: BeliBayarConfig {
            base_url: "https://app.belibayar.id".to_string(),
            api_key: "test_key".to_string(),
            webhook_secret: "test_secret".to_string(),
            fee_mode: BeliBayarFeeMode::GrossUp,
        },
        ai: AiConfig {
            provider: "gemini".to_string(),
            api_base_url: "https://generativelanguage.googleapis.com".to_string(),
            api_key: "test_ai_key".to_string(),
            model_name: "gemini-2.5-flash".to_string(),
            zero_data_retention: true,
            timeout_seconds: 20,
        },
    }
}

#[tokio::test]
async fn health_endpoint_returns_uniform_api_response_envelope() {
    let config = sample_test_config();
    let state = AppState::new(config, None).expect("valid AppState");
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("health response");

    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = response.into_body().collect().await.unwrap().to_bytes();
    let parsed: ApiResponse<HealthStatusResource> =
        serde_json::from_slice(&body_bytes).expect("valid ApiResponse JSON");

    assert!(parsed.success);
    assert!(parsed.error.is_none());
    let data = parsed.data.expect("health data payload");
    assert_eq!(data.service, "KawalOps");
    assert_eq!(data.environment, "test");
    assert_eq!(data.status, "healthy");
    assert_eq!(data.database, "unconfigured");
    assert_eq!(data.scanner_max_concurrency, 1);
}

#[test]
fn api_error_response_serializes_cleanly_without_data_field() {
    let err_resp = ApiResponse::error("QUOTA_EXCEEDED", "Batas kuota paket telah tercapai");
    let json_val = serde_json::to_value(&err_resp).expect("serialize error envelope");

    assert_eq!(json_val["success"], false);
    assert!(json_val.get("data").is_none());
    assert_eq!(json_val["error"]["code"], "QUOTA_EXCEEDED");
}

#[test]
fn app_config_enforces_4gb_vps_scanner_concurrency_lock() {
    let mut cfg = sample_test_config().app;
    assert!(cfg.validate().is_ok());

    cfg.scanner_max_concurrency = 2;
    assert!(
        cfg.validate().is_err(),
        "scanner concurrency > 1 MUST be rejected on Bootstrap 4 GB VPS"
    );
}

#[test]
fn r2_presign_enforces_tenant_prefix_ttl_size_and_content_type() {
    let r2_cfg = sample_test_config().storage_r2;
    let service = R2PresignService::new(r2_cfg).expect("init R2PresignService");
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    // 1. Valid upload presign under tenant_a/ prefix
    let ok_upload = service
        .presign_upload(&R2UploadPresignRequest {
            tenant_id: tenant_a,
            category: "mobile-scans".to_string(),
            file_name: "release-v1.apk".to_string(),
            content_type: "application/vnd.android.package-archive".to_string(),
            content_length: 12 * 1024 * 1024,
            ttl_seconds: Some(600),
        })
        .expect("valid presigned upload URL");

    assert_eq!(ok_upload.method, "PUT");
    assert_eq!(ok_upload.expires_in_seconds, 600);
    assert_eq!(
        ok_upload.object_key,
        format!("{tenant_a}/mobile-scans/release-v1.apk")
    );
    assert!(ok_upload.url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(ok_upload.url.contains("X-Amz-Expires=600"));
    assert!(ok_upload.url.contains(&tenant_a.to_string()));

    // 2. Reject TTL shorter than 5 minutes (< 300s) or longer than 15 minutes (> 900s)
    let short_ttl = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "reports".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: Some(120),
    });
    assert_eq!(short_ttl.unwrap_err(), R2PresignError::TtlOutOfBounds(120));

    let long_ttl = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "reports".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: Some(1800),
    });
    assert_eq!(long_ttl.unwrap_err(), R2PresignError::TtlOutOfBounds(1800));

    // 3. Reject disallowed MIME type & oversized binary
    let bad_mime = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "scripts".to_string(),
        file_name: "shell.sh".to_string(),
        content_type: "text/x-shellscript".to_string(),
        content_length: 512,
        ttl_seconds: None,
    });
    assert!(matches!(
        bad_mime.unwrap_err(),
        R2PresignError::UnsupportedContentType(_)
    ));

    let oversized = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "mobile-scans".to_string(),
        file_name: "huge.apk".to_string(),
        content_type: "application/vnd.android.package-archive".to_string(),
        content_length: 200 * 1024 * 1024,
        ttl_seconds: None,
    });
    assert!(matches!(
        oversized.unwrap_err(),
        R2PresignError::ContentLengthOutOfBounds { .. }
    ));

    // 4. Reject path traversal & cross-tenant download attempts
    let traversal = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "../other".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: None,
    });
    assert!(matches!(
        traversal.unwrap_err(),
        R2PresignError::UnsafeObjectKey(_)
    ));

    let cross_tenant_download = service.presign_download(&R2DownloadPresignRequest {
        tenant_id: tenant_a,
        object_key: format!("{tenant_b}/reports/iso27001.pdf"),
        ttl_seconds: Some(300),
    });
    assert!(
        matches!(
            cross_tenant_download.unwrap_err(),
            R2PresignError::UnsafeObjectKey(_)
        ),
        "Tenant A MUST NOT presign download URLs belonging to Tenant B prefix"
    );

    let own_download = service
        .presign_download(&R2DownloadPresignRequest {
            tenant_id: tenant_a,
            object_key: format!("{tenant_a}/reports/iso27001.pdf"),
            ttl_seconds: Some(300),
        })
        .expect("valid tenant-scoped download URL");
    assert_eq!(own_download.method, "GET");
    assert!(own_download.url.contains("X-Amz-Expires=300"));
}

#[test]
fn migrations_and_queue_sql_enforce_rls_skip_locked_and_partitioning() {
    let migrator = sqlx::migrate!("./database/migrations");
    assert_eq!(
        migrator
            .migrations
            .iter()
            .take(3)
            .map(|migration| migration.version)
            .collect::<Vec<_>>(),
        [20261207000001, 20261207000002, 20261207000003]
    );

    let m1 = migrator.migrations[0].sql.as_ref();
    assert!(m1.contains("NOBYPASSRLS"));
    assert!(m1.contains("app.current_tenant_id"));
    assert!(m1.contains("FORCE ROW LEVEL SECURITY"));

    let m2 = migrator.migrations[1].sql.as_ref();
    assert!(m2.contains("idx_jobs_skip_locked_poll"));
    assert!(m2.contains("idx_jobs_single_active_scanner"));
    assert!(CLAIM_NEXT_JOB_SQL.contains("FOR UPDATE SKIP LOCKED"));
    assert!(CLAIM_NEXT_JOB_SQL.contains("active_scan.queue_name = 'scanner'"));

    let m3 = migrator.migrations[2].sql.as_ref();
    assert!(m3.contains("PARTITION BY RANGE (recorded_at)"));
    assert!(m3.contains("ensure_server_metrics_daily_partition"));
    assert!(m3.contains("drop_expired_server_metrics_partitions"));

    let sample_date = chrono::NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
    assert_eq!(
        daily_partition_table_name(sample_date),
        "server_metrics_y2026m12d07"
    );
    assert_eq!(JobQueueWorker::compute_backoff_seconds(1), 10);
    assert_eq!(JobQueueWorker::compute_backoff_seconds(3), 40);
}

#[test]
fn native_bare_metal_infra_configs_exist_and_enforce_guardrails() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();

    let nginx_conf =
        std::fs::read_to_string(repo_root.join("infra/nginx/kawalops.conf")).expect("nginx conf");
    assert!(nginx_conf.contains("ssl_protocols TLSv1.3;"));
    assert!(nginx_conf.contains("frontend/dist"));
    assert!(nginx_conf.contains("127.0.0.1:8080"));
    assert!(nginx_conf.contains("location /api/"));
    assert!(nginx_conf.contains("location /webhooks/"));

    let systemd_unit =
        std::fs::read_to_string(repo_root.join("infra/systemd/kawalops-backend.service"))
            .expect("systemd service");
    assert!(systemd_unit.contains("User=kawalops"));
    assert!(systemd_unit.contains("Restart=always"));
    assert!(systemd_unit.contains("MemoryMax=256M"));
    assert!(systemd_unit.contains("EnvironmentFile="));

    let pg_tuning =
        std::fs::read_to_string(repo_root.join("infra/postgres/99-kawalops-tuning.conf"))
            .expect("postgres tuning");
    assert!(pg_tuning.contains("listen_addresses = '127.0.0.1'"));
    assert!(pg_tuning.contains("shared_buffers = 512MB"));
    assert!(pg_tuning.contains("row_security = on"));

    let env_example =
        std::fs::read_to_string(repo_root.join(".env.example")).expect(".env.example");
    assert!(env_example.contains("127.0.0.1:5432/kawalops"));
}

#[test]
fn r2_presign_and_agent_installer_enforce_ed25519_and_readonly_guardrails() {
    let r2_cfg = sample_test_config().storage_r2;
    let service = R2PresignService::new(r2_cfg).expect("init R2PresignService");

    for key in [
        "agent-releases/0.1.0/x86_64-unknown-linux-musl/kawalops-agent",
        "agent-releases/0.1.0/x86_64-unknown-linux-musl/kawalops-agent.sha256",
        "agent-releases/0.1.0/x86_64-unknown-linux-musl/kawalops-agent.sig",
        "agent-releases/0.1.0/aarch64-unknown-linux-musl/kawalops-agent",
        "agent-releases/0.1.0/install-kawalops-agent.sh",
    ] {
        let out = service
            .presign_agent_release_download(key, Some(900))
            .expect("valid agent release presign");
        assert_eq!(out.method, "GET");
        assert_eq!(out.expires_in_seconds, 900);
        assert!(out.url.contains("X-Amz-Expires=900"));
    }

    assert!(matches!(
        service
            .presign_agent_release_download("agent-releases/../etc/shadow", Some(600))
            .unwrap_err(),
        R2PresignError::UnsafeObjectKey(_)
    ));
    assert!(matches!(
        service
            .presign_agent_release_download("other-prefix/kawalops-agent", Some(600))
            .unwrap_err(),
        R2PresignError::UnsafeObjectKey(_)
    ));

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let installer =
        std::fs::read_to_string(repo_root.join("agent/installer/install-kawalops-agent.sh"))
            .expect("agent installer script");
    assert!(installer.contains("--mode=readonly"));
    assert!(installer.contains("sha256sum"));
    assert!(installer.contains("openssl pkeyutl -verify"));
    assert!(installer.contains("MemoryMax=30M"));
    assert!(installer.contains("CAP_DAC_READ_SEARCH"));
    assert!(installer.contains("KAWALOPS_AGENT_ENROLLMENT_TOKEN"));

    let service_unit =
        std::fs::read_to_string(repo_root.join("agent/installer/kawalops-agent.service"))
            .expect("agent systemd unit");
    assert!(service_unit.contains("ExecStart=/usr/local/bin/kawalops-agent --mode=readonly"));
    assert!(service_unit.contains("MemoryMax=30M"));
}
