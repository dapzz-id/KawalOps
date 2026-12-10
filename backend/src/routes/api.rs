use axum::{
    routing::{get, post},
    Router,
};

use crate::{
    app::http::controllers::{
        asset_controller, auth_controller, billing_controller, copilot_controller,
        external_scan_controller, finding_controller, health_controller, mobile_device_controller,
        mobile_scan_controller, notification_controller, remediation_controller, report_controller,
        domain_remediation_controller, server_ssh_controller, team_controller,
    },
    bootstrap::app_state::AppState,
};

/// Control Plane REST API routes (`/api/v1/*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/assets/:id/agent/execution",
            axum::routing::put(crate::app::http::controllers::agent_controller::set_execution),
        )
        .route(
            "/api/v1/assets/:id/agent/update-command",
            post(crate::app::http::controllers::agent_controller::issue_update),
        )
        .route(
            "/api/v1/assets/:id/agent/ssh-device-challenge",
            post(crate::app::http::controllers::managed_ssh_controller::challenge),
        )
        .route("/api/v1/assets/:id/ssh", get(server_ssh_controller::status).put(server_ssh_controller::configure))
        .route("/api/v1/assets/:id/ssh/devices", get(crate::app::http::controllers::managed_ssh_controller::devices).post(crate::app::http::controllers::managed_ssh_controller::register_device))
        .route("/api/v1/assets/:id/ssh/devices/:device/revoke", post(crate::app::http::controllers::managed_ssh_controller::revoke_device))
        .route("/api/v1/assets/:id/ssh/browser", get(crate::app::http::controllers::browser_ssh_controller::upgrade))
        .route("/api/v1/assets/:id/ssh/connections", post(crate::app::http::controllers::managed_ssh_controller::start_connection))
        .route("/api/v1/assets/:id/ssh/connections/:connection", get(crate::app::http::controllers::managed_ssh_controller::connection))
        .route("/api/v1/assets/:id/ssh/open", post(server_ssh_controller::open))
        .route("/api/v1/assets/:id/ssh/revoke", post(server_ssh_controller::revoke))
        .route("/api/v1/findings/:id/domain-remediation", get(domain_remediation_controller::targets).put(domain_remediation_controller::change_binding))
        .route(
            "/api/v1/assets/:id/agent/enrollment-token",
            post(crate::app::http::controllers::agent_controller::issue_token),
        )
        .route(
            "/api/v1/assets/:id/agent/revoke",
            post(crate::app::http::controllers::agent_controller::revoke),
        )
        .route("/api/v1/health", get(health_controller::health_check))
        .route("/api/v1/auth/register", post(auth_controller::register))
        .route("/api/v1/auth/login", post(auth_controller::login))
        .route("/api/v1/auth/mfa/setup", post(auth_controller::setup_mfa))
        .route("/api/v1/auth/mfa/verify", post(auth_controller::verify_mfa))
        .route(
            "/api/v1/auth/mfa/recovery/email",
            post(auth_controller::send_mfa_recovery_link),
        )
        .route(
            "/api/v1/auth/mfa/recovery/exchange",
            post(auth_controller::exchange_mfa_recovery_link),
        )
        .route(
            "/api/v1/auth/switch-tenant",
            post(auth_controller::switch_tenant),
        )
        .route("/api/v1/auth/logout", post(auth_controller::logout))
        .route("/api/v1/auth/me", get(auth_controller::me))
        .route(
            "/api/v1/tenant/profile",
            get(billing_controller::tenant_profile),
        )
        .route(
            "/api/v1/mobile/profile",
            get(billing_controller::tenant_profile),
        )
        .route(
            "/api/v1/mobile/devices",
            get(mobile_device_controller::list).post(mobile_device_controller::register),
        )
        .route(
            "/api/v1/mobile/devices/revoke",
            post(mobile_device_controller::revoke),
        )
        .route("/api/v1/billing/plans", get(billing_controller::plans))
        .route(
            "/api/v1/billing/channels",
            get(billing_controller::channels),
        )
        .route(
            "/api/v1/billing/checkout/preview",
            post(billing_controller::checkout_preview),
        )
        .route(
            "/api/v1/billing/checkout/sessions",
            post(billing_controller::create_checkout_session),
        )
        .route(
            "/api/v1/billing/invoices",
            get(billing_controller::invoices),
        )
        .route(
            "/api/v1/team/ownership/transfer",
            post(team_controller::transfer_ownership),
        )
        .route(
            "/api/v1/team/members",
            get(team_controller::members).post(team_controller::invite),
        )
        .route(
            "/api/v1/team/members/:id",
            axum::routing::delete(team_controller::remove),
        )
        .route(
            "/api/v1/team/invitations/:id/accept",
            post(team_controller::accept_invitation),
        )
        .route(
            "/api/v1/team/members/:id/role",
            axum::routing::patch(team_controller::change_role),
        )
        .route(
            "/api/v1/team/members/:id/mfa/reset",
            post(team_controller::reset_mfa),
        )
        .route("/api/v1/audit-logs", get(team_controller::audit_logs))
        .route(
            "/api/v1/assets",
            get(asset_controller::list).post(asset_controller::create),
        )
        .route(
            "/api/v1/assets/:id",
            get(asset_controller::detail)
                .put(asset_controller::update)
                .delete(asset_controller::delete),
        )
        .route(
            "/api/v1/assets/:id/domains",
            get(crate::app::http::controllers::server_domains_controller::list)
                .post(crate::app::http::controllers::server_domains_controller::import),
        )
        .route(
            "/api/v1/assets/:id/domains/verify",
            post(crate::app::http::controllers::server_domain_proof_controller::schedule),
        )
        .route(
            "/api/v1/assets/:id/retirement",
            get(crate::app::http::controllers::agent_retirement_controller::status)
                .post(crate::app::http::controllers::agent_retirement_controller::begin),
        )
        .route(
            "/api/v1/assets/:id/telemetry",
            get(asset_controller::telemetry),
        )
        .route(
            "/api/v1/assets/:id/verify/challenge",
            post(external_scan_controller::verify_challenge),
        )
        .route(
            "/api/v1/assets/:id/verify/confirm",
            post(external_scan_controller::verify_confirm),
        )
        .route(
            "/api/v1/external-scans/schemas/presign",
            post(external_scan_controller::presign_schema_upload),
        )
        .route(
            "/api/v1/external-scans/schemas",
            post(external_scan_controller::register_schema),
        )
        .route(
            "/api/v1/external-scans",
            get(external_scan_controller::list_scans).post(external_scan_controller::create_scan),
        )
        .route(
            "/api/v1/external-scans/:id",
            get(external_scan_controller::get_scan),
        )
        .route(
            "/api/v1/mobile-scans/presign-upload",
            post(mobile_scan_controller::presign_upload),
        )
        .route(
            "/api/v1/mobile-scans/:id/submit",
            post(mobile_scan_controller::submit),
        )
        .route(
            "/api/v1/mobile-scans",
            get(mobile_scan_controller::list_scans),
        )
        .route(
            "/api/v1/mobile-scans/:id",
            get(mobile_scan_controller::get_scan),
        )
        .route(
            "/api/v1/remediations",
            get(remediation_controller::list).post(remediation_controller::create),
        )
        .route(
            "/api/v1/remediations/:id",
            get(remediation_controller::detail),
        )
        .route(
            "/api/v1/reports",
            get(report_controller::list).post(report_controller::create),
        )
        .route("/api/v1/reports/:id", get(report_controller::detail))
        .route(
            "/api/v1/reports/:id/download",
            get(report_controller::download),
        )
        .route("/api/v1/findings", get(finding_controller::list))
        .route("/api/v1/findings/:id", get(finding_controller::detail))
        .route(
            "/api/v1/findings/:id/status",
            axum::routing::patch(finding_controller::triage),
        )
        .route(
            "/api/v1/findings/:id/copilot",
            get(copilot_controller::get_saved).post(copilot_controller::generate),
        )
        .route("/api/v1/dashboard/kpi", get(finding_controller::dashboard))
        .route(
            "/api/v1/notification-channels",
            get(notification_controller::list).post(notification_controller::create),
        )
        .route(
            "/api/v1/notification-channels/:id",
            axum::routing::put(notification_controller::update)
                .delete(notification_controller::delete),
        )
        .route(
            "/api/v1/notification-channels/:id/test",
            post(notification_controller::test),
        )
}
