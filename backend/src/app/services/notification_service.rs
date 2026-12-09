use std::{env, sync::Arc, time::Duration};

use lettre::{
    message::Mailbox, transport::smtp::authentication::Credentials, AsyncSmtpTransport,
    AsyncTransport, Message, Tokio1Executor,
};
use serde_json::json;
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
pub struct NotificationService {
    client: reqwest::Client,
    email: Option<EmailProvider>,
}

#[axum::async_trait]
pub trait NotificationSender: Send + Sync {
    async fn send_slack(&self, webhook: &str, text: &str) -> Result<(), &'static str>;
    async fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<(), &'static str>;
}

#[axum::async_trait]
impl<T: NotificationSender + ?Sized> NotificationSender for Arc<T> {
    async fn send_slack(&self, webhook: &str, text: &str) -> Result<(), &'static str> {
        self.as_ref().send_slack(webhook, text).await
    }

    async fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<(), &'static str> {
        self.as_ref().send_email(to, subject, body).await
    }
}

#[derive(Clone)]
enum EmailProvider {
    Smtp {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        from: Mailbox,
    },
    Http {
        endpoint: Url,
        bearer: Option<String>,
        from: Mailbox,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmtpTlsMode {
    StartTls,
    ImplicitTls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SmtpEndpoint {
    host: String,
    port: u16,
    tls_mode: SmtpTlsMode,
}

impl NotificationService {
    pub fn from_env() -> Result<Self, &'static str> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| "Could not create notification HTTP client")?;
        let provider = env::var("CONTROL_PLANE_EMAIL_PROVIDER")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let email = match provider.as_str() {
            "" => None,
            "smtp" => {
                let raw_host = required_trimmed("CONTROL_PLANE_SMTP_HOST")?;
                let raw_port = env::var("CONTROL_PLANE_SMTP_PORT").ok();
                let raw_tls = env::var("CONTROL_PLANE_SMTP_TLS").ok();
                let endpoint = resolve_smtp_endpoint(
                    &raw_host,
                    raw_port.as_deref(),
                    raw_tls.as_deref(),
                )?;
                let user = required_trimmed("CONTROL_PLANE_SMTP_USER")?;
                let password = required("CONTROL_PLANE_SMTP_PASSWORD")?;
                let transport = build_smtp_transport(&endpoint, user, password)?;
                Some(EmailProvider::Smtp {
                    transport,
                    from: sender()?,
                })
            }
            "http" => {
                let endpoint = Url::parse(&required_trimmed("CONTROL_PLANE_EMAIL_HTTP_URL")?)
                    .map_err(|_| "Invalid email API URL")?;
                let is_loopback = matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]"));
                if endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && is_loopback) {
                    return Err("Email API must use HTTPS or a local loopback URL");
                }
                let bearer = env::var("CONTROL_PLANE_EMAIL_HTTP_TOKEN")
                    .ok()
                    .filter(|key| !key.is_empty());
                Some(EmailProvider::Http {
                    endpoint,
                    bearer,
                    from: sender()?,
                })
            }
            _ => return Err("Invalid CONTROL_PLANE_EMAIL_PROVIDER"),
        };
        Ok(Self { client, email })
    }

    pub fn valid_slack_webhook(webhook: &str) -> bool {
        Url::parse(webhook).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str() == Some("hooks.slack.com")
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path().strip_prefix("/services/").is_some_and(|path| {
                    let parts: Vec<_> = path.split('/').collect();
                    parts.len() == 3
                        && parts.iter().all(|part| {
                            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                })
        })
    }

    pub fn slack_context(tenant: Uuid, channel: Uuid) -> String {
        format!("notification:slack:{tenant}:{channel}")
    }
}

#[axum::async_trait]
impl NotificationSender for NotificationService {
    async fn send_slack(&self, webhook: &str, text: &str) -> Result<(), &'static str> {
        if !Self::valid_slack_webhook(webhook) {
            return Err("Invalid Slack destination");
        }
        let response = self
            .client
            .post(webhook)
            .json(&json!({"text": text}))
            .send()
            .await
            .map_err(|_| "Slack transport failed")?;
        if !response.status().is_success() {
            return Err("Slack rejected alert");
        }
        Ok(())
    }

    async fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<(), &'static str> {
        let to: Mailbox = to.parse().map_err(|_| "Invalid email destination")?;
        match self
            .email
            .as_ref()
            .ok_or("Email provider is not configured")?
        {
            EmailProvider::Smtp { transport, from } => {
                let message = Message::builder()
                    .from(from.clone())
                    .to(to)
                    .subject(subject)
                    .body(body.to_owned())
                    .map_err(|_| "Invalid email alert")?;
                transport
                    .send(message)
                    .await
                    .map_err(|_| "SMTP delivery failed")?;
            }
            EmailProvider::Http {
                endpoint,
                bearer,
                from,
            } => {
                let mut request = self.client.post(endpoint.clone()).json(&json!({"from": from.email.to_string(), "to": to.email.to_string(), "subject": subject, "text": body}));
                if let Some(bearer) = bearer {
                    request = request.bearer_auth(bearer);
                }
                let response = request
                    .send()
                    .await
                    .map_err(|_| "Email API transport failed")?;
                if !response.status().is_success() {
                    return Err("Email API rejected alert");
                }
            }
        }
        Ok(())
    }
}

fn required(name: &'static str) -> Result<String, &'static str> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or(name)
}

fn required_trimmed(name: &'static str) -> Result<String, &'static str> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or(name)
}

fn sender() -> Result<Mailbox, &'static str> {
    required_trimmed("CONTROL_PLANE_EMAIL_FROM")?
        .parse()
        .map_err(|_| "Invalid email sender")
}

fn parse_smtp_port(raw: &str) -> Result<u16, &'static str> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| "Invalid CONTROL_PLANE_SMTP_PORT")?;
    if port == 0 {
        return Err("Invalid CONTROL_PLANE_SMTP_PORT");
    }
    Ok(port)
}

fn parse_host_and_optional_port(raw_host: &str) -> Result<(String, Option<u16>), &'static str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err("Invalid SMTP host");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("Invalid SMTP host")?;
        if host.is_empty() {
            return Err("Invalid SMTP host");
        }
        if after.is_empty() {
            return Ok((host.to_string(), None));
        }
        let port_str = after.strip_prefix(':').ok_or("Invalid SMTP host")?;
        return Ok((host.to_string(), Some(parse_smtp_port(port_str)?)));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.contains(':') || host.is_empty() {
            return Err("Invalid SMTP host");
        }
        return Ok((host.to_string(), Some(parse_smtp_port(port_str)?)));
    }
    Ok((trimmed.to_string(), None))
}

fn resolve_smtp_endpoint(
    raw_host: &str,
    raw_port: Option<&str>,
    raw_tls: Option<&str>,
) -> Result<SmtpEndpoint, &'static str> {
    let (host, host_port) = parse_host_and_optional_port(raw_host)?;
    let env_port = raw_port
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_smtp_port)
        .transpose()?;
    if let (Some(hp), Some(ep)) = (host_port, env_port) {
        if hp != ep {
            return Err("Conflicting CONTROL_PLANE_SMTP_PORT");
        }
    }

    // Cloudflare Email Sending requires Implicit TLS (port 465) on `smtp.mx.cloudflare.net`.
    let default_port = if host.eq_ignore_ascii_case("smtp.mx.cloudflare.net") {
        465
    } else {
        587
    };
    let port = env_port.or(host_port).unwrap_or(default_port);

    let tls_mode = match raw_tls
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("ssl" | "tls" | "smtps" | "implicit" | "wrapper") => SmtpTlsMode::ImplicitTls,
        Some("starttls") => SmtpTlsMode::StartTls,
        Some(_) => return Err("Invalid CONTROL_PLANE_SMTP_TLS"),
        None => {
            if port == 465 {
                SmtpTlsMode::ImplicitTls
            } else {
                SmtpTlsMode::StartTls
            }
        }
    };

    Ok(SmtpEndpoint {
        host,
        port,
        tls_mode,
    })
}

fn build_smtp_transport(
    endpoint: &SmtpEndpoint,
    user: String,
    password: String,
) -> Result<AsyncSmtpTransport<Tokio1Executor>, &'static str> {
    let builder = match endpoint.tls_mode {
        SmtpTlsMode::ImplicitTls => AsyncSmtpTransport::<Tokio1Executor>::relay(&endpoint.host),
        SmtpTlsMode::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&endpoint.host),
    }
    .map_err(|_| "Invalid SMTP host")?;

    Ok(builder
        .port(endpoint.port)
        .credentials(Credentials::new(user, password))
        .timeout(Some(Duration::from_secs(15)))
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_starttls_587_by_default_and_implicit_tls_465_for_cloudflare() {
        assert_eq!(
            resolve_smtp_endpoint("smtp.resend.com", None, None).unwrap(),
            SmtpEndpoint {
                host: "smtp.resend.com".to_string(),
                port: 587,
                tls_mode: SmtpTlsMode::StartTls,
            }
        );

        let cf = resolve_smtp_endpoint("smtp.mx.cloudflare.net", None, None).unwrap();
        assert_eq!(
            cf,
            SmtpEndpoint {
                host: "smtp.mx.cloudflare.net".to_string(),
                port: 465,
                tls_mode: SmtpTlsMode::ImplicitTls,
            }
        );
        assert!(build_smtp_transport(&cf, "api_token".into(), "tok_test".into()).is_ok());

        let explicit_465 =
            resolve_smtp_endpoint("smtp.example.com:465", Some("465"), Some("ssl")).unwrap();
        assert_eq!(
            explicit_465,
            SmtpEndpoint {
                host: "smtp.example.com".to_string(),
                port: 465,
                tls_mode: SmtpTlsMode::ImplicitTls,
            }
        );
        assert!(build_smtp_transport(&explicit_465, "u".into(), "p".into()).is_ok());
    }

    #[test]
    fn rejects_invalid_or_conflicting_smtp_ports_and_tls_modes() {
        assert_eq!(
            resolve_smtp_endpoint("smtp.example.com", Some("0"), None),
            Err("Invalid CONTROL_PLANE_SMTP_PORT")
        );
        assert_eq!(
            resolve_smtp_endpoint("smtp.example.com:587", Some("465"), None),
            Err("Conflicting CONTROL_PLANE_SMTP_PORT")
        );
        assert_eq!(
            resolve_smtp_endpoint("smtp.example.com", None, Some("plain")),
            Err("Invalid CONTROL_PLANE_SMTP_TLS")
        );
    }
}
