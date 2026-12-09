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

impl NotificationService {
    pub fn from_env() -> Result<Self, &'static str> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| "Could not create notification HTTP client")?;
        let email = match env::var("CONTROL_PLANE_EMAIL_PROVIDER")
            .unwrap_or_default()
            .as_str()
        {
            "" => None,
            "smtp" => {
                let host = required("CONTROL_PLANE_SMTP_HOST")?;
                let user = required("CONTROL_PLANE_SMTP_USER")?;
                let password = required("CONTROL_PLANE_SMTP_PASSWORD")?;
                let transport = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
                    .map_err(|_| "Invalid SMTP host")?
                    .credentials(Credentials::new(user, password))
                    .timeout(Some(Duration::from_secs(15)))
                    .build();
                Some(EmailProvider::Smtp {
                    transport,
                    from: sender()?,
                })
            }
            "http" => {
                let endpoint = Url::parse(&required("CONTROL_PLANE_EMAIL_HTTP_URL")?)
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

fn sender() -> Result<Mailbox, &'static str> {
    required("CONTROL_PLANE_EMAIL_FROM")?
        .parse()
        .map_err(|_| "Invalid email sender")
}
