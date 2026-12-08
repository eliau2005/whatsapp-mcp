//! Operational notifications (disconnects, re-pairing required, approvals).
//!
//! The JSON body carries `text` and `content` fields so it renders directly in
//! Slack- and Discord-style incoming webhooks; structured fields are included
//! for programmatic receivers. With a secret configured every request carries
//! `X-WAMCP-Signature: sha256=<hex HMAC of the body>` and `X-WAMCP-Timestamp`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Webhook {
    inner: Option<Arc<Inner>>,
    /// (id, label) of the WhatsApp account this handle reports for.
    account: Option<(String, String)>,
}

struct Inner {
    url: String,
    secret: Option<Zeroizing<String>>,
    instance: String,
    http: reqwest::Client,
}

impl Webhook {
    pub fn new(url: Option<String>, secret: Option<Zeroizing<String>>, instance: String) -> Self {
        let inner = url.filter(|u| !u.trim().is_empty()).map(|url| {
            Arc::new(Inner {
                url,
                secret,
                instance,
                http: reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("http client"),
            })
        });
        Self { inner, account: None }
    }

    pub fn disabled() -> Self {
        Self { inner: None, account: None }
    }

    /// A handle whose notifications name the given account.
    pub fn for_account(&self, id: &str, label: &str) -> Self {
        Self {
            inner: self.inner.clone(),
            account: Some((id.to_string(), label.to_string())),
        }
    }

    /// Fire-and-forget notification with retries (exponential backoff).
    pub fn notify(&self, event: &str, message: &str, detail: serde_json::Value) {
        let Some(inner) = self.inner.clone() else {
            tracing::debug!(event, "webhook disabled; not sending");
            return;
        };
        let text = match &self.account {
            Some((_, label)) => format!("[whatsapp-mcp · {label}] {message}"),
            None => format!("[whatsapp-mcp] {message}"),
        };
        let body = json!({
            "event": event,
            "text": text,
            "content": text,
            "instance": inner.instance,
            "account": self.account.as_ref().map(|(id, label)| json!({ "id": id, "label": label })),
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "detail": detail,
        });
        let event = event.to_string();
        tokio::spawn(async move {
            let payload = body.to_string();
            let mut delay = Duration::from_secs(2);
            for attempt in 1..=5 {
                match inner.send(&payload).await {
                    Ok(()) => {
                        tracing::info!(event, "webhook delivered");
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(event, attempt, error = %e, "webhook delivery failed");
                    }
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(120));
            }
            tracing::error!(event, "webhook delivery abandoned after retries");
        });
    }
}

impl Inner {
    async fn send(&self, payload: &str) -> anyhow::Result<()> {
        let ts = chrono::Utc::now().timestamp().to_string();
        let mut req = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("user-agent", concat!("whatsapp-mcp/", env!("CARGO_PKG_VERSION")))
            .header("x-wamcp-timestamp", &ts);
        if let Some(secret) = &self.secret {
            let mac = crate::crypto::hmac_sha256(
                secret.as_bytes(),
                format!("{ts}.{payload}").as_bytes(),
            );
            req = req.header("x-wamcp-signature", format!("sha256={}", hex::encode(mac)));
        }
        let resp = req.body(payload.to_string()).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("HTTP {}", resp.status());
        }
        Ok(())
    }
}
