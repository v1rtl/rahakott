//! Rate-limited JSON requests to third-party APIs.

use std::time::Duration;

use serde::de::DeserializeOwned;

/// Spaces the requests to one API, across every caller in the daemon. The Safe API answers 429
/// ("Too many requests per second") to bursts; CoW allows 10 a second.
pub struct Gate {
    interval: Duration,
    next: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}

impl Gate {
    pub const fn new(interval: Duration) -> Self {
        Self { interval, next: tokio::sync::Mutex::const_new(None) }
    }

    pub async fn wait(&self) {
        let mut next = self.next.lock().await;
        if let Some(at) = *next {
            tokio::time::sleep_until(at).await;
        }
        *next = Some(tokio::time::Instant::now() + self.interval);
    }
}

/// 429s are retried after 1, 2, 4 and 8 seconds.
const API_RETRIES: u32 = 4;

/// GETs JSON through `gate`; anything but a 200 with the expected body is an error.
pub async fn get<T: DeserializeOwned>(http: &reqwest::Client, gate: &Gate, api: &str, url: &str) -> Result<T, String> {
    request(gate, api, || http.get(url)).await
}

pub async fn request<T: DeserializeOwned>(
    gate: &Gate,
    api: &str,
    request: impl Fn() -> reqwest::RequestBuilder,
) -> Result<T, String> {
    let body = send(gate, api, request, false).await?;
    serde_json::from_str(&body).map_err(|e| format!("{api}: unexpected response ({e})"))
}

/// Sends a request through `gate` and returns the body. A failure carries the API's own message
/// when `explain` is set, since a rejected write says why (an invalid signature, a nonce taken).
pub async fn send(
    gate: &Gate,
    api: &str,
    request: impl Fn() -> reqwest::RequestBuilder,
    explain: bool,
) -> Result<String, String> {
    let error = |e: reqwest::Error| format!("{api}: {}", e.without_url());
    let mut backoff = Duration::from_secs(1);
    let mut retries = API_RETRIES;
    loop {
        gate.wait().await;
        let response = request().send().await.map_err(error)?;
        let status = response.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS && retries > 0 {
            tracing::debug!(api, ?backoff, "rate limited, retrying");
            retries -= 1;
            tokio::time::sleep(backoff).await;
            backoff *= 2;
            continue;
        }
        let body = response.text().await.map_err(error)?;
        if !status.is_success() {
            return Err(match explain.then(|| api_message(&body)).flatten() {
                Some(message) => format!("{api}: {message} (HTTP {status})"),
                None => format!("{api}: HTTP {status}"),
            });
        }
        return Ok(body);
    }
}

/// The message in an error body: `{"message": …}`, `{"detail": …}`, `{"nonFieldErrors": […]}` or
/// a field's list of errors, as the Safe services answer.
fn api_message(body: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let text = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(|i| i.as_str().map(str::to_owned)).collect();
            (!parts.is_empty()).then(|| parts.join("; "))
        }
        _ => None,
    };
    for key in ["message", "detail", "nonFieldErrors", "non_field_errors"] {
        if let Some(message) = json.get(key).and_then(text) {
            return Some(message);
        }
    }
    let fields: Vec<String> =
        json.as_object()?.iter().filter_map(|(field, v)| Some(format!("{field}: {}", text(v)?))).collect();
    (!fields.is_empty()).then(|| fields.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_api_messages() {
        assert_eq!(api_message(r#"{"message":"Safe not found"}"#).as_deref(), Some("Safe not found"));
        assert_eq!(api_message(r#"{"nonFieldErrors":["Nonce already executed"]}"#).as_deref(), Some("Nonce already executed"));
        assert_eq!(api_message(r#"{"signature":["Invalid signature"]}"#).as_deref(), Some("signature: Invalid signature"));
        assert_eq!(api_message("<html>"), None);
    }
}
