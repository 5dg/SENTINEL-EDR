use crate::event::ProcessStartEvent;
use anyhow::{bail, Context, Result};
use reqwest::{redirect::Policy, Client, Response, StatusCode, Url};
use std::{fmt, time::Duration};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REASON_BYTES: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    Rejected(String),
    Undelivered(String),
}

impl fmt::Display for SendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(reason) => write!(formatter, "collector rejected event: {reason}"),
            Self::Undelivered(reason) => write!(formatter, "event not delivered: {reason}"),
        }
    }
}

impl std::error::Error for SendError {}

pub struct TelemetryClient {
    http: Client,
    endpoint: Url,
    bearer_token: String,
}

impl TelemetryClient {
    pub fn new(
        base_url: impl AsRef<str>,
        host_id: impl AsRef<str>,
        bearer_token: impl Into<String>,
    ) -> Result<Self> {
        Self::with_timeout(base_url, host_id, bearer_token, REQUEST_TIMEOUT)
    }

    pub fn with_timeout(
        base_url: impl AsRef<str>,
        host_id: impl AsRef<str>,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self> {
        let mut endpoint = Url::parse(base_url.as_ref()).context("parse collector URL")?;
        let host_id = host_id.as_ref().trim();
        if host_id.is_empty() {
            bail!("host_id must not be empty");
        }
        endpoint.set_path(&format!("/api/v1/hosts/{host_id}/events"));
        endpoint.set_query(None);
        endpoint.set_fragment(None);

        let bearer_token = bearer_token.into();
        if bearer_token.trim().is_empty() {
            bail!("agent bearer token must not be empty");
        }

        Ok(Self {
            http: Client::builder()
                .timeout(timeout)
                .redirect(Policy::none())
                .build()
                .context("build HTTP client")?,
            endpoint,
            bearer_token,
        })
    }

    pub async fn send(&self, event: &ProcessStartEvent) -> Result<(), SendError> {
        let response = self
            .http
            .post(self.endpoint.clone())
            .bearer_auth(&self.bearer_token)
            .json(event)
            .send()
            .await
            .map_err(|error| SendError::Undelivered(format!("{:#}", anyhow::Error::from(error))))?;

        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let reason = format!("{status}: {}", body_excerpt(response).await);
        Err(if rejects_the_event_itself(status) {
            SendError::Rejected(reason)
        } else {
            SendError::Undelivered(reason)
        })
    }
}

fn rejects_the_event_itself(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::CONFLICT
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNPROCESSABLE_ENTITY
    )
}

async fn body_excerpt(mut response: Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_REASON_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(MAX_REASON_BYTES);
    String::from_utf8_lossy(&body).trim().to_string()
}
