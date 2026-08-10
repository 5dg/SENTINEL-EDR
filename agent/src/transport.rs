use crate::event::ProcessStartEvent;
use anyhow::{bail, Context, Result};
use reqwest::{Client, Url};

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
            http: Client::new(),
            endpoint,
            bearer_token,
        })
    }

    pub async fn send(&self, event: &ProcessStartEvent) -> Result<()> {
        let response = self
            .http
            .post(self.endpoint.clone())
            .bearer_auth(&self.bearer_token)
            .json(event)
            .send()
            .await
            .context("send process telemetry")?;

        if !response.status().is_success() {
            bail!("collector rejected telemetry with {}", response.status());
        }
        Ok(())
    }
}
