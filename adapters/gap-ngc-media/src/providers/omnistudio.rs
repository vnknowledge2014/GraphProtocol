//! OmniStudio render-job API connector (`MED-009`, `MED-010`, `ADR-066`).

use std::time::Duration;

use bytes::Bytes;
use gap_core::config::MediaProviderKind;
use http::Method;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use super::{
    BoxProviderFuture, MediaProvider, ProviderHttp, ProviderJobHandle, ProviderJobRequest,
    ProviderJobState, validate_remote_id,
};
use crate::error::MediaError;

/// OmniStudio [`MediaProvider`] backed by `gap-net` `HttpClient`.
#[derive(Clone)]
pub struct OmniStudioProvider {
    http: ProviderHttp,
}

impl OmniStudioProvider {
    pub(crate) fn new(http: ProviderHttp) -> Self {
        Self { http }
    }
}

impl MediaProvider for OmniStudioProvider {
    fn id(&self) -> &str {
        &self.http.id
    }

    fn kind(&self) -> MediaProviderKind {
        MediaProviderKind::Omnistudio
    }

    fn cost_per_second_micros(&self) -> u64 {
        self.http.cost_per_second_micros
    }

    fn poll_interval(&self) -> Duration {
        self.http.poll_interval
    }

    fn max_poll_attempts(&self) -> u32 {
        self.http.max_poll_attempts
    }

    fn submit_job<'a>(
        &'a self,
        req: &'a ProviderJobRequest,
    ) -> BoxProviderFuture<'a, Result<ProviderJobHandle, MediaError>> {
        Box::pin(async move {
            let body = json!({
                "prompt": req.prompt,
                "duration_secs": req.duration_secs,
                "aspect_ratio": req.aspect_ratio.as_deref().unwrap_or("16:9"),
                "workflow": req.workflow_json,
            });
            let resp = self
                .http
                .send_json(
                    Method::POST,
                    "/v1/jobs/render",
                    Some(&body),
                    Some(&req.idempotency_key),
                )
                .await?;
            let id = resp.get("job_id").and_then(Value::as_str).ok_or_else(|| {
                MediaError::EngineFailed("OmniStudio render response missing job_id".to_owned())
            })?;
            Ok(ProviderJobHandle {
                remote_job_id: validate_remote_id(id)?.to_owned(),
                raw_metadata: resp,
            })
        })
    }

    fn poll_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<ProviderJobState, MediaError>> {
        Box::pin(async move {
            let id = validate_remote_id(remote_job_id)?;
            let enc = utf8_percent_encode(id, NON_ALPHANUMERIC).to_string();
            let resp = self
                .http
                .send_json(Method::GET, &format!("/v1/jobs/{enc}"), None, None)
                .await?;
            let status = resp
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("running");
            match status {
                "queued" => Ok(ProviderJobState::Queued),
                "succeeded" | "completed" => {
                    let url = resp
                        .get("artifact_url")
                        .and_then(Value::as_str)
                        .map_or_else(
                            || self.http.url(&format!("/v1/jobs/{enc}/artifact")),
                            str::to_owned,
                        );
                    Ok(ProviderJobState::Succeeded {
                        download_url: url,
                        mime_hint: resp
                            .get("mime_type")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        cost_spent_micros: resp.get("cost_spent_micros").and_then(Value::as_u64),
                    })
                }
                "failed" => Ok(ProviderJobState::Failed {
                    reason: resp
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("render failed")
                        .to_owned(),
                }),
                "cancelled" | "canceled" => Ok(ProviderJobState::Cancelled),
                _ => Ok(ProviderJobState::Running {
                    progress_pct: resp
                        .get("progress_pct")
                        .and_then(Value::as_u64)
                        .and_then(|v| u8::try_from(v.min(100)).ok()),
                }),
            }
        })
    }

    fn cancel_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<(), MediaError>> {
        Box::pin(async move {
            let id = validate_remote_id(remote_job_id)?;
            let enc = utf8_percent_encode(id, NON_ALPHANUMERIC).to_string();
            let _ = self
                .http
                .send_json(
                    Method::POST,
                    &format!("/v1/jobs/{enc}/cancel"),
                    Some(&json!({})),
                    None,
                )
                .await?;
            Ok(())
        })
    }

    fn download_media<'a>(
        &'a self,
        download_url: &'a str,
    ) -> BoxProviderFuture<'a, Result<(Bytes, Option<String>), MediaError>> {
        Box::pin(async move { self.http.download_bytes(download_url).await })
    }
}
