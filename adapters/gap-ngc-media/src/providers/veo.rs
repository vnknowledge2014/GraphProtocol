//! Google Veo long-running video generation connector (`predictLongRunning`, poll, cancel)
//! (`MED-009`, `MED-010`, `ADR-066`).

use std::time::Duration;

use bytes::Bytes;
use gap_core::config::MediaProviderKind;
use http::Method;
use serde_json::{Value, json};

use super::{
    BoxProviderFuture, MediaProvider, ProviderHttp, ProviderJobHandle, ProviderJobRequest,
    ProviderJobState, validate_remote_path,
};
use crate::error::MediaError;

/// Veo [`MediaProvider`] backed by `gap-net` `HttpClient`.
#[derive(Clone)]
pub struct VeoProvider {
    http: ProviderHttp,
}

impl VeoProvider {
    pub(crate) fn new(http: ProviderHttp) -> Self {
        Self { http }
    }
}

impl MediaProvider for VeoProvider {
    fn id(&self) -> &str {
        &self.http.id
    }

    fn kind(&self) -> MediaProviderKind {
        MediaProviderKind::Veo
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
                "instances": [{ "prompt": req.prompt }],
                "parameters": {
                    "durationSeconds": req.duration_secs,
                    "aspectRatio": req.aspect_ratio.as_deref().unwrap_or("16:9"),
                }
            });
            let resp = self
                .http
                .send_json(
                    Method::POST,
                    "/v1beta/models/veo-3:predictLongRunning",
                    Some(&body),
                    Some(&req.idempotency_key),
                )
                .await?;
            let op_name = resp.get("name").and_then(Value::as_str).ok_or_else(|| {
                MediaError::EngineFailed("Veo predictLongRunning missing operation name".to_owned())
            })?;
            let clean_op = validate_remote_path(op_name)?;
            let _ = clean_op;
            Ok(ProviderJobHandle {
                remote_job_id: op_name.trim().to_owned(),
                raw_metadata: resp,
            })
        })
    }

    fn poll_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<ProviderJobState, MediaError>> {
        Box::pin(async move {
            let op = validate_remote_path(remote_job_id)?;
            let resp = self
                .http
                .send_json(Method::GET, &format!("/v1beta/{op}"), None, None)
                .await?;
            if let Some(err) = resp.get("error") {
                return Ok(ProviderJobState::Failed {
                    reason: err.to_string(),
                });
            }
            if !resp.get("done").and_then(Value::as_bool).unwrap_or(false) {
                return Ok(ProviderJobState::Running { progress_pct: None });
            }
            let uri = resp
                .pointer("/response/generateVideoResponse/generatedSamples/0/video/uri")
                .or_else(|| resp.pointer("/response/videoUri"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MediaError::EngineFailed("Veo completed operation missing video URI".to_owned())
                })?;
            Ok(ProviderJobState::Succeeded {
                download_url: uri.to_owned(),
                mime_hint: Some("video/mp4".to_owned()),
                cost_spent_micros: resp
                    .pointer("/metadata/costSpentMicros")
                    .and_then(Value::as_u64),
            })
        })
    }

    fn cancel_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<(), MediaError>> {
        Box::pin(async move {
            let op = validate_remote_path(remote_job_id)?;
            let _ = self
                .http
                .send_json(
                    Method::POST,
                    &format!("/v1beta/{op}:cancel"),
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
