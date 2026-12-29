//! Kling text-to-video API connector (`MED-009`, `MED-010`, `ADR-066`).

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

/// Kling [`MediaProvider`] backed by `gap-net` `HttpClient`.
#[derive(Clone)]
pub struct KlingProvider {
    http: ProviderHttp,
}

impl KlingProvider {
    pub(crate) fn new(http: ProviderHttp) -> Self {
        Self { http }
    }
}

impl MediaProvider for KlingProvider {
    fn id(&self) -> &str {
        &self.http.id
    }

    fn kind(&self) -> MediaProviderKind {
        MediaProviderKind::Kling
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
                "duration": req.duration_secs.to_string(),
                "aspect_ratio": req.aspect_ratio.as_deref().unwrap_or("16:9"),
            });
            let resp = self
                .http
                .send_json(
                    Method::POST,
                    "/v1/videos/text2video",
                    Some(&body),
                    Some(&req.idempotency_key),
                )
                .await?;
            let id = resp
                .pointer("/data/task_id")
                .or_else(|| resp.get("task_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MediaError::EngineFailed("Kling submit response missing task_id".to_owned())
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
                .send_json(
                    Method::GET,
                    &format!("/v1/videos/text2video/{enc}"),
                    None,
                    None,
                )
                .await?;
            let status = resp
                .pointer("/data/task_status")
                .or_else(|| resp.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("processing");
            match status {
                "submitted" | "queued" => Ok(ProviderJobState::Queued),
                "succeed" | "succeeded" | "completed" => {
                    let url = resp
                        .pointer("/data/task_result/videos/0/url")
                        .or_else(|| resp.pointer("/data/video_url"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            MediaError::EngineFailed(
                                "Kling completed task missing video URL".to_owned(),
                            )
                        })?;
                    Ok(ProviderJobState::Succeeded {
                        download_url: url.to_owned(),
                        mime_hint: Some("video/mp4".to_owned()),
                        cost_spent_micros: resp
                            .pointer("/data/cost_spent_micros")
                            .and_then(Value::as_u64),
                    })
                }
                "failed" => Ok(ProviderJobState::Failed {
                    reason: resp
                        .pointer("/data/task_status_msg")
                        .and_then(Value::as_str)
                        .unwrap_or("task failed")
                        .to_owned(),
                }),
                "cancelled" | "canceled" => Ok(ProviderJobState::Cancelled),
                _ => Ok(ProviderJobState::Running { progress_pct: None }),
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
                    &format!("/v1/videos/text2video/{enc}/cancel"),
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
