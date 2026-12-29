//! ComfyUI local/remote HTTP provider connector (`POST /prompt`, `GET /history/{id}`,
//! `POST /interrupt`, `GET /view?...`) (`MED-009`, `MED-010`, `ADR-066`).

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

/// ComfyUI [`MediaProvider`] backed by `gap-net` `HttpClient`.
#[derive(Clone)]
pub struct ComfyUiProvider {
    http: ProviderHttp,
}

impl ComfyUiProvider {
    pub(crate) fn new(http: ProviderHttp) -> Self {
        Self { http }
    }
}

impl MediaProvider for ComfyUiProvider {
    fn id(&self) -> &str {
        &self.http.id
    }

    fn kind(&self) -> MediaProviderKind {
        MediaProviderKind::Comfyui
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
            let prompt_graph = req.workflow_json.clone().unwrap_or_else(|| {
                json!({
                    "prompt": req.prompt,
                    "duration_secs": req.duration_secs,
                    "aspect_ratio": req.aspect_ratio,
                })
            });
            let body = json!({ "prompt": prompt_graph, "client_id": req.idempotency_key });
            let resp = self
                .http
                .send_json(
                    Method::POST,
                    "/prompt",
                    Some(&body),
                    Some(&req.idempotency_key),
                )
                .await?;
            let id = resp
                .get("prompt_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MediaError::EngineFailed(
                        "ComfyUI /prompt response missing prompt_id".to_owned(),
                    )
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
                .send_json(Method::GET, &format!("/history/{enc}"), None, None)
                .await?;
            let Some(entry) = resp.get(id) else {
                return Ok(ProviderJobState::Running { progress_pct: None });
            };
            if let Some(status_obj) = entry.get("status")
                && status_obj.get("status_str").and_then(Value::as_str) == Some("error")
            {
                return Ok(ProviderJobState::Failed {
                    reason: status_obj.to_string(),
                });
            }
            if let Some(outputs) = entry.get("outputs").and_then(Value::as_object) {
                for node_out in outputs.values() {
                    for bucket in ["videos", "gifs", "images"] {
                        if let Some(item) = node_out
                            .get(bucket)
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            && let Some(filename) = item.get("filename").and_then(Value::as_str)
                        {
                            let subfolder =
                                item.get("subfolder").and_then(Value::as_str).unwrap_or("");
                            let kind = item.get("type").and_then(Value::as_str).unwrap_or("output");
                            let q_fn = utf8_percent_encode(filename, NON_ALPHANUMERIC);
                            let q_sf = utf8_percent_encode(subfolder, NON_ALPHANUMERIC);
                            let q_ty = utf8_percent_encode(kind, NON_ALPHANUMERIC);
                            let url = self.http.url(&format!(
                                "/view?filename={q_fn}&subfolder={q_sf}&type={q_ty}"
                            ));
                            return Ok(ProviderJobState::Succeeded {
                                download_url: url,
                                mime_hint: item
                                    .get("mime_type")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                                cost_spent_micros: None,
                            });
                        }
                    }
                }
            }
            Ok(ProviderJobState::Running { progress_pct: None })
        })
    }

    fn cancel_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<(), MediaError>> {
        Box::pin(async move {
            let id = validate_remote_id(remote_job_id)?;
            let body = json!({ "prompt_id": id });
            let _ = self
                .http
                .send_json(Method::POST, "/interrupt", Some(&body), None)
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
