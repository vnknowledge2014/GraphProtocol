//! Pure-Rust Timeline Graph and lossless OpenTimelineIO (OTIO v1) JSON export/import with
//! strict validation (`MED-001`, `MED-002`, `MED-008`, `SEC-083`).

use std::collections::{BTreeMap, BTreeSet};

use gap_core::artifact::{ArtifactRef, validate_artifact_uri};
use gap_core::snapshot::TrustTier;
use gap_sec::authn::crypto::blake3_hash;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::artifact::spotlight_text;
use crate::error::MediaError;

/// Maximum tracks permitted per sequence (`MED-008`).
pub const MAX_TRACKS: usize = 64;

/// Maximum clips permitted per track (`MED-008`).
pub const MAX_CLIPS_PER_TRACK: usize = 1_024;

/// Maximum total clips permitted across an entire project (`MED-008`).
pub const MAX_TOTAL_CLIPS: usize = 4_096;

/// Maximum storyboard shots permitted per project (`MED-008`).
pub const MAX_STORYBOARD_SHOTS: usize = 1_024;

/// Maximum caption text length in bytes (`MED-008`).
pub const MAX_CAPTION_BYTES: usize = 16 * 1024;

/// Maximum title/name string length in bytes.
pub const MAX_TITLE_BYTES: usize = 512;

/// OTIO v1 schema tag for timelines.
pub const OTIO_SCHEMA_TIMELINE: &str = "Timeline.1";
/// OTIO v1 schema tag for stacks.
pub const OTIO_SCHEMA_STACK: &str = "Stack.1";
/// OTIO v1 schema tag for tracks.
pub const OTIO_SCHEMA_TRACK: &str = "Track.1";
/// OTIO v1 schema tag for clips.
pub const OTIO_SCHEMA_CLIP: &str = "Clip.2";
/// OTIO v1 schema tag for gaps.
pub const OTIO_SCHEMA_GAP: &str = "Gap.1";
/// OTIO v1 schema tag for transitions.
pub const OTIO_SCHEMA_TRANSITION: &str = "Transition.1";
/// OTIO v1 schema tag for time ranges.
pub const OTIO_SCHEMA_TIME_RANGE: &str = "TimeRange.1";
/// OTIO v1 schema tag for rational times.
pub const OTIO_SCHEMA_RATIONAL_TIME: &str = "RationalTime.1";
/// OTIO v1 schema tag for external media references.
pub const OTIO_SCHEMA_EXTERNAL_REF: &str = "ExternalReference.1";

const TIMELINE_HASH_DOMAIN: &[u8] = b"gap.media.timeline.v1:";

/// Track modality inside a timeline [`Sequence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackKind {
    /// Video clip track.
    Video,
    /// Audio clip track (voiceover, music, SFX).
    Audio,
    /// Subtitle / caption track.
    Subtitle,
}

impl TrackKind {
    fn as_otio_kind(self) -> &'static str {
        match self {
            Self::Video => "Video",
            Self::Audio => "Audio",
            Self::Subtitle => "Subtitle",
        }
    }

    fn from_otio_kind(raw: &str) -> Result<Self, MediaError> {
        match raw {
            "Video" => Ok(Self::Video),
            "Audio" => Ok(Self::Audio),
            "Subtitle" => Ok(Self::Subtitle),
            other => Err(MediaError::Validation(format!(
                "unsupported OTIO track kind `{other}`"
            ))),
        }
    }
}

/// Transition effect between adjacent clips (`MED-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionKind {
    /// Hard cut (zero overlap allowed).
    Cut,
    /// Cross-dissolve overlap transition.
    CrossDissolve,
    /// Fade-to-black overlap transition.
    FadeToBlack,
    /// Horizontal wipe overlap transition.
    WipeLeft,
}

impl TransitionKind {
    fn as_otio_type(self) -> &'static str {
        match self {
            Self::Cut => "Custom_Transition_Cut",
            Self::CrossDissolve => "SMPTE_Dissolve",
            Self::FadeToBlack => "Custom_Transition_FadeToBlack",
            Self::WipeLeft => "SMPTE_Wipe_Left",
        }
    }

    fn from_otio_type(raw: &str) -> Result<Self, MediaError> {
        match raw {
            "Custom_Transition_Cut" => Ok(Self::Cut),
            "SMPTE_Dissolve" => Ok(Self::CrossDissolve),
            "Custom_Transition_FadeToBlack" => Ok(Self::FadeToBlack),
            "SMPTE_Wipe_Left" => Ok(Self::WipeLeft),
            other => Err(MediaError::Validation(format!(
                "unsupported OTIO transition_type `{other}`"
            ))),
        }
    }
}

/// Clip transition descriptor (`MED-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Transition type.
    pub kind: TransitionKind,
    /// Transition duration in milliseconds (`0` for `Cut`, `>= 1` for overlap transitions).
    pub duration_ms: u64,
}

/// Timeline clip pointing strictly to a typed [`ArtifactRef`] (`MED-001`, `MED-002`, `MED-008`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clip {
    /// Unique clip identifier within its track.
    pub clip_id: String,
    /// Optional scene identifier for grouping / resumable renders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene_id: Option<String>,
    /// Start offset on the sequence timeline in milliseconds.
    pub start_ms: u64,
    /// Exclusive end offset on the sequence timeline in milliseconds (`> start_ms`).
    pub end_ms: u64,
    /// Offset into the source artifact in milliseconds.
    #[serde(default)]
    pub source_in_ms: u64,
    /// Verified external media reference (no inline base64 data URIs).
    pub artifact_ref: ArtifactRef,
    /// Optional transition governing overlap with the preceding clip on the same track.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<Transition>,
    /// Optional caption/subtitle text (spotlighted when returned to agents, `SEC-083`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Additional untrusted embedded metadata (`SEC-083`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl Clip {
    /// Duration of this clip in milliseconds.
    #[must_use]
    pub const fn duration_ms(&self) -> u64 {
        self.end_ms.saturating_sub(self.start_ms)
    }
}

/// Ordered track of clips inside a [`Sequence`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Track {
    /// Unique track identifier within its sequence.
    pub track_id: String,
    /// Human-readable track name.
    pub name: String,
    /// Track modality (`Video`, `Audio`, `Subtitle`).
    pub kind: TrackKind,
    /// Clips placed on this track.
    #[serde(default)]
    pub clips: Vec<Clip>,
}

/// Scene-level composition sequence holding parallel video/audio/subtitle tracks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sequence {
    /// Unique sequence identifier within the project (also serves as resumable scene ID).
    pub sequence_id: String,
    /// Human-readable sequence name.
    pub name: String,
    /// Optional logical scene identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene_id: Option<String>,
    /// Tracks belonging to this sequence.
    #[serde(default)]
    pub tracks: Vec<Track>,
    /// Optional explicit extra render cost declared for this scene in micro-units.
    #[serde(default)]
    pub estimated_render_cost_micros: u64,
}

impl Sequence {
    /// Returns the total duration of this sequence in milliseconds across all tracks.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.tracks
            .iter()
            .flat_map(|t| t.clips.iter())
            .map(|c| c.end_ms)
            .max()
            .unwrap_or(0)
    }
}

/// Storyboard planning shot linked to a scene and optional reference [`ArtifactRef`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoryboardShot {
    /// Unique shot identifier.
    pub shot_id: String,
    /// Parent scene identifier.
    pub scene_id: String,
    /// Deterministic storyboard ordering index.
    pub order: u32,
    /// Visual direction summary (untrusted text spotlighted on output, `SEC-083`).
    pub prompt_summary: String,
    /// Target shot duration in milliseconds (`>= 1`).
    pub duration_ms: u64,
    /// Optional keyframe/concept-art reference artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_artifact: Option<ArtifactRef>,
}

/// Top-level media composition project (`MediaProject -> Sequence -> Track -> Clip`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaProject {
    /// Unique project identifier scoped under `tenant_id`.
    pub project_id: String,
    /// Owning tenant identifier (`INV-09`).
    pub tenant_id: String,
    /// Project title (spotlighted when returned to untrusted callers, `SEC-083`).
    pub title: String,
    /// Nominal timeline frame rate (`> 0.0` and finite).
    pub fps: f64,
    /// Target render canvas width (`>= 1`).
    pub width: u32,
    /// Target render canvas height (`>= 1`).
    pub height: u32,
    /// Ordered storyboard shots.
    #[serde(default)]
    pub storyboard: Vec<StoryboardShot>,
    /// Ordered sequences (each sequence acts as a resumable render scene unit).
    #[serde(default)]
    pub sequences: Vec<Sequence>,
    /// Additional untrusted project metadata (`SEC-083`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

fn check_id(label: &str, value: &str) -> Result<(), MediaError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(MediaError::Validation(format!(
            "`{label}` must be 1..=128 ASCII [A-Za-z0-9._:-] characters"
        )));
    }
    Ok(())
}

fn check_text_len(label: &str, value: &str, max_bytes: usize) -> Result<(), MediaError> {
    if value.len() > max_bytes {
        return Err(MediaError::Validation(format!(
            "`{label}` exceeds maximum length of {max_bytes} bytes"
        )));
    }
    if value.bytes().any(|b| b == 0) {
        return Err(MediaError::Validation(format!(
            "`{label}` must not contain NUL bytes"
        )));
    }
    Ok(())
}

impl MediaProject {
    /// Validates structural bounds, finite rates, artifact URIs/fields, uniqueness, and
    /// non-overlapping clip invariants across the entire timeline graph (`MED-001`, `MED-002`, `MED-008`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Validation`] or [`MediaError::Forbidden`] on any violated invariant.
    pub fn validate(&self) -> Result<(), MediaError> {
        check_id("project_id", &self.project_id)?;
        check_id("tenant_id", &self.tenant_id)?;
        check_text_len("title", &self.title, MAX_TITLE_BYTES)?;
        if self.title.trim().is_empty() {
            return Err(MediaError::Validation(
                "`title` must be non-empty".to_owned(),
            ));
        }
        if !self.fps.is_finite() || self.fps <= 0.0 || self.fps > 240.0 {
            return Err(MediaError::Validation(
                "`fps` must be a finite value in (0.0, 240.0]".to_owned(),
            ));
        }
        if self.width == 0 || self.height == 0 {
            return Err(MediaError::Validation(
                "`width` and `height` must be >= 1".to_owned(),
            ));
        }
        if self.storyboard.len() > MAX_STORYBOARD_SHOTS {
            return Err(MediaError::Validation(format!(
                "storyboard shot count {} exceeds limit {MAX_STORYBOARD_SHOTS}",
                self.storyboard.len()
            )));
        }
        let mut shot_ids = BTreeSet::new();
        for shot in &self.storyboard {
            check_id("shot_id", &shot.shot_id)?;
            check_id("scene_id", &shot.scene_id)?;
            if !shot_ids.insert(shot.shot_id.as_str()) {
                return Err(MediaError::Validation(format!(
                    "duplicate storyboard shot_id `{}`",
                    shot.shot_id
                )));
            }
            check_text_len("prompt_summary", &shot.prompt_summary, MAX_CAPTION_BYTES)?;
            if shot.duration_ms == 0 {
                return Err(MediaError::Validation(format!(
                    "storyboard shot `{}` duration_ms must be >= 1",
                    shot.shot_id
                )));
            }
            if let Some(ref ar) = shot.reference_artifact {
                ar.validate()?;
            }
        }
        for (k, v) in &self.metadata {
            check_text_len("metadata.key", k, MAX_TITLE_BYTES)?;
            check_text_len("metadata.value", v, MAX_CAPTION_BYTES)?;
        }

        let mut seq_ids = BTreeSet::new();
        let mut total_clips = 0_usize;
        for seq in &self.sequences {
            check_id("sequence_id", &seq.sequence_id)?;
            if !seq_ids.insert(seq.sequence_id.as_str()) {
                return Err(MediaError::Validation(format!(
                    "duplicate sequence_id `{}`",
                    seq.sequence_id
                )));
            }
            check_text_len("sequence.name", &seq.name, MAX_TITLE_BYTES)?;
            if let Some(ref sid) = seq.scene_id {
                check_id("sequence.scene_id", sid)?;
            }
            if seq.tracks.len() > MAX_TRACKS {
                return Err(MediaError::Validation(format!(
                    "track count {} exceeds limit {MAX_TRACKS}",
                    seq.tracks.len()
                )));
            }
            let mut track_ids = BTreeSet::new();
            for track in &seq.tracks {
                check_id("track_id", &track.track_id)?;
                if !track_ids.insert(track.track_id.as_str()) {
                    return Err(MediaError::Validation(format!(
                        "duplicate track_id `{}` in sequence `{}`",
                        track.track_id, seq.sequence_id
                    )));
                }
                check_text_len("track.name", &track.name, MAX_TITLE_BYTES)?;
                if track.clips.len() > MAX_CLIPS_PER_TRACK {
                    return Err(MediaError::Validation(format!(
                        "clip count {} exceeds per-track limit {MAX_CLIPS_PER_TRACK}",
                        track.clips.len()
                    )));
                }
                total_clips = total_clips.saturating_add(track.clips.len());
                if total_clips > MAX_TOTAL_CLIPS {
                    return Err(MediaError::Validation(format!(
                        "total clip count {total_clips} exceeds project limit {MAX_TOTAL_CLIPS}"
                    )));
                }
                validate_track_clips(track)?;
            }
        }
        Ok(())
    }

    /// Computes a deterministic domain-separated `BLAKE3` hash over canonical project JSON
    /// used to bind Ed25519 approval proofs (`MED-005`, `MED-008`).
    #[must_use]
    pub fn timeline_hash(&self) -> [u8; 32] {
        let mut canonical = self.clone();
        canonical
            .storyboard
            .sort_by(|a, b| a.order.cmp(&b.order).then(a.shot_id.cmp(&b.shot_id)));
        for seq in &mut canonical.sequences {
            for track in &mut seq.tracks {
                track.clips.sort_by(|a, b| {
                    a.start_ms
                        .cmp(&b.start_ms)
                        .then(a.end_ms.cmp(&b.end_ms))
                        .then(a.clip_id.cmp(&b.clip_id))
                });
            }
        }
        let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
        let mut preimage = Vec::with_capacity(TIMELINE_HASH_DOMAIN.len() + encoded.len());
        preimage.extend_from_slice(TIMELINE_HASH_DOMAIN);
        preimage.extend_from_slice(&encoded);
        blake3_hash(&preimage)
    }

    /// Returns a copy with all untrusted metadata, titles, captions, and storyboard summaries
    /// wrapped in `<gap:untrusted>` when `trust != T0` (`MED-008`, `SEC-083`).
    #[must_use]
    pub fn spotlighted(&self, trust: TrustTier) -> Self {
        let mut out = self.clone();
        let base_src = format!("media:{}", self.project_id);
        out.title = spotlight_text(trust, &base_src, &out.title);
        out.metadata = out
            .metadata
            .into_iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    spotlight_text(trust, &format!("{base_src}:{k}"), &v),
                )
            })
            .collect();
        for shot in &mut out.storyboard {
            let src = format!("{base_src}:shot:{}", shot.shot_id);
            shot.prompt_summary = spotlight_text(trust, &src, &shot.prompt_summary);
        }
        for seq in &mut out.sequences {
            let seq_src = format!("{base_src}:seq:{}", seq.sequence_id);
            seq.name = spotlight_text(trust, &seq_src, &seq.name);
            for track in &mut seq.tracks {
                let trk_src = format!("{seq_src}:track:{}", track.track_id);
                track.name = spotlight_text(trust, &trk_src, &track.name);
                for clip in &mut track.clips {
                    let clip_src = format!("{trk_src}:clip:{}", clip.clip_id);
                    if let Some(cap) = clip.caption.take() {
                        clip.caption = Some(spotlight_text(trust, &clip_src, &cap));
                    }
                    clip.metadata = clip
                        .metadata
                        .clone()
                        .into_iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                spotlight_text(trust, &format!("{clip_src}:{k}"), &v),
                            )
                        })
                        .collect();
                }
            }
        }
        out
    }
}

fn validate_track_clips(track: &Track) -> Result<(), MediaError> {
    let mut clip_ids = BTreeSet::new();
    for clip in &track.clips {
        check_id("clip_id", &clip.clip_id)?;
        if !clip_ids.insert(clip.clip_id.as_str()) {
            return Err(MediaError::Validation(format!(
                "duplicate clip_id `{}` in track `{}`",
                clip.clip_id, track.track_id
            )));
        }
        if let Some(ref sid) = clip.scene_id {
            check_id("clip.scene_id", sid)?;
        }
        if clip.end_ms <= clip.start_ms {
            return Err(MediaError::Validation(format!(
                "clip `{}` has invalid or inverted range [{}, {})",
                clip.clip_id, clip.start_ms, clip.end_ms
            )));
        }
        clip.artifact_ref.validate()?;
        if let Some(ref t) = clip.transition {
            if t.kind == TransitionKind::Cut && t.duration_ms > 0 {
                return Err(MediaError::Validation(format!(
                    "cut transition on clip `{}` must have duration_ms == 0",
                    clip.clip_id
                )));
            }
            if t.kind != TransitionKind::Cut && t.duration_ms == 0 {
                return Err(MediaError::Validation(format!(
                    "overlap transition on clip `{}` must have duration_ms >= 1",
                    clip.clip_id
                )));
            }
        }
        if let Some(ref cap) = clip.caption {
            check_text_len("clip.caption", cap, MAX_CAPTION_BYTES)?;
        }
        for (k, v) in &clip.metadata {
            check_text_len("clip.metadata.key", k, MAX_TITLE_BYTES)?;
            check_text_len("clip.metadata.value", v, MAX_CAPTION_BYTES)?;
        }
    }

    // Sort deterministically and check for invalid overlaps.
    let mut ordered: Vec<&Clip> = track.clips.iter().collect();
    ordered.sort_by(|a, b| {
        a.start_ms
            .cmp(&b.start_ms)
            .then(a.end_ms.cmp(&b.end_ms))
            .then(a.clip_id.cmp(&b.clip_id))
    });
    for pair in ordered.windows(2) {
        let prev = pair[0];
        let next = pair[1];
        if next.start_ms < prev.end_ms {
            let overlap = prev.end_ms.saturating_sub(next.start_ms);
            let allowed_transition = next
                .transition
                .as_ref()
                .filter(|t| t.kind != TransitionKind::Cut)
                .or_else(|| {
                    prev.transition
                        .as_ref()
                        .filter(|t| t.kind != TransitionKind::Cut)
                });
            let Some(trans) = allowed_transition else {
                return Err(MediaError::Validation(format!(
                    "overlapping clips `{}` and `{}` on track `{}` without a transition",
                    prev.clip_id, next.clip_id, track.track_id
                )));
            };
            if overlap > trans.duration_ms {
                return Err(MediaError::Validation(format!(
                    "overlap {overlap}ms between `{}` and `{}` exceeds transition duration {}ms",
                    prev.clip_id, next.clip_id, trans.duration_ms
                )));
            }
            if overlap >= prev.duration_ms() || overlap >= next.duration_ms() {
                return Err(MediaError::Validation(format!(
                    "overlap {overlap}ms fully eclipses clip `{}` or `{}`",
                    prev.clip_id, next.clip_id
                )));
            }
        }
    }
    Ok(())
}

fn rational_time(ms: u64, fps: f64) -> Value {
    let value = (ms as f64 / 1000.0) * fps;
    json!({
        "OTIO_SCHEMA": OTIO_SCHEMA_RATIONAL_TIME,
        "value": value,
        "rate": fps,
    })
}

fn time_range(start_ms: u64, duration_ms: u64, fps: f64) -> Value {
    json!({
        "OTIO_SCHEMA": OTIO_SCHEMA_TIME_RANGE,
        "start_time": rational_time(start_ms, fps),
        "duration": rational_time(duration_ms, fps),
    })
}

/// Exports a validated [`MediaProject`] into lossless OpenTimelineIO (OTIO v1) JSON (`MED-008`).
///
/// # Errors
///
/// Returns [`MediaError`] if `project` fails validation.
pub fn export_otio_v1(project: &MediaProject) -> Result<Value, MediaError> {
    project.validate()?;
    let fps = project.fps;
    let mut seq_stacks = Vec::with_capacity(project.sequences.len());

    for seq in &project.sequences {
        let mut track_nodes = Vec::with_capacity(seq.tracks.len());
        for track in &seq.tracks {
            let mut ordered: Vec<&Clip> = track.clips.iter().collect();
            ordered.sort_by(|a, b| {
                a.start_ms
                    .cmp(&b.start_ms)
                    .then(a.end_ms.cmp(&b.end_ms))
                    .then(a.clip_id.cmp(&b.clip_id))
            });

            let mut children = Vec::new();
            let mut cursor_ms = 0_u64;
            for clip in ordered {
                if clip.start_ms > cursor_ms {
                    let gap_ms = clip.start_ms.saturating_sub(cursor_ms);
                    children.push(json!({
                        "OTIO_SCHEMA": OTIO_SCHEMA_GAP,
                        "name": format!("gap_{cursor_ms}_{}", clip.start_ms),
                        "source_range": time_range(0, gap_ms, fps),
                        "metadata": {},
                    }));
                }
                if let Some(ref tr) = clip.transition {
                    let overlap_ms = if clip.start_ms < cursor_ms {
                        cursor_ms.saturating_sub(clip.start_ms)
                    } else {
                        0
                    };
                    let in_ms = overlap_ms;
                    let out_ms = tr.duration_ms.saturating_sub(overlap_ms);
                    children.push(json!({
                        "OTIO_SCHEMA": OTIO_SCHEMA_TRANSITION,
                        "name": format!("tr_{}", clip.clip_id),
                        "transition_type": tr.kind.as_otio_type(),
                        "in_offset": rational_time(in_ms, fps),
                        "out_offset": rational_time(out_ms, fps),
                        "metadata": {
                            "gap": {
                                "duration_ms": tr.duration_ms,
                                "for_clip_id": clip.clip_id,
                            }
                        },
                    }));
                }
                let duration_ms = clip.duration_ms();
                let avail_dur_ms = clip.artifact_ref.duration_ms.unwrap_or(duration_ms);
                children.push(json!({
                    "OTIO_SCHEMA": OTIO_SCHEMA_CLIP,
                    "name": clip.clip_id,
                    "source_range": time_range(clip.source_in_ms, duration_ms, fps),
                    "media_reference": {
                        "OTIO_SCHEMA": OTIO_SCHEMA_EXTERNAL_REF,
                        "name": clip.artifact_ref.artifact_id,
                        "target_url": clip.artifact_ref.uri,
                        "available_range": time_range(0, avail_dur_ms, fps),
                        "metadata": {
                            "gap": {
                                "artifact_ref": clip.artifact_ref,
                            }
                        },
                    },
                    "metadata": {
                        "gap": {
                            "scene_id": clip.scene_id,
                            "start_ms": clip.start_ms,
                            "end_ms": clip.end_ms,
                            "source_in_ms": clip.source_in_ms,
                            "caption": clip.caption,
                            "metadata": clip.metadata,
                        }
                    },
                }));
                if clip.end_ms > cursor_ms {
                    cursor_ms = clip.end_ms;
                }
            }
            track_nodes.push(json!({
                "OTIO_SCHEMA": OTIO_SCHEMA_TRACK,
                "name": track.name,
                "kind": track.kind.as_otio_kind(),
                "children": children,
                "metadata": {
                    "gap": {
                        "track_id": track.track_id,
                    }
                },
            }));
        }

        seq_stacks.push(json!({
            "OTIO_SCHEMA": OTIO_SCHEMA_STACK,
            "name": seq.name,
            "children": track_nodes,
            "metadata": {
                "gap": {
                    "sequence_id": seq.sequence_id,
                    "scene_id": seq.scene_id,
                    "estimated_render_cost_micros": seq.estimated_render_cost_micros,
                }
            },
        }));
    }

    Ok(json!({
        "OTIO_SCHEMA": OTIO_SCHEMA_TIMELINE,
        "name": project.title,
        "tracks": {
            "OTIO_SCHEMA": OTIO_SCHEMA_STACK,
            "name": format!("{}_sequences", project.project_id),
            "children": seq_stacks,
            "metadata": {},
        },
        "metadata": {
            "gap": {
                "project_id": project.project_id,
                "tenant_id": project.tenant_id,
                "fps": project.fps,
                "width": project.width,
                "height": project.height,
                "storyboard": project.storyboard,
                "metadata": project.metadata,
            }
        },
    }))
}

fn require_schema(obj: &serde_json::Map<String, Value>, expected: &str) -> Result<(), MediaError> {
    match obj.get("OTIO_SCHEMA").and_then(Value::as_str) {
        Some(s) if s == expected => Ok(()),
        Some(other) => Err(MediaError::Validation(format!(
            "expected OTIO_SCHEMA `{expected}`, got `{other}`"
        ))),
        None => Err(MediaError::Validation(format!(
            "missing OTIO_SCHEMA `{expected}`"
        ))),
    }
}

fn parse_rational_time_ms(val: &Value, label: &str) -> Result<u64, MediaError> {
    let obj = val.as_object().ok_or_else(|| {
        MediaError::Validation(format!("`{label}` must be a RationalTime.1 object"))
    })?;
    require_schema(obj, OTIO_SCHEMA_RATIONAL_TIME)?;
    let value = obj
        .get("value")
        .and_then(Value::as_f64)
        .ok_or_else(|| MediaError::Validation(format!("`{label}.value` must be a number")))?;
    let rate = obj
        .get("rate")
        .and_then(Value::as_f64)
        .ok_or_else(|| MediaError::Validation(format!("`{label}.rate` must be a number")))?;
    if !value.is_finite() || !rate.is_finite() {
        return Err(MediaError::Validation(format!(
            "`{label}` contains non-finite RationalTime"
        )));
    }
    if value < 0.0 {
        return Err(MediaError::Validation(format!(
            "`{label}` has negative RationalTime value {value}"
        )));
    }
    if rate <= 0.0 {
        return Err(MediaError::Validation(format!(
            "`{label}` has non-positive RationalTime rate {rate}"
        )));
    }
    let ms = (value / rate) * 1000.0;
    if !ms.is_finite() || ms < 0.0 || ms > (u64::MAX as f64) {
        return Err(MediaError::Validation(format!(
            "`{label}` converts to out-of-range milliseconds"
        )));
    }
    Ok(ms.round() as u64)
}

fn parse_time_range_ms(
    val: &Value,
    label: &str,
    allow_zero_dur: bool,
) -> Result<(u64, u64), MediaError> {
    let obj = val
        .as_object()
        .ok_or_else(|| MediaError::Validation(format!("`{label}` must be a TimeRange.1 object")))?;
    require_schema(obj, OTIO_SCHEMA_TIME_RANGE)?;
    let start_ms = parse_rational_time_ms(
        obj.get("start_time")
            .ok_or_else(|| MediaError::Validation(format!("missing `{label}.start_time`")))?,
        &format!("{label}.start_time"),
    )?;
    let dur_ms = parse_rational_time_ms(
        obj.get("duration")
            .ok_or_else(|| MediaError::Validation(format!("missing `{label}.duration`")))?,
        &format!("{label}.duration"),
    )?;
    if !allow_zero_dur && dur_ms == 0 {
        return Err(MediaError::Validation(format!(
            "`{label}.duration` must be > 0 (inverted or zero-length range)"
        )));
    }
    Ok((start_ms, dur_ms))
}

/// Imports and strictly validates an OpenTimelineIO (OTIO v1) JSON document into a
/// [`MediaProject`] (`MED-001`, `MED-002`, `MED-008`, `INV-09`).
///
/// Rejects forbidden URI schemes (`data:`, `javascript:`, `about:`, `blob:`), userinfo, `..`,
/// negative or non-finite rational times, inverted/zero-length ranges, overlapping non-transition
/// clips, unknown OTIO schemas, and cross-tenant mismatches when `expected_tenant_id` is supplied.
///
/// # Errors
///
/// Returns [`MediaError`] on any validation, URI safety, or tenant isolation failure.
pub fn import_otio_v1(
    doc: &Value,
    expected_tenant_id: Option<&str>,
) -> Result<MediaProject, MediaError> {
    let root = doc
        .as_object()
        .ok_or_else(|| MediaError::Validation("OTIO document must be a JSON object".to_owned()))?;
    require_schema(root, OTIO_SCHEMA_TIMELINE)?;

    let title = root
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| MediaError::Validation("OTIO Timeline.1 missing string `name`".to_owned()))?
        .to_owned();

    let gap_meta = root
        .get("metadata")
        .and_then(|m| m.get("gap"))
        .and_then(Value::as_object)
        .ok_or_else(|| {
            MediaError::Validation("OTIO Timeline.1 missing `metadata.gap` object".to_owned())
        })?;

    let project_id = gap_meta
        .get("project_id")
        .and_then(Value::as_str)
        .ok_or_else(|| MediaError::Validation("missing `metadata.gap.project_id`".to_owned()))?
        .to_owned();
    let tenant_id = gap_meta
        .get("tenant_id")
        .and_then(Value::as_str)
        .ok_or_else(|| MediaError::Validation("missing `metadata.gap.tenant_id`".to_owned()))?
        .to_owned();
    if let Some(expected) = expected_tenant_id
        && tenant_id != expected
    {
        return Err(MediaError::Forbidden(
            "OTIO tenant_id does not match caller tenant (INV-09)".to_owned(),
        ));
    }

    let fps = gap_meta
        .get("fps")
        .and_then(Value::as_f64)
        .ok_or_else(|| MediaError::Validation("missing numeric `metadata.gap.fps`".to_owned()))?;
    let width = gap_meta
        .get("width")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MediaError::Validation("missing `metadata.gap.width`".to_owned()))?;
    let height = gap_meta
        .get("height")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MediaError::Validation("missing `metadata.gap.height`".to_owned()))?;

    let storyboard: Vec<StoryboardShot> = match gap_meta.get("storyboard") {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|err| MediaError::Validation(format!("invalid storyboard: {err}")))?,
        None => Vec::new(),
    };
    let metadata: BTreeMap<String, String> = match gap_meta.get("metadata") {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|err| MediaError::Validation(format!("invalid project metadata: {err}")))?,
        None => BTreeMap::new(),
    };

    let root_stack = root
        .get("tracks")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            MediaError::Validation("OTIO Timeline.1 missing `tracks` Stack.1".to_owned())
        })?;
    require_schema(root_stack, OTIO_SCHEMA_STACK)?;
    let seq_children = root_stack
        .get("children")
        .and_then(Value::as_array)
        .ok_or_else(|| MediaError::Validation("OTIO root Stack.1 missing `children`".to_owned()))?;

    let mut sequences = Vec::with_capacity(seq_children.len());
    for seq_val in seq_children {
        let seq_obj = seq_val
            .as_object()
            .ok_or_else(|| MediaError::Validation("sequence node must be an object".to_owned()))?;
        let seq_schema = seq_obj
            .get("OTIO_SCHEMA")
            .and_then(Value::as_str)
            .unwrap_or("");
        if seq_schema != OTIO_SCHEMA_STACK {
            return Err(MediaError::Validation(format!(
                "expected sequence node `Stack.1`, got `{seq_schema}`"
            )));
        }
        let seq_name = seq_obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let seq_meta = seq_obj
            .get("metadata")
            .and_then(|m| m.get("gap"))
            .and_then(Value::as_object);
        let sequence_id = seq_meta
            .and_then(|m| m.get("sequence_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MediaError::Validation("missing `sequence_id` in OTIO Stack.1".to_owned())
            })?
            .to_owned();
        let scene_id = seq_meta
            .and_then(|m| m.get("scene_id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let estimated_render_cost_micros = seq_meta
            .and_then(|m| m.get("estimated_render_cost_micros"))
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let track_children = seq_obj
            .get("children")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                MediaError::Validation("sequence Stack.1 missing `children`".to_owned())
            })?;
        if track_children.len() > MAX_TRACKS {
            return Err(MediaError::Validation(format!(
                "track count {} exceeds limit {MAX_TRACKS}",
                track_children.len()
            )));
        }

        let mut tracks = Vec::with_capacity(track_children.len());
        for track_val in track_children {
            let track_obj = track_val
                .as_object()
                .ok_or_else(|| MediaError::Validation("track node must be an object".to_owned()))?;
            require_schema(track_obj, OTIO_SCHEMA_TRACK)?;
            let track_name = track_obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let kind_str = track_obj
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| MediaError::Validation("OTIO Track.1 missing `kind`".to_owned()))?;
            let kind = TrackKind::from_otio_kind(kind_str)?;
            let track_id = track_obj
                .get("metadata")
                .and_then(|m| m.get("gap"))
                .and_then(|g| g.get("track_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MediaError::Validation("missing `track_id` in OTIO Track.1".to_owned())
                })?
                .to_owned();

            let items = track_obj
                .get("children")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    MediaError::Validation("OTIO Track.1 missing `children`".to_owned())
                })?;

            let mut clips = Vec::new();
            let mut cursor_ms = 0_u64;
            let mut pending_transition: Option<Transition> = None;

            for item in items {
                let item_obj = item.as_object().ok_or_else(|| {
                    MediaError::Validation("OTIO track child must be an object".to_owned())
                })?;
                let schema = item_obj
                    .get("OTIO_SCHEMA")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MediaError::Validation("OTIO track child missing OTIO_SCHEMA".to_owned())
                    })?;
                match schema {
                    OTIO_SCHEMA_GAP => {
                        let sr = item_obj.get("source_range").ok_or_else(|| {
                            MediaError::Validation("OTIO Gap.1 missing `source_range`".to_owned())
                        })?;
                        let (_s, dur_ms) = parse_time_range_ms(sr, "Gap.source_range", true)?;
                        cursor_ms = cursor_ms.checked_add(dur_ms).ok_or_else(|| {
                            MediaError::Validation("gap timeline offset overflow".to_owned())
                        })?;
                    }
                    OTIO_SCHEMA_TRANSITION => {
                        let tr_type = item_obj
                            .get("transition_type")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO Transition.1 missing `transition_type`".to_owned(),
                                )
                            })?;
                        let tr_kind = TransitionKind::from_otio_type(tr_type)?;
                        let in_ms = parse_rational_time_ms(
                            item_obj.get("in_offset").ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO Transition.1 missing `in_offset`".to_owned(),
                                )
                            })?,
                            "Transition.in_offset",
                        )?;
                        let out_ms = parse_rational_time_ms(
                            item_obj.get("out_offset").ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO Transition.1 missing `out_offset`".to_owned(),
                                )
                            })?,
                            "Transition.out_offset",
                        )?;
                        let total_dur = item_obj
                            .get("metadata")
                            .and_then(|m| m.get("gap"))
                            .and_then(|g| g.get("duration_ms"))
                            .and_then(Value::as_u64)
                            .unwrap_or_else(|| in_ms.saturating_add(out_ms));
                        if in_ms > cursor_ms {
                            return Err(MediaError::Validation(
                                "OTIO transition in_offset exceeds preceding track cursor"
                                    .to_owned(),
                            ));
                        }
                        cursor_ms = cursor_ms.saturating_sub(in_ms);
                        pending_transition = Some(Transition {
                            kind: tr_kind,
                            duration_ms: total_dur,
                        });
                    }
                    OTIO_SCHEMA_CLIP => {
                        let clip_id = item_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                MediaError::Validation("OTIO Clip.2 missing `name`".to_owned())
                            })?
                            .to_owned();
                        let sr = item_obj.get("source_range").ok_or_else(|| {
                            MediaError::Validation("OTIO Clip.2 missing `source_range`".to_owned())
                        })?;
                        let (sr_in_ms, sr_dur_ms) =
                            parse_time_range_ms(sr, "Clip.source_range", false)?;
                        let media_ref = item_obj
                            .get("media_reference")
                            .and_then(Value::as_object)
                            .ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO Clip.2 missing `media_reference`".to_owned(),
                                )
                            })?;
                        require_schema(media_ref, OTIO_SCHEMA_EXTERNAL_REF)?;
                        let target_url = media_ref
                            .get("target_url")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO ExternalReference.1 missing `target_url`".to_owned(),
                                )
                            })?;
                        // Reject forbidden inline base64 / data: / javascript: / userinfo / .. immediately.
                        validate_artifact_uri(target_url)?;
                        let ar_val = media_ref
                            .get("metadata")
                            .and_then(|m| m.get("gap"))
                            .and_then(|g| g.get("artifact_ref"))
                            .ok_or_else(|| {
                                MediaError::Validation(
                                    "OTIO ExternalReference.1 missing `metadata.gap.artifact_ref`"
                                        .to_owned(),
                                )
                            })?;
                        let artifact_ref: ArtifactRef = serde_json::from_value(ar_val.clone())
                            .map_err(|err| {
                                MediaError::Validation(format!(
                                    "invalid ArtifactRef in OTIO clip `{clip_id}`: {err}"
                                ))
                            })?;
                        artifact_ref.validate()?;
                        if artifact_ref.uri != target_url {
                            return Err(MediaError::Validation(format!(
                                "OTIO clip `{clip_id}` target_url does not match artifact_ref.uri"
                            )));
                        }

                        let clip_meta = item_obj
                            .get("metadata")
                            .and_then(|m| m.get("gap"))
                            .and_then(Value::as_object);
                        let start_ms = clip_meta
                            .and_then(|m| m.get("start_ms"))
                            .and_then(Value::as_u64)
                            .unwrap_or(cursor_ms);
                        let end_ms = clip_meta
                            .and_then(|m| m.get("end_ms"))
                            .and_then(Value::as_u64)
                            .unwrap_or_else(|| start_ms.saturating_add(sr_dur_ms));
                        let source_in_ms = clip_meta
                            .and_then(|m| m.get("source_in_ms"))
                            .and_then(Value::as_u64)
                            .unwrap_or(sr_in_ms);
                        if end_ms <= start_ms {
                            return Err(MediaError::Validation(format!(
                                "OTIO clip `{clip_id}` has inverted/zero range [{start_ms}, {end_ms})"
                            )));
                        }
                        let scene_id = clip_meta
                            .and_then(|m| m.get("scene_id"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let caption = clip_meta
                            .and_then(|m| m.get("caption"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let metadata: BTreeMap<String, String> =
                            match clip_meta.and_then(|m| m.get("metadata")) {
                                Some(v) => serde_json::from_value(v.clone()).map_err(|err| {
                                    MediaError::Validation(format!(
                                        "invalid clip metadata on `{clip_id}`: {err}"
                                    ))
                                })?,
                                None => BTreeMap::new(),
                            };

                        let transition = pending_transition.take();
                        clips.push(Clip {
                            clip_id,
                            scene_id,
                            start_ms,
                            end_ms,
                            source_in_ms,
                            artifact_ref,
                            transition,
                            caption,
                            metadata,
                        });
                        if end_ms > cursor_ms {
                            cursor_ms = end_ms;
                        }
                    }
                    other => {
                        return Err(MediaError::Validation(format!(
                            "unsupported OTIO track child schema `{other}`"
                        )));
                    }
                }
            }
            if pending_transition.is_some() {
                return Err(MediaError::Validation(format!(
                    "dangling trailing OTIO transition on track `{track_id}`"
                )));
            }
            tracks.push(Track {
                track_id,
                name: track_name,
                kind,
                clips,
            });
        }
        sequences.push(Sequence {
            sequence_id,
            name: seq_name,
            scene_id,
            tracks,
            estimated_render_cost_micros,
        });
    }

    let project = MediaProject {
        project_id,
        tenant_id,
        title,
        fps,
        width,
        height,
        storyboard,
        sequences,
        metadata,
    };
    project.validate()?;
    Ok(project)
}
