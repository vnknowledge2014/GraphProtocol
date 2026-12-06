//! Built-in embedding model preset registry and custom-model profile resolver (`RTE-007`, `RTE-008`,
//! `WP-M13-02`).

use gap_core::config::{EmbeddingPoolingKind, EmbeddingsConfig};
use gap_core::error::{ErrorCode, GapError, GapResult};
use serde::{Deserialize, Serialize};

use crate::BGE_QUERY_PREFIX;
use crate::postprocess::canonical_model_pin;

/// Pooling strategy applied over token hidden states in transformer embedding models (`RTE-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetPooling {
    /// Mean pooling across all non-padding token positions (E5, MiniLM, Nomic).
    Mean,
    /// First-token (`[CLS]` / `<s>`) pooling (BGE, Arctic, Mixedbread).
    Cls,
    /// Final non-padding token pooling (decoder-style models such as Qwen3-Embedding).
    LastToken,
}

impl PresetPooling {
    /// Lowercase canonical pooling name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mean => "mean",
            Self::Cls => "cls",
            Self::LastToken => "last_token",
        }
    }
}

/// Declarative metadata for a well-known local or cloud embedding model family (`RTE-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPreset {
    /// Canonical model identifier.
    pub id: &'static str,
    /// Lowercase aliases accepted during lookup (HuggingFace repo IDs, Ollama names, short names).
    pub aliases: &'static [&'static str],
    /// Default full output dimensionality before optional Matryoshka truncation.
    pub default_dimension: usize,
    /// Default prefix prepended to search queries (`embed_queries`), empty if none.
    pub query_prefix: &'static str,
    /// Default prefix prepended to indexed passages (`embed`), empty if none.
    pub passage_prefix: &'static str,
    /// Default token pooling mode for in-process transformer encoders.
    pub pooling: PresetPooling,
    /// Whether the provider/model natively supports a `dimensions` / `outputDimensionality` wire parameter.
    pub supports_native_dimensions: bool,
}

const QWEN3_QUERY_PREFIX: &str =
    "Instruct: Given a search query, retrieve relevant schema operations and passages\nQuery: ";

/// Built-in catalogue of 26 popular local and cloud embedding model presets (`RTE-007`).
pub const MODEL_PRESETS: &[ModelPreset] = &[
    ModelPreset {
        id: "bge-small-en-v1.5",
        aliases: &["baai/bge-small-en-v1.5", "bge-small-en"],
        default_dimension: 384,
        query_prefix: BGE_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "bge-base-en-v1.5",
        aliases: &["baai/bge-base-en-v1.5", "bge-base-en"],
        default_dimension: 768,
        query_prefix: BGE_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "bge-large-en-v1.5",
        aliases: &["baai/bge-large-en-v1.5", "bge-large-en"],
        default_dimension: 1024,
        query_prefix: BGE_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "bge-m3",
        aliases: &["baai/bge-m3", "bge-m3:latest"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "multilingual-e5-small",
        aliases: &["intfloat/multilingual-e5-small", "e5-small"],
        default_dimension: 384,
        query_prefix: "query: ",
        passage_prefix: "passage: ",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "multilingual-e5-base",
        aliases: &["intfloat/multilingual-e5-base", "e5-base"],
        default_dimension: 768,
        query_prefix: "query: ",
        passage_prefix: "passage: ",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "multilingual-e5-large",
        aliases: &[
            "intfloat/multilingual-e5-large",
            "multilingual-e5-large-instruct",
            "e5-large",
        ],
        default_dimension: 1024,
        query_prefix: "query: ",
        passage_prefix: "passage: ",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "nomic-embed-text-v1.5",
        aliases: &["nomic-ai/nomic-embed-text-v1.5", "nomic-embed-text"],
        default_dimension: 768,
        query_prefix: "search_query: ",
        passage_prefix: "search_document: ",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "mxbai-embed-large-v1",
        aliases: &["mixedbread-ai/mxbai-embed-large-v1", "mxbai-embed-large"],
        default_dimension: 1024,
        query_prefix: BGE_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "all-MiniLM-L6-v2",
        aliases: &[
            "sentence-transformers/all-minilm-l6-v2",
            "all-minilm-l6-v2",
            "all-minilm",
        ],
        default_dimension: 384,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "snowflake-arctic-embed-s",
        aliases: &[
            "snowflake/snowflake-arctic-embed-s",
            "snowflake-arctic-embed:s",
            "snowflake-arctic-embed",
        ],
        default_dimension: 384,
        query_prefix: BGE_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "snowflake-arctic-embed-m-v2.0",
        aliases: &[
            "snowflake/snowflake-arctic-embed-m-v2.0",
            "snowflake-arctic-embed2",
            "snowflake-arctic-embed-m",
        ],
        default_dimension: 768,
        query_prefix: "query: ",
        passage_prefix: "",
        pooling: PresetPooling::Cls,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "qwen3-embedding-0.6b",
        aliases: &[
            "qwen/qwen3-embedding-0.6b",
            "qwen3-embedding:0.6b",
            "qwen3-embedding",
        ],
        default_dimension: 1024,
        query_prefix: QWEN3_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::LastToken,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "qwen3-embedding-4b",
        aliases: &["qwen/qwen3-embedding-4b", "qwen3-embedding:4b"],
        default_dimension: 2560,
        query_prefix: QWEN3_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::LastToken,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "qwen3-embedding-8b",
        aliases: &["qwen/qwen3-embedding-8b", "qwen3-embedding:8b"],
        default_dimension: 4096,
        query_prefix: QWEN3_QUERY_PREFIX,
        passage_prefix: "",
        pooling: PresetPooling::LastToken,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "text-embedding-3-small",
        aliases: &["openai/text-embedding-3-small"],
        default_dimension: 1536,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "text-embedding-3-large",
        aliases: &["openai/text-embedding-3-large"],
        default_dimension: 3072,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "gemini-embedding-001",
        aliases: &["models/gemini-embedding-001", "google/gemini-embedding-001"],
        default_dimension: 3072,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "text-embedding-004",
        aliases: &["models/text-embedding-004", "google/text-embedding-004"],
        default_dimension: 768,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "embed-english-v3.0",
        aliases: &["cohere/embed-english-v3.0"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "embed-multilingual-v3.0",
        aliases: &["cohere/embed-multilingual-v3.0"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "embed-v4.0",
        aliases: &["cohere/embed-v4.0"],
        default_dimension: 1536,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "voyage-3",
        aliases: &["voyageai/voyage-3"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "voyage-3-lite",
        aliases: &["voyageai/voyage-3-lite"],
        default_dimension: 512,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: false,
    },
    ModelPreset {
        id: "voyage-code-3",
        aliases: &["voyageai/voyage-code-3"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
    ModelPreset {
        id: "jina-embeddings-v3",
        aliases: &["jinaai/jina-embeddings-v3"],
        default_dimension: 1024,
        query_prefix: "",
        passage_prefix: "",
        pooling: PresetPooling::Mean,
        supports_native_dimensions: true,
    },
];

/// Resolved runtime profile combining a matched [`ModelPreset`] (if any) with operator overrides
/// (`RTE-007`, `RTE-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModelProfile {
    /// Trimmed configured model identifier sent over the wire or pinned in snapshots.
    pub model_id: String,
    /// Canonical matched preset identifier, or `None` for arbitrary custom models.
    pub preset_id: Option<&'static str>,
    /// Full raw model output dimensionality prior to Matryoshka truncation.
    pub raw_dimension: usize,
    /// Effective stored/queried dimensionality (`truncate_dimension.unwrap_or(raw_dimension)`).
    pub effective_dimension: usize,
    /// Optional Matryoshka truncation target (`<= raw_dimension`).
    pub truncate_dimension: Option<usize>,
    /// Query prefix prepended during `embed_queries`.
    pub query_prefix: String,
    /// Passage prefix prepended during `embed`.
    pub passage_prefix: String,
    /// Token pooling strategy for in-process encoders.
    pub pooling: PresetPooling,
    /// Whether vectors are L2-normalized after optional truncation.
    pub normalize_l2: bool,
    /// Whether the model/provider supports native `dimensions` / `outputDimensionality` parameters.
    pub supports_native_dimensions: bool,
}

impl ResolvedModelProfile {
    /// Canonical `<model_id>@<effective_dimension>` pin for `ElementIndex.embedding_model_id`
    /// (`RTE-002`, `RTE-008`).
    #[must_use]
    pub fn canonical_pin(&self) -> String {
        canonical_model_pin(&self.model_id, self.effective_dimension)
    }

    /// Returns a copy with an explicit pooling strategy override.
    #[must_use]
    pub const fn with_pooling(mut self, pooling: PresetPooling) -> Self {
        self.pooling = pooling;
        self
    }

    /// Returns a copy overriding whether native wire `dimensions` parameters should be sent.
    #[must_use]
    pub const fn with_supports_native_dimensions(mut self, supported: bool) -> Self {
        self.supports_native_dimensions = supported;
        self
    }

    /// Optional native dimension reduction parameter to include in wire requests when supported.
    #[must_use]
    pub const fn native_dimensions_param(&self) -> Option<usize> {
        if self.supports_native_dimensions {
            self.truncate_dimension
        } else {
            None
        }
    }
}

fn find_exact_preset(candidate_lower: &str) -> Option<&'static ModelPreset> {
    MODEL_PRESETS.iter().find(|preset| {
        preset.id.eq_ignore_ascii_case(candidate_lower)
            || preset
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(candidate_lower))
    })
}

/// Looks up a built-in [`ModelPreset`] case-insensitively, stripping optional provider/org prefixes
/// (such as `"BAAI/"` or `"models/"`) and Ollama tags (such as `":latest"`).
///
/// Exact matches (including explicit size tags like `"qwen3-embedding:4b"`) always take precedence
/// over tag stripping.
#[must_use]
pub fn lookup_preset(model_id: &str) -> Option<&'static ModelPreset> {
    let trimmed = model_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. Direct match on full normalized string.
    if let Some(found) = find_exact_preset(&lower) {
        return Some(found);
    }

    // 2. Strip provider/organization prefix (e.g. `BAAI/bge-m3` -> `bge-m3`).
    let without_org = lower
        .rsplit_once('/')
        .map_or(lower.as_str(), |(_, tail)| tail);
    if without_org != lower
        && let Some(found) = find_exact_preset(without_org)
    {
        return Some(found);
    }

    // 3. Strip Ollama tag suffix (e.g. `bge-m3:latest` -> `bge-m3`, `nomic-embed-text:v1.5`).
    if let Some((base, _tag)) = lower.rsplit_once(':')
        && let Some(found) = find_exact_preset(base)
    {
        return Some(found);
    }

    // 4. Strip both provider prefix and tag suffix (e.g. `BAAI/bge-m3:latest` -> `bge-m3`).
    if let Some((base, _tag)) = without_org.rsplit_once(':')
        && let Some(found) = find_exact_preset(base)
    {
        return Some(found);
    }

    None
}

/// Resolves a [`ResolvedModelProfile`] from either a built-in [`ModelPreset`] or an arbitrary
/// custom model ID when `explicit_dim` is supplied (`RTE-007`, `RTE-008`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `model_id` is empty, if an unknown custom model omits
/// `explicit_dim`, if `explicit_dim` or `truncate_dim` is `0`, or if `truncate_dim > raw_dimension`.
pub fn resolve_model_profile(
    model_id: &str,
    explicit_dim: Option<usize>,
    truncate_dim: Option<usize>,
    query_prefix: Option<&str>,
    passage_prefix: Option<&str>,
    normalize_l2: bool,
) -> GapResult<ResolvedModelProfile> {
    let trimmed = model_id.trim();
    if trimmed.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding model identifier must not be empty",
        ));
    }

    let preset = lookup_preset(trimmed);
    let raw_dimension = match explicit_dim {
        Some(0) => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "explicit embedding `dimension` must be greater than 0",
            ));
        }
        Some(dim) => dim,
        None => match preset {
            Some(p) => p.default_dimension,
            None => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "unknown embedding model `{trimmed}`: specify explicit `dimension` in `[embeddings]`"
                    ),
                ));
            }
        },
    };

    if let Some(target_dim) = truncate_dim {
        if target_dim == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "embedding `truncate_dimensions` must be greater than 0",
            ));
        }
        if target_dim > raw_dimension {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "embedding `truncate_dimensions` ({target_dim}) exceeds raw dimension ({raw_dimension}) for `{trimmed}`"
                ),
            ));
        }
    }

    let effective_dimension = truncate_dim.unwrap_or(raw_dimension);
    let resolved_query_prefix = query_prefix.map_or_else(
        || preset.map_or_else(String::new, |p| p.query_prefix.to_owned()),
        str::to_owned,
    );
    let resolved_passage_prefix = passage_prefix.map_or_else(
        || preset.map_or_else(String::new, |p| p.passage_prefix.to_owned()),
        str::to_owned,
    );

    Ok(ResolvedModelProfile {
        model_id: trimmed.to_owned(),
        preset_id: preset.map(|p| p.id),
        raw_dimension,
        effective_dimension,
        truncate_dimension: truncate_dim,
        query_prefix: resolved_query_prefix,
        passage_prefix: resolved_passage_prefix,
        pooling: preset.map_or(PresetPooling::Mean, |p| p.pooling),
        normalize_l2,
        supports_native_dimensions: preset.is_some_and(|p| p.supports_native_dimensions),
    })
}

/// Resolves a [`ResolvedModelProfile`] directly from an [`EmbeddingsConfig`] section, applying
/// any explicit [`EmbeddingPoolingKind`] override (`RTE-007`, `RTE-008`).
pub fn resolve_profile_from_config(cfg: &EmbeddingsConfig) -> GapResult<ResolvedModelProfile> {
    let mut profile = resolve_model_profile(
        &cfg.model,
        cfg.dimension,
        cfg.truncate_dimensions,
        cfg.query_prefix.as_deref(),
        cfg.passage_prefix.as_deref(),
        cfg.normalize_l2,
    )?;
    match cfg.pooling {
        EmbeddingPoolingKind::ModelDefault => {}
        EmbeddingPoolingKind::Mean => profile.pooling = PresetPooling::Mean,
        EmbeddingPoolingKind::Cls => profile.pooling = PresetPooling::Cls,
        EmbeddingPoolingKind::LastToken => profile.pooling = PresetPooling::LastToken,
    }
    Ok(profile)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    // spec: RTE-007
    #[test]
    fn rte_007_preset_registry_covers_26_local_and_cloud_families() {
        assert!(MODEL_PRESETS.len() >= 26);

        // Case-insensitive, provider-prefix, and Ollama tag resolution.
        assert_eq!(
            lookup_preset("BAAI/bge-m3")
                .expect("bge-m3")
                .default_dimension,
            1024
        );
        assert_eq!(
            lookup_preset("bge-m3:latest").expect("bge-m3 latest").id,
            "bge-m3"
        );
        assert_eq!(
            lookup_preset("BAAI/bge-m3:q4_k_m").expect("org+tag").id,
            "bge-m3"
        );
        assert_eq!(
            lookup_preset("ALL-MINILM-L6-V2")
                .expect("minilm")
                .default_dimension,
            384
        );
        assert_eq!(
            lookup_preset("qwen3-embedding:4b")
                .expect("qwen3 4b")
                .default_dimension,
            2560
        );
        assert_eq!(
            lookup_preset("models/gemini-embedding-001")
                .expect("gemini")
                .default_dimension,
            3072
        );
        let e5 = lookup_preset("intfloat/multilingual-e5-small").expect("e5");
        assert_eq!(e5.query_prefix, "query: ");
        assert_eq!(e5.passage_prefix, "passage: ");
        assert_eq!(e5.pooling, PresetPooling::Mean);

        let nomic = lookup_preset("nomic-embed-text:latest").expect("nomic");
        assert_eq!(nomic.query_prefix, "search_query: ");
        assert_eq!(nomic.passage_prefix, "search_document: ");
        assert!(nomic.supports_native_dimensions);
    }

    // spec: RTE-007, RTE-008
    #[test]
    fn rte_007_resolve_model_profile_supports_presets_overrides_and_custom_models() {
        let preset_profile =
            resolve_model_profile("gemini-embedding-001", None, Some(768), None, None, true)
                .expect("gemini profile");
        assert_eq!(preset_profile.raw_dimension, 3072);
        assert_eq!(preset_profile.effective_dimension, 768);
        assert_eq!(preset_profile.native_dimensions_param(), Some(768));
        assert_eq!(preset_profile.canonical_pin(), "gemini-embedding-001@768");

        // Arbitrary custom model succeeds when explicit_dim is supplied.
        let custom = resolve_model_profile(
            "acme/custom-embed-v7",
            Some(640),
            Some(256),
            Some("Q: "),
            Some("P: "),
            true,
        )
        .expect("custom profile");
        assert_eq!(custom.preset_id, None);
        assert_eq!(custom.raw_dimension, 640);
        assert_eq!(custom.effective_dimension, 256);
        assert_eq!(custom.query_prefix, "Q: ");
        assert_eq!(custom.passage_prefix, "P: ");
        assert_eq!(custom.canonical_pin(), "acme/custom-embed-v7@256");

        // Unknown custom model without explicit_dim fails closed.
        let err = resolve_model_profile("acme/unknown-model", None, None, None, None, true)
            .expect_err("unknown without dim");
        assert_eq!(err.code(), ErrorCode::ValidationError);

        // truncate_dim > raw_dim fails closed.
        let trunc_err =
            resolve_model_profile("bge-small-en-v1.5", None, Some(512), None, None, true)
                .expect_err("truncate exceeds raw");
        assert_eq!(trunc_err.code(), ErrorCode::ValidationError);
    }
}
