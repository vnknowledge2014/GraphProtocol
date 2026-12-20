//! Pure-Rust (`#![forbid(unsafe_code)]`) SafeTensors (`F32`/`F16`/`BF16`) + HuggingFace
//! `tokenizer.json` (WordPiece / Unigram) BERT/RoBERTa/XLM-R encoder for offline in-process
//! embeddings (`RTE-002`, `RTE-007`, `RTE-008`, `SEC-102`, `WP-M13-02`).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::traits::{BoxFuture, Embedder};
use serde_json::{Map, Value, json};

use crate::postprocess::{canonical_model_pin, postprocess_vector};
use crate::presets::{PresetPooling, ResolvedModelProfile};
use crate::{
    EmbeddingModel, MAX_MODEL_ARTIFACT_BYTES, MAX_TOKENIZER_FILE_BYTES, ModelManager, ct_eq_bytes,
    read_regular_file_bounded, sha256_hex,
};

/// Maximum permitted SafeTensors JSON header size (32 MiB).
const MAX_SAFETENSORS_HEADER_BYTES: usize = 32 * 1024 * 1024;
/// Maximum total decoded tensor bytes allowed in one archive (`2 GiB`).
const MAX_TOTAL_DECODED_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Maximum total decoded scalar elements allowed in one archive (`512M` elements).
const MAX_TOTAL_ELEMENTS: usize = 512 * 1024 * 1024;
/// Maximum character length fed to Unigram Viterbi DP per whitespace word.
const MAX_UNIGRAM_WORD_CHARS: usize = 512;
/// Maximum piece length considered in Unigram Viterbi DP inner loop.
const MAX_UNIGRAM_PIECE_CHARS: usize = 256;
/// Safety cap on discovered transformer encoder layers.
const MAX_ENCODER_LAYERS: usize = 64;
/// Default maximum sequence length in tokens.
pub const DEFAULT_MAX_SEQ_LEN: usize = 512;
/// Default LayerNorm numerical stability epsilon for BERT encoders.
pub const DEFAULT_LAYER_NORM_EPS: f32 = 1e-12;

/// Tensor storage dtype supported by [`SafeTensorsFile`] (`WP-M13-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafeTensorDtype {
    /// IEEE-754 single precision (`"F32"`, 4 bytes/scalar).
    F32,
    /// IEEE-754 half precision (`"F16"`, 2 bytes/scalar).
    F16,
    /// Brain floating-point 16 (`"BF16"`, 2 bytes/scalar).
    Bf16,
}

impl SafeTensorDtype {
    /// Parses a SafeTensors canonical dtype string.
    pub fn parse(raw: &str) -> GapResult<Self> {
        match raw {
            "F32" => Ok(Self::F32),
            "F16" => Ok(Self::F16),
            "BF16" => Ok(Self::Bf16),
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unsupported SafeTensors dtype `{other}` (expected F32, F16, or BF16)"),
            )),
        }
    }

    /// Canonical SafeTensors JSON dtype string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F32 => "F32",
            Self::F16 => "F16",
            Self::Bf16 => "BF16",
        }
    }

    /// Byte width per scalar value.
    #[must_use]
    pub const fn elem_bytes(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 | Self::Bf16 => 2,
        }
    }
}

/// Converts IEEE-754 binary16 bits (`u16`) to `f32`.
#[must_use]
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = (bits >> 10) & 0x1F;
    let mant = u32::from(bits & 0x03FF);

    let out_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            let mut m = mant;
            let mut e: i32 = -14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            let f32_exp = u32::try_from(e + 127).unwrap_or(0);
            sign | (f32_exp << 23) | (m << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (mant << 13)
    } else {
        let f32_exp = u32::from(exp) + (127 - 15);
        sign | (f32_exp << 23) | (mant << 13)
    };
    f32::from_bits(out_bits)
}

/// Converts `f32` to IEEE-754 binary16 bits (`u16`) using round-to-nearest-even.
#[must_use]
pub fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let mant = bits & 0x007F_FFFF;

    if exp == 255 {
        if mant == 0 {
            return sign | 0x7C00;
        }
        let nan_payload = ((mant >> 13) as u16) | 1;
        return sign | 0x7C00 | (nan_payload & 0x03FF);
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7C00;
    }
    if unbiased < -24 {
        return sign;
    }
    if unbiased < -14 {
        let full_mant = mant | 0x0080_0000;
        let shift = u32::try_from(-1 - unbiased).unwrap_or(24);
        let mant16 = (full_mant >> shift) as u16;
        let rem_mask = (1_u32 << shift) - 1;
        let rem = full_mant & rem_mask;
        let halfway = 1_u32 << (shift - 1);
        let round_up = rem > halfway || (rem == halfway && (mant16 & 1) == 1);
        return sign | mant16.saturating_add(u16::from(round_up));
    }

    let h_exp = u16::try_from(unbiased + 15).unwrap_or(0);
    let mant16 = (mant >> 13) as u16;
    let rem = mant & 0x1FFF;
    let round_up = rem > 0x1000 || (rem == 0x1000 && (mant16 & 1) == 1);
    let combined = (h_exp << 10) | mant16;
    sign | combined.saturating_add(u16::from(round_up))
}

/// Converts IEEE bfloat16 bits (`u16`) to `f32`.
#[must_use]
pub const fn bf16_bits_to_f32(bits: u16) -> f32 {
    f32::from_bits((bits as u32) << 16)
}

/// Converts `f32` to bfloat16 bits (`u16`) using round-to-nearest-even.
#[must_use]
pub const fn f32_to_bf16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    if (bits & 0x7FFF_FFFF) > 0x7F80_0000 {
        return ((bits >> 16) as u16) | 0x0040;
    }
    let lsb = (bits >> 16) & 1;
    let rounding_bias = 0x7FFF_u32.wrapping_add(lsb);
    (bits.wrapping_add(rounding_bias) >> 16) as u16
}

/// Decoded floating-point tensor loaded from a SafeTensors archive.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeTensorView {
    /// Original on-disk storage dtype.
    pub dtype: SafeTensorDtype,
    /// Tensor dimensions.
    pub shape: Vec<usize>,
    /// Row-major `f32` values validated finite on load.
    pub values: Vec<f32>,
}

/// Parsed SafeTensors binary archive with strict bounds, overflow, and finiteness validation.
#[derive(Debug, Clone, PartialEq)]
pub struct SafeTensorsFile {
    tensors: BTreeMap<String, SafeTensorView>,
}

impl SafeTensorsFile {
    /// Parses a SafeTensors binary buffer with strict bounds and overflow checks (`SEC-102`).
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        if bytes.len() < 8 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "invalid SafeTensors file: shorter than 8-byte header length",
            ));
        }
        let header_len_u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let header_len = usize::try_from(header_len_u64).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "SafeTensors header length overflow",
            )
        })?;
        if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "SafeTensors header length {header_len} out of bounds (1..={MAX_SAFETENSORS_HEADER_BYTES})"
                ),
            ));
        }
        let data_start = 8_usize.checked_add(header_len).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "SafeTensors header offset overflow",
            )
        })?;
        if data_start > bytes.len() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "SafeTensors header length exceeds total file size",
            ));
        }

        let header_slice = &bytes[8..data_start];
        let data_slice = &bytes[data_start..];
        let header_map: BTreeMap<String, Value> =
            serde_json::from_slice(header_slice).map_err(|err| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("malformed SafeTensors JSON header: {err}"),
                )
            })?;

        struct TensorSpec {
            name: String,
            dtype: SafeTensorDtype,
            shape: Vec<usize>,
            elem_count: usize,
            start: usize,
            end: usize,
        }
        let mut specs: Vec<TensorSpec> = Vec::with_capacity(header_map.len());
        let mut total_elements: usize = 0;
        let mut total_bytes: usize = 0;

        for (name, val) in header_map {
            if name == "__metadata__" {
                continue;
            }
            let Some(obj) = val.as_object() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors entry `{name}` must be a JSON object"),
                ));
            };
            let dtype_str = obj.get("dtype").and_then(Value::as_str).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` missing string `dtype`"),
                )
            })?;
            let dtype = SafeTensorDtype::parse(dtype_str)?;

            let shape_arr = obj.get("shape").and_then(Value::as_array).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` missing array `shape`"),
                )
            })?;
            let mut shape = Vec::with_capacity(shape_arr.len());
            let mut elem_count: usize = 1;
            for dim_val in shape_arr {
                let d_u64 = dim_val.as_u64().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` has non-integer shape dimension"),
                    )
                })?;
                let d = usize::try_from(d_u64).map_err(|_| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` shape dimension overflow"),
                    )
                })?;
                elem_count = elem_count.checked_mul(d).ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` element count overflow"),
                    )
                })?;
                shape.push(d);
            }

            let offsets_arr = obj
                .get("data_offsets")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` missing `data_offsets`"),
                    )
                })?;
            if offsets_arr.len() != 2 {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` `data_offsets` must have 2 elements"),
                ));
            }
            let start_u64 = offsets_arr[0].as_u64().ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` invalid start offset"),
                )
            })?;
            let end_u64 = offsets_arr[1].as_u64().ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` invalid end offset"),
                )
            })?;
            let start = usize::try_from(start_u64).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` start offset overflow"),
                )
            })?;
            let end = usize::try_from(end_u64).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` end offset overflow"),
                )
            })?;
            if start > end || end > data_slice.len() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "SafeTensors tensor `{name}` offsets [{start}, {end}] out of bounds (data len {})",
                        data_slice.len()
                    ),
                ));
            }

            let expected_bytes = elem_count.checked_mul(dtype.elem_bytes()).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("SafeTensors tensor `{name}` byte length overflow"),
                )
            })?;
            if (end - start) != expected_bytes {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "SafeTensors tensor `{name}` byte length mismatch: expected {expected_bytes}, got {}",
                        end - start
                    ),
                ));
            }
            total_elements = total_elements.checked_add(elem_count).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "SafeTensors total element count overflow",
                )
            })?;
            total_bytes = total_bytes.checked_add(expected_bytes).ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "SafeTensors total decoded byte count overflow",
                )
            })?;
            if total_elements > MAX_TOTAL_ELEMENTS || total_bytes > MAX_TOTAL_DECODED_BYTES {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "SafeTensors archive exceeds decoded element/byte limit",
                ));
            }

            specs.push(TensorSpec {
                name,
                dtype,
                shape,
                elem_count,
                start,
                end,
            });
        }

        // Enforce strictly disjoint tensor byte intervals before decoding any buffer.
        let mut intervals: Vec<(usize, usize, &str)> = specs
            .iter()
            .map(|s| (s.start, s.end, s.name.as_str()))
            .collect();
        intervals.sort_unstable_by_key(|&(start, end, _)| (start, end));
        for pair in intervals.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "SafeTensors overlapping tensor intervals: `{}` [{}, {}) and `{}` [{}, {})",
                        pair[0].2, pair[0].0, pair[0].1, pair[1].2, pair[1].0, pair[1].1
                    ),
                ));
            }
        }

        let mut tensors = BTreeMap::new();
        for spec in specs {
            let raw_bytes = &data_slice[spec.start..spec.end];
            let values = decode_tensor_values(raw_bytes, spec.dtype, spec.elem_count, &spec.name)?;
            tensors.insert(
                spec.name,
                SafeTensorView {
                    dtype: spec.dtype,
                    shape: spec.shape,
                    values,
                },
            );
        }

        Ok(Self { tensors })
    }

    /// Reads and parses a SafeTensors file from disk (symlink-rejected and bounded).
    pub fn from_path(path: &Path) -> GapResult<Self> {
        let bytes = read_regular_file_bounded(path, MAX_MODEL_ARTIFACT_BYTES)?;
        Self::from_bytes(&bytes)
    }

    /// Looks up a tensor by exact name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SafeTensorView> {
        self.tensors.get(name)
    }

    /// Returns an iterator over all tensor names.
    pub fn tensor_names(&self) -> impl Iterator<Item = &str> {
        self.tensors.keys().map(String::as_str)
    }
}

fn decode_tensor_values(
    raw: &[u8],
    dtype: SafeTensorDtype,
    elem_count: usize,
    name: &str,
) -> GapResult<Vec<f32>> {
    let mut values = Vec::with_capacity(elem_count);
    match dtype {
        SafeTensorDtype::F32 => {
            for &chunk in raw.as_chunks::<4>().0 {
                let v = f32::from_le_bytes(chunk);
                if !v.is_finite() {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` contains non-finite F32 value"),
                    ));
                }
                values.push(v);
            }
        }
        SafeTensorDtype::F16 => {
            for &chunk in raw.as_chunks::<2>().0 {
                let bits = u16::from_le_bytes(chunk);
                let v = f16_bits_to_f32(bits);
                if !v.is_finite() {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` contains non-finite F16 value"),
                    ));
                }
                values.push(v);
            }
        }
        SafeTensorDtype::Bf16 => {
            for &chunk in raw.as_chunks::<2>().0 {
                let bits = u16::from_le_bytes(chunk);
                let v = bf16_bits_to_f32(bits);
                if !v.is_finite() {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("SafeTensors tensor `{name}` contains non-finite BF16 value"),
                    ));
                }
                values.push(v);
            }
        }
    }
    Ok(values)
}

/// Serializes a map of `(name -> (shape, f32 values))` into a valid SafeTensors binary buffer
/// encoded in `dtype` (`F32`, `F16`, or `BF16`).
pub fn serialize_safetensors(
    tensors: &BTreeMap<String, (Vec<usize>, Vec<f32>)>,
    dtype: SafeTensorDtype,
) -> GapResult<Vec<u8>> {
    let mut header = Map::new();
    let mut data = Vec::new();

    for (name, (shape, values)) in tensors {
        let expected_elems = shape
            .iter()
            .try_fold(1_usize, |acc, &d| acc.checked_mul(d))
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("shape overflow serializing tensor `{name}`"),
                )
            })?;
        if expected_elems != values.len() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "tensor `{name}` value count {} != shape product {expected_elems}",
                    values.len()
                ),
            ));
        }

        let start = data.len();
        match dtype {
            SafeTensorDtype::F32 => {
                for &v in values {
                    data.extend_from_slice(&v.to_le_bytes());
                }
            }
            SafeTensorDtype::F16 => {
                for &v in values {
                    data.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
                }
            }
            SafeTensorDtype::Bf16 => {
                for &v in values {
                    data.extend_from_slice(&f32_to_bf16_bits(v).to_le_bytes());
                }
            }
        }
        let end = data.len();

        header.insert(
            name.clone(),
            json!({
                "dtype": dtype.as_str(),
                "shape": shape,
                "data_offsets": [start as u64, end as u64],
            }),
        );
    }

    let header_bytes = serde_json::to_vec(&Value::Object(header)).map_err(|err| {
        GapError::new(
            ErrorCode::Internal,
            format!("failed to serialize SafeTensors header: {err}"),
        )
    })?;
    let header_len = header_bytes.len() as u64;
    let mut out = Vec::with_capacity(8 + header_bytes.len() + data.len());
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&data);
    Ok(out)
}

#[derive(Debug, Clone)]
enum TokenizerModel {
    WordPiece {
        vocab: HashMap<String, u32>,
        continuing_prefix: String,
        max_input_chars_per_word: usize,
    },
    Unigram {
        pieces: HashMap<String, (u32, f64)>,
        max_piece_chars: usize,
    },
}

/// Pure-Rust HuggingFace `tokenizer.json` loader supporting WordPiece (BERT/BGE/MiniLM/Arctic)
/// and Unigram/SentencePiece (XLM-R/E5/BGE-M3) vocabularies (`RTE-007`).
#[derive(Debug, Clone)]
pub struct HfTokenizer {
    model: TokenizerModel,
    lowercase: bool,
    cls_id: Option<u32>,
    sep_id: Option<u32>,
    unk_id: u32,
    pad_id: u32,
}

impl HfTokenizer {
    /// Parses HuggingFace `tokenizer.json` bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> GapResult<Self> {
        let root: Value = serde_json::from_slice(bytes).map_err(|err| {
            GapError::new(
                ErrorCode::ValidationError,
                format!("malformed HuggingFace tokenizer.json: {err}"),
            )
        })?;
        let Some(root_obj) = root.as_object() else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "tokenizer.json root must be a JSON object",
            ));
        };

        let lowercase = detect_lowercase(root_obj.get("normalizer"));
        let mut special_tokens: HashMap<String, u32> = HashMap::new();
        if let Some(added) = root_obj.get("added_tokens").and_then(Value::as_array) {
            for item in added {
                if let (Some(content), Some(id)) = (
                    item.get("content").and_then(Value::as_str),
                    item.get("id").and_then(Value::as_u64),
                ) && let Ok(id_u32) = u32::try_from(id)
                {
                    special_tokens.insert(content.to_owned(), id_u32);
                }
            }
        }

        let model_obj = root_obj
            .get("model")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "tokenizer.json missing `model` object",
                )
            })?;
        let model_type = model_obj.get("type").and_then(Value::as_str);
        let vocab_val = model_obj.get("vocab").ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "tokenizer.json `model` missing `vocab`",
            )
        })?;

        let (model, unk_id, vocab_lookup): (TokenizerModel, u32, HashMap<String, u32>) =
            match (model_type, vocab_val) {
                (Some("Unigram"), Value::Array(arr)) | (None, Value::Array(arr)) => {
                    let mut pieces = HashMap::with_capacity(arr.len());
                    let mut lookup = HashMap::with_capacity(arr.len());
                    let mut max_piece_chars = 1_usize;
                    for (idx, entry) in arr.iter().enumerate() {
                        let Some(pair) = entry.as_array() else {
                            continue;
                        };
                        let Some(tok) = pair.first().and_then(Value::as_str) else {
                            continue;
                        };
                        let score = pair.get(1).and_then(Value::as_f64).unwrap_or(-10.0);
                        let id = u32::try_from(idx).map_err(|_| {
                            GapError::new(ErrorCode::ValidationError, "vocab ID exceeds u32")
                        })?;
                        max_piece_chars = max_piece_chars
                            .max(tok.chars().count())
                            .min(MAX_UNIGRAM_PIECE_CHARS);
                        pieces.insert(tok.to_owned(), (id, score));
                        lookup.insert(tok.to_owned(), id);
                    }
                    if pieces.is_empty() {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "Unigram tokenizer.json has empty vocab",
                        ));
                    }
                    let unk = model_obj
                        .get("unk_id")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .or_else(|| lookup.get("<unk>").copied())
                        .or_else(|| lookup.get("[UNK]").copied())
                        .unwrap_or(0);
                    (
                        TokenizerModel::Unigram {
                            pieces,
                            max_piece_chars,
                        },
                        unk,
                        lookup,
                    )
                }
                (_, Value::Object(map)) => {
                    let mut vocab = HashMap::with_capacity(map.len());
                    for (tok, id_val) in map {
                        let id_u64 = id_val.as_u64().ok_or_else(|| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                format!("WordPiece vocab entry `{tok}` has non-integer ID"),
                            )
                        })?;
                        let id = u32::try_from(id_u64).map_err(|_| {
                            GapError::new(ErrorCode::ValidationError, "vocab ID exceeds u32")
                        })?;
                        vocab.insert(tok.clone(), id);
                    }
                    if vocab.is_empty() {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "WordPiece tokenizer.json has empty vocab",
                        ));
                    }
                    let continuing_prefix = model_obj
                        .get("continuing_subword_prefix")
                        .and_then(Value::as_str)
                        .unwrap_or("##")
                        .to_owned();
                    let max_input_chars_per_word = model_obj
                        .get("max_input_chars_per_word")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(100)
                        .max(1);
                    let unk_tok = model_obj
                        .get("unk_token")
                        .and_then(Value::as_str)
                        .unwrap_or("[UNK]");
                    let unk = vocab
                        .get(unk_tok)
                        .copied()
                        .or_else(|| special_tokens.get(unk_tok).copied())
                        .or_else(|| vocab.get("[UNK]").copied())
                        .or_else(|| vocab.get("<unk>").copied())
                        .unwrap_or(0);
                    let lookup = vocab.clone();
                    (
                        TokenizerModel::WordPiece {
                            vocab,
                            continuing_prefix,
                            max_input_chars_per_word,
                        },
                        unk,
                        lookup,
                    )
                }
                (other, _) => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("unsupported tokenizer.json model type `{other:?}`"),
                    ));
                }
            };

        let find_special = |names: &[&str]| -> Option<u32> {
            for &name in names {
                if let Some(&id) = special_tokens.get(name) {
                    return Some(id);
                }
                if let Some(&id) = vocab_lookup.get(name) {
                    return Some(id);
                }
            }
            None
        };

        let cls_id = find_special(&["[CLS]", "<s>"]);
        let sep_id = find_special(&["[SEP]", "</s>"]);
        let pad_id = find_special(&["[PAD]", "<pad>"]).unwrap_or(0);

        Ok(Self {
            model,
            lowercase,
            cls_id,
            sep_id,
            unk_id,
            pad_id,
        })
    }

    /// Loads and parses a HuggingFace `tokenizer.json` file from disk (symlink-rejected and bounded).
    pub fn from_path(path: &Path) -> GapResult<Self> {
        let bytes = read_regular_file_bounded(path, MAX_TOKENIZER_FILE_BYTES)?;
        Self::from_json_bytes(&bytes)
    }

    /// Returns the padding token ID (`[PAD]` / `<pad>`).
    #[must_use]
    pub const fn pad_id(&self) -> u32 {
        self.pad_id
    }

    /// Encodes `text` into token IDs bounded to `max_len` (including `[CLS]`/`<s>` and `[SEP]`/`</s>`).
    #[must_use]
    pub fn encode(&self, text: &str, max_len: usize) -> Vec<u32> {
        let cap = max_len.max(1);
        let prepared = if self.lowercase {
            text.to_lowercase()
        } else {
            text.to_owned()
        };

        let mut ids = Vec::new();
        if let Some(cls) = self.cls_id {
            ids.push(cls);
        }
        let body_limit = if self.sep_id.is_some() {
            cap.saturating_sub(1)
        } else {
            cap
        };

        match &self.model {
            TokenizerModel::WordPiece {
                vocab,
                continuing_prefix,
                max_input_chars_per_word,
            } => {
                for word in basic_tokenize(&prepared) {
                    if ids.len() >= body_limit {
                        break;
                    }
                    for tok_id in wordpiece_encode_word(
                        &word,
                        vocab,
                        continuing_prefix,
                        *max_input_chars_per_word,
                        self.unk_id,
                    ) {
                        if ids.len() >= body_limit {
                            break;
                        }
                        ids.push(tok_id);
                    }
                }
            }
            TokenizerModel::Unigram {
                pieces,
                max_piece_chars,
            } => {
                for word in prepared.split_whitespace() {
                    if ids.len() >= body_limit {
                        break;
                    }
                    let prefixed = format!("\u{2581}{word}");
                    for tok_id in
                        unigram_viterbi_encode(&prefixed, pieces, *max_piece_chars, self.unk_id)
                    {
                        if ids.len() >= body_limit {
                            break;
                        }
                        ids.push(tok_id);
                    }
                }
            }
        }

        if let Some(sep) = self.sep_id
            && ids.len() < cap
        {
            ids.push(sep);
        }
        if ids.is_empty() {
            ids.push(self.unk_id);
        }
        ids
    }
}

fn detect_lowercase(normalizer: Option<&Value>) -> bool {
    let Some(norm) = normalizer else {
        return true;
    };
    if let Some(lc) = norm.get("lowercase").and_then(Value::as_bool) {
        return lc;
    }
    if norm.get("type").and_then(Value::as_str) == Some("Lowercase") {
        return true;
    }
    if let Some(seq) = norm.get("normalizers").and_then(Value::as_array) {
        return seq.iter().any(|child| detect_lowercase(Some(child)));
    }
    false
}

fn basic_tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else if ch.is_ascii_punctuation() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            tokens.push(ch.to_string());
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn wordpiece_encode_word(
    word: &str,
    vocab: &HashMap<String, u32>,
    continuing_prefix: &str,
    max_chars: usize,
    unk_id: u32,
) -> Vec<u32> {
    let chars: Vec<char> = word.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    if chars.len() > max_chars {
        return vec![unk_id];
    }

    let mut out = Vec::new();
    let mut start = 0_usize;
    let mut candidate = String::new();
    while start < chars.len() {
        let mut end = chars.len();
        let mut matched: Option<u32> = None;
        while start < end {
            candidate.clear();
            if start > 0 {
                candidate.push_str(continuing_prefix);
            }
            for &ch in &chars[start..end] {
                candidate.push(ch);
            }
            if let Some(&id) = vocab.get(&candidate) {
                matched = Some(id);
                break;
            }
            end -= 1;
        }
        if let Some(id) = matched {
            out.push(id);
            start = end;
        } else {
            return vec![unk_id];
        }
    }
    out
}

fn unigram_viterbi_encode(
    word: &str,
    pieces: &HashMap<String, (u32, f64)>,
    max_piece_chars: usize,
    unk_id: u32,
) -> Vec<u32> {
    let chars: Vec<char> = word.chars().collect();
    let n = chars.len();
    if n == 0 {
        return Vec::new();
    }
    if n > MAX_UNIGRAM_WORD_CHARS {
        return vec![unk_id];
    }
    let max_piece_chars = max_piece_chars.clamp(1, MAX_UNIGRAM_PIECE_CHARS);

    // DP arrays: best_score[i] is highest log-prob sum for chars[..i].
    let mut best_score = vec![f64::NEG_INFINITY; n + 1];
    let mut prev_pos = vec![0_usize; n + 1];
    let mut prev_tok = vec![unk_id; n + 1];
    best_score[0] = 0.0;

    let mut slice_buf = String::new();
    for i in 0..n {
        if !best_score[i].is_finite() {
            continue;
        }
        let mut matched_any = false;
        let limit = (i + max_piece_chars).min(n);
        for j in (i + 1)..=limit {
            slice_buf.clear();
            for &ch in &chars[i..j] {
                slice_buf.push(ch);
            }
            if let Some(&(id, score)) = pieces.get(&slice_buf) {
                matched_any = true;
                let cand = best_score[i] + score;
                if cand > best_score[j] {
                    best_score[j] = cand;
                    prev_pos[j] = i;
                    prev_tok[j] = id;
                }
            }
        }
        if !matched_any {
            let cand = best_score[i] - 100.0;
            if cand > best_score[i + 1] {
                best_score[i + 1] = cand;
                prev_pos[i + 1] = i;
                prev_tok[i + 1] = unk_id;
            }
        }
    }

    let mut out = Vec::new();
    let mut cur = n;
    while cur > 0 {
        out.push(prev_tok[cur]);
        let next = prev_pos[cur];
        if next >= cur {
            break;
        }
        cur = next;
    }
    out.reverse();
    out
}

/// Configuration for [`BertSafetensorsEmbedder`] (`RTE-007`, `RTE-008`).
#[derive(Debug, Clone, PartialEq)]
pub struct BertEmbedderConfig {
    /// Base model identifier (e.g. `"multilingual-e5-small"`).
    pub model_id: String,
    /// Query instruction prefix applied by `embed_query` / `embed_queries`.
    pub query_prefix: String,
    /// Passage instruction prefix applied by `embed_passage` / `embed`.
    pub passage_prefix: String,
    /// Token pooling strategy (`Mean`, `Cls`, or `LastToken`).
    pub pooling: PresetPooling,
    /// Optional Matryoshka output truncation (`<= hidden_size`).
    pub truncate_dim: Option<usize>,
    /// Whether output embeddings are L2-normalized (`true` default).
    pub normalize_l2: bool,
    /// Maximum encoded sequence length in tokens (clamped to `position_embeddings` length).
    pub max_seq_len: usize,
    /// Optional explicit attention head count (`None` infers cleanly from `hidden_size`).
    pub num_heads: Option<usize>,
    /// LayerNorm stability epsilon (default `1e-12`).
    pub layer_norm_eps: f32,
}

impl BertEmbedderConfig {
    /// Constructs a [`BertEmbedderConfig`] from a [`ResolvedModelProfile`].
    #[must_use]
    pub fn from_profile(profile: &ResolvedModelProfile) -> Self {
        Self {
            model_id: profile.model_id.clone(),
            query_prefix: profile.query_prefix.clone(),
            passage_prefix: profile.passage_prefix.clone(),
            pooling: profile.pooling,
            truncate_dim: profile.truncate_dimension,
            normalize_l2: profile.normalize_l2,
            max_seq_len: DEFAULT_MAX_SEQ_LEN,
            num_heads: None,
            layer_norm_eps: DEFAULT_LAYER_NORM_EPS,
        }
    }
}

#[derive(Debug, Clone)]
struct LinearLayer {
    out_dim: usize,
    in_dim: usize,
    weight: Vec<f32>, // [out_dim, in_dim]
    bias: Vec<f32>,   // [out_dim]
}

impl LinearLayer {
    fn project(&self, input: &[f32], out: &mut [f32]) {
        for (o, slot) in out.iter_mut().enumerate().take(self.out_dim) {
            let row = &self.weight[o * self.in_dim..(o + 1) * self.in_dim];
            let mut acc = self.bias[o];
            for (w, x) in row.iter().zip(input.iter()) {
                acc += w * x;
            }
            *slot = acc;
        }
    }
}

#[derive(Debug, Clone)]
struct LayerNormWeights {
    weight: Vec<f32>,
    bias: Vec<f32>,
    eps: f32,
}

impl LayerNormWeights {
    fn apply_in_place(&self, row: &mut [f32]) {
        let n = row.len() as f32;
        if n <= 0.0 {
            return;
        }
        let mean = row.iter().copied().sum::<f32>() / n;
        let var = row
            .iter()
            .map(|&x| {
                let d = x - mean;
                d * d
            })
            .sum::<f32>()
            / n;
        let inv_std = 1.0_f32 / (var + self.eps).sqrt();
        for ((x, &g), &b) in row.iter_mut().zip(self.weight.iter()).zip(self.bias.iter()) {
            *x = (*x - mean) * inv_std * g + b;
        }
    }
}

#[derive(Debug, Clone)]
struct EncoderLayerWeights {
    query: LinearLayer,
    key: LinearLayer,
    value: LinearLayer,
    attn_output: LinearLayer,
    attn_layer_norm: LayerNormWeights,
    ffn_intermediate: LinearLayer,
    ffn_output: LinearLayer,
    out_layer_norm: LayerNormWeights,
}

/// Pure-Rust SafeTensors BERT/RoBERTa/XLM-R embedding model (`#![forbid(unsafe_code)]`,
/// `RTE-002`, `RTE-007`, `RTE-008`, `SEC-102`).
#[derive(Debug, Clone)]
pub struct BertSafetensorsEmbedder {
    base_model_id: String,
    canonical_pin: String,
    weights_sha256: String,
    query_prefix: String,
    passage_prefix: String,
    pooling: PresetPooling,
    hidden_size: usize,
    effective_dim: usize,
    truncate_dim: Option<usize>,
    normalize_l2: bool,
    max_seq_len: usize,
    num_heads: usize,
    tokenizer: HfTokenizer,
    vocab_size: usize,
    max_positions: usize,
    word_embeddings: Vec<f32>,
    position_embeddings: Vec<f32>,
    token_type_embeddings: Option<Vec<f32>>,
    emb_layer_norm: LayerNormWeights,
    layers: Vec<EncoderLayerWeights>,
}

impl BertSafetensorsEmbedder {
    /// Loads a [`BertSafetensorsEmbedder`] from raw SafeTensors weight bytes and `tokenizer.json` bytes.
    pub fn from_bytes(
        weights_bytes: &[u8],
        tokenizer_json: &[u8],
        config: BertEmbedderConfig,
    ) -> GapResult<Self> {
        let trimmed_id = config.model_id.trim();
        if trimmed_id.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "BertEmbedderConfig.model_id must not be empty",
            ));
        }

        let weights_sha256 = sha256_hex(weights_bytes);
        let file = SafeTensorsFile::from_bytes(weights_bytes)?;
        let tokenizer = HfTokenizer::from_json_bytes(tokenizer_json)?;

        let word_emb = find_required_tensor(
            &file,
            &[
                "embeddings.word_embeddings.weight",
                "bert.embeddings.word_embeddings.weight",
                "roberta.embeddings.word_embeddings.weight",
                "model.embeddings.word_embeddings.weight",
            ],
        )?;
        if word_emb.shape.len() != 2 || word_emb.shape[0] == 0 || word_emb.shape[1] == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "word_embeddings.weight must be 2D [vocab, hidden], got {:?}",
                    word_emb.shape
                ),
            ));
        }
        let vocab_size = word_emb.shape[0];
        let hidden_size = word_emb.shape[1];

        let pos_emb = find_required_tensor(
            &file,
            &[
                "embeddings.position_embeddings.weight",
                "bert.embeddings.position_embeddings.weight",
                "roberta.embeddings.position_embeddings.weight",
                "model.embeddings.position_embeddings.weight",
            ],
        )?;
        if pos_emb.shape.len() != 2 || pos_emb.shape[0] == 0 || pos_emb.shape[1] != hidden_size {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "position_embeddings.weight shape mismatch: expected [>=1, {hidden_size}], got {:?}",
                    pos_emb.shape
                ),
            ));
        }
        let max_positions = pos_emb.shape[0];

        let token_type_embeddings = find_optional_tensor(
            &file,
            &[
                "embeddings.token_type_embeddings.weight",
                "bert.embeddings.token_type_embeddings.weight",
                "roberta.embeddings.token_type_embeddings.weight",
                "model.embeddings.token_type_embeddings.weight",
            ],
        )
        .map(|t| {
            if t.shape.len() != 2 || t.shape[0] == 0 || t.shape[1] != hidden_size {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "token_type_embeddings.weight shape mismatch: expected [>=1, {hidden_size}], got {:?}",
                        t.shape
                    ),
                ));
            }
            Ok(t.values[..hidden_size].to_vec())
        })
        .transpose()?;

        let eps = if config.layer_norm_eps.is_finite() && config.layer_norm_eps > 0.0 {
            config.layer_norm_eps
        } else {
            DEFAULT_LAYER_NORM_EPS
        };
        let emb_layer_norm = load_layer_norm(
            &file,
            &[
                "embeddings.LayerNorm",
                "bert.embeddings.LayerNorm",
                "roberta.embeddings.LayerNorm",
                "model.embeddings.LayerNorm",
            ],
            hidden_size,
            eps,
        )?;

        let num_heads = resolve_num_heads(hidden_size, config.num_heads)?;

        let mut layers = Vec::new();
        for idx in 0..MAX_ENCODER_LAYERS {
            let Some(layer) = try_load_encoder_layer(&file, idx, hidden_size, eps)? else {
                break;
            };
            layers.push(layer);
        }

        if let Some(t) = config.truncate_dim
            && (t == 0 || t > hidden_size)
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("truncate_dim ({t}) invalid for SafeTensors hidden_size ({hidden_size})"),
            ));
        }
        let effective_dim = config.truncate_dim.unwrap_or(hidden_size);
        let canonical_pin = canonical_model_pin(trimmed_id, effective_dim);
        let max_seq_len = config.max_seq_len.max(1).min(max_positions);

        Ok(Self {
            base_model_id: trimmed_id.to_owned(),
            canonical_pin,
            weights_sha256,
            query_prefix: config.query_prefix,
            passage_prefix: config.passage_prefix,
            pooling: config.pooling,
            hidden_size,
            effective_dim,
            truncate_dim: config.truncate_dim,
            normalize_l2: config.normalize_l2,
            max_seq_len,
            num_heads,
            tokenizer,
            vocab_size,
            max_positions,
            word_embeddings: word_emb.values.clone(),
            position_embeddings: pos_emb.values.clone(),
            token_type_embeddings,
            emb_layer_norm,
            layers,
        })
    }

    /// Reads SafeTensors weights and HuggingFace `tokenizer.json` from disk (symlink-rejected and bounded).
    pub fn from_paths(
        weights_path: &Path,
        tokenizer_path: &Path,
        config: BertEmbedderConfig,
    ) -> GapResult<Self> {
        let weights_bytes = read_regular_file_bounded(weights_path, MAX_MODEL_ARTIFACT_BYTES)?;
        let tokenizer_bytes = read_regular_file_bounded(tokenizer_path, MAX_TOKENIZER_FILE_BYTES)?;
        Self::from_bytes(&weights_bytes, &tokenizer_bytes, config)
    }

    /// Reads and verifies `artifact_id` bytes directly via [`ModelManager::read_verified_bytes`]
    /// (eliminating verify-then-read TOCTOU), checks `tokenizer_path` digest if supplied by the
    /// manifest, and constructs [`BertSafetensorsEmbedder`] (`SEC-102`).
    pub fn from_manager(
        manager: &ModelManager,
        artifact_id: &str,
        tokenizer_path: &Path,
        config: BertEmbedderConfig,
    ) -> GapResult<Self> {
        let (_verified_path, weights_bytes) = manager.read_verified_bytes(artifact_id)?;
        let tokenizer_bytes = read_regular_file_bounded(tokenizer_path, MAX_TOKENIZER_FILE_BYTES)?;
        if let Some(expected_tok_sha) = manager.manifest().tokenizer_sha256(artifact_id) {
            let actual_tok_sha = sha256_hex(&tokenizer_bytes);
            if !ct_eq_bytes(actual_tok_sha.as_bytes(), expected_tok_sha.as_bytes()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "tokenizer `{}` sha256 mismatch for model `{artifact_id}`",
                        tokenizer_path.display()
                    ),
                ));
            }
        }
        Self::from_bytes(&weights_bytes, &tokenizer_bytes, config)
    }

    /// Unpinned base model identifier (without `@<effective_dim>`).
    #[must_use]
    pub fn base_model_id(&self) -> &str {
        &self.base_model_id
    }

    /// Raw hidden dimension before optional Matryoshka truncation.
    #[must_use]
    pub const fn raw_dimension(&self) -> usize {
        self.hidden_size
    }

    /// Number of loaded transformer encoder layers.
    #[must_use]
    pub fn num_layers(&self) -> usize {
        self.layers.len()
    }

    /// Number of attention heads per layer.
    #[must_use]
    pub const fn num_heads(&self) -> usize {
        self.num_heads
    }

    /// Lowercase SHA-256 hex digest of the loaded SafeTensors artifact (`SEC-102`).
    #[must_use]
    pub fn weights_sha256(&self) -> &str {
        &self.weights_sha256
    }

    fn encode_single(&self, text: &str, prefix: &str) -> GapResult<Vec<f32>> {
        if text.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "cannot embed empty or whitespace-only text",
            ));
        }

        let prefixed = if prefix.is_empty() {
            text.to_owned()
        } else {
            format!("{prefix}{text}")
        };

        let token_ids = self.tokenizer.encode(&prefixed, self.max_seq_len);
        let seq_len = token_ids.len().min(self.max_positions);
        let h = self.hidden_size;

        // 1. Embedding lookup: word + position + token_type(0) -> LayerNorm.
        let mut hidden = vec![0.0_f32; seq_len * h];
        for (pos, &raw_id) in token_ids.iter().take(seq_len).enumerate() {
            let tid = (raw_id as usize).min(self.vocab_size.saturating_sub(1));
            let word_row = &self.word_embeddings[tid * h..(tid + 1) * h];
            let pos_row = &self.position_embeddings[pos * h..(pos + 1) * h];
            let out_row = &mut hidden[pos * h..(pos + 1) * h];

            for d in 0..h {
                let mut sum = word_row[d] + pos_row[d];
                if let Some(ref tt) = self.token_type_embeddings {
                    sum += tt[d];
                }
                out_row[d] = sum;
            }
            self.emb_layer_norm.apply_in_place(out_row);
        }

        // 2. Encoder stack: MultiHeadSelfAttention + residual + LayerNorm -> GELU MLP + residual + LayerNorm.
        for layer in &self.layers {
            hidden = self.forward_encoder_layer(layer, &hidden, seq_len);
        }

        // 3. Token pooling (`Cls`, `Mean`, `LastToken`).
        let pooled = match self.pooling {
            PresetPooling::Cls => hidden[..h].to_vec(),
            PresetPooling::LastToken => hidden[(seq_len - 1) * h..seq_len * h].to_vec(),
            PresetPooling::Mean => {
                let mut mean = vec![0.0_f32; h];
                let inv_len = 1.0_f32 / (seq_len as f32);
                for pos in 0..seq_len {
                    let row = &hidden[pos * h..(pos + 1) * h];
                    for (acc, &val) in mean.iter_mut().zip(row.iter()) {
                        *acc += val * inv_len;
                    }
                }
                mean
            }
        };

        // 4. Finite check + Matryoshka truncation + L2 normalization (`RTE-008`).
        postprocess_vector(
            pooled,
            Some(self.hidden_size),
            self.truncate_dim,
            self.normalize_l2,
        )
    }

    fn forward_encoder_layer(
        &self,
        layer: &EncoderLayerWeights,
        input: &[f32],
        seq_len: usize,
    ) -> Vec<f32> {
        let h = self.hidden_size;
        let head_dim = h / self.num_heads;
        let scale = 1.0_f32 / (head_dim as f32).sqrt();

        let mut q = vec![0.0_f32; seq_len * h];
        let mut k = vec![0.0_f32; seq_len * h];
        let mut v = vec![0.0_f32; seq_len * h];
        for pos in 0..seq_len {
            let x = &input[pos * h..(pos + 1) * h];
            layer.query.project(x, &mut q[pos * h..(pos + 1) * h]);
            layer.key.project(x, &mut k[pos * h..(pos + 1) * h]);
            layer.value.project(x, &mut v[pos * h..(pos + 1) * h]);
        }

        let mut context = vec![0.0_f32; seq_len * h];
        let mut scores = vec![0.0_f32; seq_len];

        for head in 0..self.num_heads {
            let head_off = head * head_dim;
            for i in 0..seq_len {
                let qi = &q[i * h + head_off..i * h + head_off + head_dim];
                let mut max_score = f32::NEG_INFINITY;
                for (j, score_slot) in scores.iter_mut().enumerate().take(seq_len) {
                    let kj = &k[j * h + head_off..j * h + head_off + head_dim];
                    let dot: f32 = qi.iter().zip(kj.iter()).map(|(a, b)| a * b).sum();
                    let s = dot * scale;
                    *score_slot = s;
                    if s > max_score {
                        max_score = s;
                    }
                }
                let mut exp_sum = 0.0_f32;
                for s in scores.iter_mut().take(seq_len) {
                    let e = (*s - max_score).exp();
                    *s = e;
                    exp_sum += e;
                }
                let inv_sum = if exp_sum > 0.0 {
                    1.0_f32 / exp_sum
                } else {
                    0.0
                };
                let out_slice = &mut context[i * h + head_off..i * h + head_off + head_dim];
                for (j, &prob_raw) in scores.iter().enumerate().take(seq_len) {
                    let weight = prob_raw * inv_sum;
                    let vj = &v[j * h + head_off..j * h + head_off + head_dim];
                    for (acc, &val) in out_slice.iter_mut().zip(vj.iter()) {
                        *acc += weight * val;
                    }
                }
            }
        }

        // Attention output projection + residual + LayerNorm.
        let mut attn_out = vec![0.0_f32; seq_len * h];
        for pos in 0..seq_len {
            let c_row = &context[pos * h..(pos + 1) * h];
            let x_row = &input[pos * h..(pos + 1) * h];
            let out_row = &mut attn_out[pos * h..(pos + 1) * h];
            layer.attn_output.project(c_row, out_row);
            for (o, &x) in out_row.iter_mut().zip(x_row.iter()) {
                *o += x;
            }
            layer.attn_layer_norm.apply_in_place(out_row);
        }

        // Feed-forward GELU MLP + residual + LayerNorm.
        let d_ff = layer.ffn_intermediate.out_dim;
        let mut inter = vec![0.0_f32; d_ff];
        let mut final_out = vec![0.0_f32; seq_len * h];
        for pos in 0..seq_len {
            let a_row = &attn_out[pos * h..(pos + 1) * h];
            layer.ffn_intermediate.project(a_row, &mut inter);
            for v in &mut inter {
                *v = gelu(*v);
            }
            let out_row = &mut final_out[pos * h..(pos + 1) * h];
            layer.ffn_output.project(&inter, out_row);
            for (o, &a) in out_row.iter_mut().zip(a_row.iter()) {
                *o += a;
            }
            layer.out_layer_norm.apply_in_place(out_row);
        }

        final_out
    }

    /// Batch encodes queries asynchronously using [`Self::query_prefix`].
    pub fn embed_queries_batch<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move { queries.iter().map(|q| self.embed_query(q)).collect() })
    }
}

impl EmbeddingModel for BertSafetensorsEmbedder {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn model_sha256(&self) -> &str {
        &self.weights_sha256
    }

    fn dimension(&self) -> usize {
        self.effective_dim
    }

    fn query_prefix(&self) -> &str {
        &self.query_prefix
    }

    fn embed_query(&self, query: &str) -> GapResult<Vec<f32>> {
        self.encode_single(query, &self.query_prefix)
    }

    fn embed_passage(&self, passage: &str) -> GapResult<Vec<f32>> {
        self.encode_single(passage, &self.passage_prefix)
    }
}

impl Embedder for BertSafetensorsEmbedder {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn dimension(&self) -> usize {
        self.effective_dim
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move { self.embed_passages(texts) })
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.embed_queries_batch(queries)
    }
}

fn gelu(x: f32) -> f32 {
    const SQRT_2_OVER_PI: f32 = 0.797_884_6;
    let cubic = 0.044_715_f32 * x * x * x;
    0.5_f32 * x * (1.0_f32 + (SQRT_2_OVER_PI * (x + cubic)).tanh())
}

fn resolve_num_heads(hidden_size: usize, requested: Option<usize>) -> GapResult<usize> {
    if let Some(h) = requested {
        if h == 0 || !hidden_size.is_multiple_of(h) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("num_heads ({h}) must divide hidden_size ({hidden_size})"),
            ));
        }
        return Ok(h);
    }
    if hidden_size >= 64 && hidden_size.is_multiple_of(64) {
        return Ok(hidden_size / 64);
    }
    for cand in [8_usize, 4, 2, 1] {
        if hidden_size.is_multiple_of(cand) {
            return Ok(cand);
        }
    }
    Ok(1)
}

fn find_optional_tensor<'a>(
    file: &'a SafeTensorsFile,
    candidates: &[&str],
) -> Option<&'a SafeTensorView> {
    for &name in candidates {
        if let Some(t) = file.get(name) {
            return Some(t);
        }
    }
    None
}

fn find_required_tensor<'a>(
    file: &'a SafeTensorsFile,
    candidates: &[&str],
) -> GapResult<&'a SafeTensorView> {
    find_optional_tensor(file, candidates).ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            format!(
                "missing required SafeTensors weight (tried: {})",
                candidates.join(", ")
            ),
        )
    })
}

fn load_layer_norm(
    file: &SafeTensorsFile,
    bases: &[&str],
    hidden_size: usize,
    eps: f32,
) -> GapResult<LayerNormWeights> {
    let mut weight_names = Vec::with_capacity(bases.len() * 2);
    let mut bias_names = Vec::with_capacity(bases.len() * 2);
    for base in bases {
        weight_names.push(format!("{base}.weight"));
        weight_names.push(format!("{base}.gamma"));
        bias_names.push(format!("{base}.bias"));
        bias_names.push(format!("{base}.beta"));
    }
    let w_refs: Vec<&str> = weight_names.iter().map(String::as_str).collect();
    let b_refs: Vec<&str> = bias_names.iter().map(String::as_str).collect();

    let w_view = find_required_tensor(file, &w_refs)?;
    if w_view.shape != [hidden_size] {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "LayerNorm weight shape mismatch: expected [{hidden_size}], got {:?}",
                w_view.shape
            ),
        ));
    }
    let bias = match find_optional_tensor(file, &b_refs) {
        Some(b_view) => {
            if b_view.shape != [hidden_size] {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "LayerNorm bias shape mismatch: expected [{hidden_size}], got {:?}",
                        b_view.shape
                    ),
                ));
            }
            b_view.values.clone()
        }
        None => vec![0.0_f32; hidden_size],
    };

    Ok(LayerNormWeights {
        weight: w_view.values.clone(),
        bias,
        eps,
    })
}

fn load_linear(
    file: &SafeTensorsFile,
    prefixes: &[String],
    expected_out: Option<usize>,
    expected_in: usize,
) -> GapResult<LinearLayer> {
    let w_names: Vec<String> = prefixes.iter().map(|p| format!("{p}.weight")).collect();
    let b_names: Vec<String> = prefixes.iter().map(|p| format!("{p}.bias")).collect();
    let w_refs: Vec<&str> = w_names.iter().map(String::as_str).collect();
    let b_refs: Vec<&str> = b_names.iter().map(String::as_str).collect();

    let w_view = find_required_tensor(file, &w_refs)?;
    if w_view.shape.len() != 2 || w_view.shape[1] != expected_in || w_view.shape[0] == 0 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "linear weight shape mismatch: expected [out, {expected_in}], got {:?}",
                w_view.shape
            ),
        ));
    }
    let out_dim = w_view.shape[0];
    if let Some(exp_out) = expected_out
        && out_dim != exp_out
    {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "linear weight out_dim mismatch: expected [{exp_out}, {expected_in}], got {:?}",
                w_view.shape
            ),
        ));
    }

    let bias = match find_optional_tensor(file, &b_refs) {
        Some(b_view) => {
            if b_view.shape != [out_dim] {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "linear bias shape mismatch: expected [{out_dim}], got {:?}",
                        b_view.shape
                    ),
                ));
            }
            b_view.values.clone()
        }
        None => vec![0.0_f32; out_dim],
    };

    Ok(LinearLayer {
        out_dim,
        in_dim: expected_in,
        weight: w_view.values.clone(),
        bias,
    })
}

fn layer_prefixes(idx: usize, suffix: &str) -> Vec<String> {
    vec![
        format!("encoder.layer.{idx}.{suffix}"),
        format!("bert.encoder.layer.{idx}.{suffix}"),
        format!("roberta.encoder.layer.{idx}.{suffix}"),
        format!("model.encoder.layer.{idx}.{suffix}"),
    ]
}

fn try_load_encoder_layer(
    file: &SafeTensorsFile,
    idx: usize,
    hidden_size: usize,
    eps: f32,
) -> GapResult<Option<EncoderLayerWeights>> {
    let q_prefixes = layer_prefixes(idx, "attention.self.query");
    let q_weight_names: Vec<String> = q_prefixes.iter().map(|p| format!("{p}.weight")).collect();
    let q_refs: Vec<&str> = q_weight_names.iter().map(String::as_str).collect();
    if find_optional_tensor(file, &q_refs).is_none() {
        return Ok(None);
    }

    let query = load_linear(file, &q_prefixes, Some(hidden_size), hidden_size)?;
    let key = load_linear(
        file,
        &layer_prefixes(idx, "attention.self.key"),
        Some(hidden_size),
        hidden_size,
    )?;
    let value = load_linear(
        file,
        &layer_prefixes(idx, "attention.self.value"),
        Some(hidden_size),
        hidden_size,
    )?;
    let attn_output = load_linear(
        file,
        &layer_prefixes(idx, "attention.output.dense"),
        Some(hidden_size),
        hidden_size,
    )?;

    let attn_ln_bases = layer_prefixes(idx, "attention.output.LayerNorm");
    let attn_ln_refs: Vec<&str> = attn_ln_bases.iter().map(String::as_str).collect();
    let attn_layer_norm = load_layer_norm(file, &attn_ln_refs, hidden_size, eps)?;

    let ffn_intermediate = load_linear(
        file,
        &layer_prefixes(idx, "intermediate.dense"),
        None,
        hidden_size,
    )?;
    let inter_dim = ffn_intermediate.out_dim;
    let ffn_output = load_linear(
        file,
        &layer_prefixes(idx, "output.dense"),
        Some(hidden_size),
        inter_dim,
    )?;

    let out_ln_bases = layer_prefixes(idx, "output.LayerNorm");
    let out_ln_refs: Vec<&str> = out_ln_bases.iter().map(String::as_str).collect();
    let out_layer_norm = load_layer_norm(file, &out_ln_refs, hidden_size, eps)?;

    Ok(Some(EncoderLayerWeights {
        query,
        key,
        value,
        attn_output,
        attn_layer_norm,
        ffn_intermediate,
        ffn_output,
        out_layer_norm,
    }))
}

/// Deterministic tiny synthetic BERT SafeTensors + HuggingFace `tokenizer.json` fixture for unit
/// and integration tests (`RTE-007`, `RTE-008`, `SEC-102`).
#[derive(Debug, Clone)]
pub struct SyntheticBertFixture {
    /// Serialized SafeTensors binary archive.
    pub weights_bytes: Vec<u8>,
    /// Serialized HuggingFace WordPiece `tokenizer.json`.
    pub tokenizer_json: Vec<u8>,
    /// Lowercase SHA-256 hex digest of `weights_bytes`.
    pub sha256: String,
    /// Raw hidden dimensionality of the encoder.
    pub hidden_size: usize,
    /// Number of transformer layers in the encoder.
    pub num_layers: usize,
    /// Number of attention heads per layer.
    pub num_heads: usize,
}

const SYNTHETIC_VOCAB: &[&str] = &[
    "[PAD]",
    "[UNK]",
    "[CLS]",
    "[SEP]",
    "query",
    "passage",
    ":",
    "invoice",
    "invoices",
    "customer",
    "billing",
    "payment",
    "refund",
    "shipping",
    "parcel",
    "order",
    "orders",
    "warehouse",
    "stock",
    "inventory",
    "kubernetes",
    "pod",
    "restart",
    "latency",
    "telemetry",
    "get",
    "list",
    "find",
    "search",
    "user",
    "account",
    "##s",
    "##ing",
    "##ed",
];

/// Builds a deterministic, well-conditioned tiny BERT SafeTensors archive and matching WordPiece
/// `tokenizer.json` for offline testing across `F32`, `F16`, and `BF16` dtypes (`RTE-007`, `SEC-102`).
pub fn build_synthetic_bert_safetensors(
    hidden_size: usize,
    num_layers: usize,
    num_heads: usize,
    dtype: SafeTensorDtype,
) -> GapResult<SyntheticBertFixture> {
    if hidden_size == 0 || num_heads == 0 || !hidden_size.is_multiple_of(num_heads) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "invalid synthetic BERT dims: hidden_size={hidden_size}, num_heads={num_heads}"
            ),
        ));
    }

    let vocab_size = SYNTHETIC_VOCAB.len();
    let max_positions = 64_usize;
    let inter_size = hidden_size * 2;

    // Build tokenizer.json
    let mut vocab_obj = Map::new();
    for (idx, &tok) in SYNTHETIC_VOCAB.iter().enumerate() {
        vocab_obj.insert(tok.to_owned(), json!(idx));
    }
    let tokenizer_value = json!({
        "version": "1.0",
        "added_tokens": [
            { "id": 0, "content": "[PAD]", "special": true },
            { "id": 1, "content": "[UNK]", "special": true },
            { "id": 2, "content": "[CLS]", "special": true },
            { "id": 3, "content": "[SEP]", "special": true }
        ],
        "normalizer": {
            "type": "BertNormalizer",
            "lowercase": true
        },
        "model": {
            "type": "WordPiece",
            "unk_token": "[UNK]",
            "continuing_subword_prefix": "##",
            "max_input_chars_per_word": 100,
            "vocab": vocab_obj
        }
    });
    let tokenizer_json = serde_json::to_vec(&tokenizer_value).map_err(|err| {
        GapError::new(
            ErrorCode::Internal,
            format!("failed to serialize synthetic tokenizer.json: {err}"),
        )
    })?;

    // Build deterministic orthogonal-ish token embeddings so distinct words yield distinct vectors.
    let mut tensors: BTreeMap<String, (Vec<usize>, Vec<f32>)> = BTreeMap::new();

    let mut word_emb = vec![0.0_f32; vocab_size * hidden_size];
    for tid in 0..vocab_size {
        for d in 0..hidden_size {
            let angle = ((tid + 1) as f32) * ((d + 1) as f32) * 0.37;
            word_emb[tid * hidden_size + d] = angle.sin() * 0.5 + ((tid % 5) as f32 - 2.0) * 0.05;
        }
    }
    tensors.insert(
        "embeddings.word_embeddings.weight".to_owned(),
        (vec![vocab_size, hidden_size], word_emb),
    );

    let mut pos_emb = vec![0.0_f32; max_positions * hidden_size];
    for pos in 0..max_positions {
        for d in 0..hidden_size {
            pos_emb[pos * hidden_size + d] = ((pos as f32) * 0.03 + (d as f32) * 0.01).cos() * 0.05;
        }
    }
    tensors.insert(
        "embeddings.position_embeddings.weight".to_owned(),
        (vec![max_positions, hidden_size], pos_emb),
    );
    tensors.insert(
        "embeddings.token_type_embeddings.weight".to_owned(),
        (vec![2, hidden_size], vec![0.0_f32; 2 * hidden_size]),
    );
    tensors.insert(
        "embeddings.LayerNorm.weight".to_owned(),
        (vec![hidden_size], vec![1.0_f32; hidden_size]),
    );
    tensors.insert(
        "embeddings.LayerNorm.bias".to_owned(),
        (vec![hidden_size], vec![0.0_f32; hidden_size]),
    );

    for layer_idx in 0..num_layers {
        let p = format!("encoder.layer.{layer_idx}");
        let mut eye_scaled = vec![0.0_f32; hidden_size * hidden_size];
        for i in 0..hidden_size {
            for j in 0..hidden_size {
                eye_scaled[i * hidden_size + j] = if i == j {
                    0.5
                } else {
                    (((i + j + layer_idx) as f32) * 0.13).sin() * 0.03
                };
            }
        }
        for sub in [
            "attention.self.query",
            "attention.self.key",
            "attention.self.value",
            "attention.output.dense",
        ] {
            tensors.insert(
                format!("{p}.{sub}.weight"),
                (vec![hidden_size, hidden_size], eye_scaled.clone()),
            );
            tensors.insert(
                format!("{p}.{sub}.bias"),
                (vec![hidden_size], vec![0.0_f32; hidden_size]),
            );
        }
        tensors.insert(
            format!("{p}.attention.output.LayerNorm.weight"),
            (vec![hidden_size], vec![1.0_f32; hidden_size]),
        );
        tensors.insert(
            format!("{p}.attention.output.LayerNorm.bias"),
            (vec![hidden_size], vec![0.0_f32; hidden_size]),
        );

        let mut ffn_up = vec![0.0_f32; inter_size * hidden_size];
        for r in 0..inter_size {
            for c in 0..hidden_size {
                ffn_up[r * hidden_size + c] = if r % hidden_size == c { 0.25 } else { 0.01 };
            }
        }
        let mut ffn_down = vec![0.0_f32; hidden_size * inter_size];
        for r in 0..hidden_size {
            for c in 0..inter_size {
                ffn_down[r * inter_size + c] = if c % hidden_size == r { 0.25 } else { 0.01 };
            }
        }
        tensors.insert(
            format!("{p}.intermediate.dense.weight"),
            (vec![inter_size, hidden_size], ffn_up),
        );
        tensors.insert(
            format!("{p}.intermediate.dense.bias"),
            (vec![inter_size], vec![0.0_f32; inter_size]),
        );
        tensors.insert(
            format!("{p}.output.dense.weight"),
            (vec![hidden_size, inter_size], ffn_down),
        );
        tensors.insert(
            format!("{p}.output.dense.bias"),
            (vec![hidden_size], vec![0.0_f32; hidden_size]),
        );
        tensors.insert(
            format!("{p}.output.LayerNorm.weight"),
            (vec![hidden_size], vec![1.0_f32; hidden_size]),
        );
        tensors.insert(
            format!("{p}.output.LayerNorm.bias"),
            (vec![hidden_size], vec![0.0_f32; hidden_size]),
        );
    }

    let weights_bytes = serialize_safetensors(&tensors, dtype)?;
    let sha256 = sha256_hex(&weights_bytes);

    Ok(SyntheticBertFixture {
        weights_bytes,
        tokenizer_json,
        sha256,
        hidden_size,
        num_layers,
        num_heads,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{ModelArtifactSpec, ModelManifest};
    use std::fs;

    // spec: RTE-007, RTE-008
    #[test]
    fn rte_007_safetensors_roundtrips_f32_f16_bf16_and_runs_bert_forward() {
        for dtype in [
            SafeTensorDtype::F32,
            SafeTensorDtype::F16,
            SafeTensorDtype::Bf16,
        ] {
            let fixture =
                build_synthetic_bert_safetensors(16, 1, 4, dtype).expect("synthetic bert");
            let cfg = BertEmbedderConfig {
                model_id: "synthetic-e5-tiny".to_owned(),
                query_prefix: "query: ".to_owned(),
                passage_prefix: "passage: ".to_owned(),
                pooling: PresetPooling::Mean,
                truncate_dim: Some(8),
                normalize_l2: true,
                max_seq_len: 32,
                num_heads: Some(4),
                layer_norm_eps: DEFAULT_LAYER_NORM_EPS,
            };
            let embedder = BertSafetensorsEmbedder::from_bytes(
                &fixture.weights_bytes,
                &fixture.tokenizer_json,
                cfg,
            )
            .expect("load bert");
            assert_eq!(EmbeddingModel::model_id(&embedder), "synthetic-e5-tiny@8");
            assert_eq!(EmbeddingModel::dimension(&embedder), 8);
            assert_eq!(embedder.raw_dimension(), 16);
            assert_eq!(embedder.weights_sha256(), fixture.sha256);

            let q = embedder.embed_query("get customer invoice").expect("query");
            let p = embedder
                .embed_passage("get customer invoice")
                .expect("passage");
            let other = embedder
                .embed_passage("kubernetes pod restart latency")
                .expect("other");

            assert_eq!(q.len(), 8);
            assert!(q.iter().all(|v| v.is_finite()));
            let norm_sq: f32 = q.iter().map(|v| v * v).sum();
            assert!((norm_sq - 1.0).abs() < 1e-4, "norm_sq={norm_sq}");
            // Asymmetric query vs passage prefix produces distinct vectors.
            assert_ne!(q, p);
            assert_ne!(p, other);
        }
    }

    // spec: RTE-007
    #[test]
    fn rte_007_unigram_tokenizer_encodes_sentencepiece_vocab() {
        let tok_json = json!({
            "version": "1.0",
            "added_tokens": [
                { "id": 0, "content": "<s>", "special": true },
                { "id": 1, "content": "<pad>", "special": true },
                { "id": 2, "content": "</s>", "special": true },
                { "id": 3, "content": "<unk>", "special": true }
            ],
            "model": {
                "type": "Unigram",
                "unk_id": 3,
                "vocab": [
                    ["<s>", 0.0],
                    ["<pad>", 0.0],
                    ["</s>", 0.0],
                    ["<unk>", 0.0],
                    ["\u{2581}invoice", -1.5],
                    ["\u{2581}get", -1.2],
                    ["s", -2.0]
                ]
            }
        });
        let tok = HfTokenizer::from_json_bytes(&serde_json::to_vec(&tok_json).expect("json"))
            .expect("unigram");
        let ids = tok.encode("get invoices", 16);
        assert_eq!(ids, vec![0, 5, 4, 6, 2]);
    }

    // spec: SEC-102
    #[test]
    fn sec_102_safetensors_parser_rejects_truncated_and_overflowing_headers() {
        assert!(SafeTensorsFile::from_bytes(&[1, 2, 3]).is_err());
        // Huge header length exceeding buffer.
        let mut bad = Vec::new();
        bad.extend_from_slice(&999_999_u64.to_le_bytes());
        bad.extend_from_slice(b"{}");
        assert!(SafeTensorsFile::from_bytes(&bad).is_err());

        // Out-of-bounds data_offsets.
        let hdr = br#"{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,800]}}"#;
        let mut oob = Vec::new();
        oob.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
        oob.extend_from_slice(hdr);
        oob.extend_from_slice(&[0_u8; 8]);
        assert!(SafeTensorsFile::from_bytes(&oob).is_err());
    }

    // spec: SEC-102
    #[test]
    fn sec_102_bert_from_manager_verifies_sha256_before_loading() {
        let fixture =
            build_synthetic_bert_safetensors(8, 1, 2, SafeTensorDtype::F32).expect("fixture");
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        dir.push(format!(
            "gap-models-bert-sec102-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        let weights_path = dir.join("tiny-bert.safetensors");
        let tok_path = dir.join("tokenizer.json");
        fs::write(&weights_path, &fixture.weights_bytes).expect("write weights");
        fs::write(&tok_path, &fixture.tokenizer_json).expect("write tok");

        let spec = ModelArtifactSpec {
            id: "tiny-bert".to_owned(),
            url: "https://example.invalid/tiny-bert.safetensors".to_owned(),
            sha256: fixture.sha256.clone(),
            size: fixture.weights_bytes.len() as u64,
            license: "Apache-2.0".to_owned(),
            source_commit: "abc123".to_owned(),
            training_data_note: "synthetic unit test fixture".to_owned(),
            dimension: Some(8),
            query_prefix: Some("query: ".to_owned()),
        };
        let manifest = ModelManifest::from_specs(vec![spec]).expect("manifest");
        let mgr = ModelManager::new(manifest, &dir, true);

        let cfg = BertEmbedderConfig {
            model_id: "tiny-bert".to_owned(),
            query_prefix: "query: ".to_owned(),
            passage_prefix: String::new(),
            pooling: PresetPooling::Cls,
            truncate_dim: None,
            normalize_l2: true,
            max_seq_len: 32,
            num_heads: Some(2),
            layer_norm_eps: DEFAULT_LAYER_NORM_EPS,
        };
        let ok_model =
            BertSafetensorsEmbedder::from_manager(&mgr, "tiny-bert", &tok_path, cfg.clone())
                .expect("verified load");
        assert_eq!(Embedder::dimension(&ok_model), 8);

        // Tamper 1 byte -> verify fails closed before loading weights.
        let mut tampered = fixture.weights_bytes.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        fs::write(&weights_path, &tampered).expect("tamper");
        let err = BertSafetensorsEmbedder::from_manager(&mgr, "tiny-bert", &tok_path, cfg)
            .expect_err("tampered artifact must fail closed");
        assert_eq!(err.code(), ErrorCode::ValidationError);

        let _ = fs::remove_dir_all(&dir);
    }
}
