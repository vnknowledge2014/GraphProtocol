//! Lock-free, lossless columnar table representation for Extension X-1 (`GQL-003`).
//!
//! `spec/02-gap-ql.md` §12 defines the optional `@format(as: COLUMNAR)` payload layout
//! `{"columns":[...],"rows":[...]}` and defers wire activation pending `WP-M7-05` GAP-Bench
//! evidence (`docs/decisions/x1-columnar.md`). This module provides the pure, lossless
//! encoder/decoder codec without activating any wire directive on `1.0-RC`.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use thiserror::Error;

/// Lossless columnar representation of a homogeneous JSON object list (`GQL-003`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnarTable {
    /// Deterministically sorted column names corresponding to each cell position in `rows`.
    pub columns: Vec<String>,
    /// Row values aligned positionally with `columns`.
    pub rows: Vec<Vec<Value>>,
}

/// Measured compact JSON byte comparison between row-oriented objects and [`ColumnarTable`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PayloadSavings {
    /// Serialized compact JSON byte length of the row-oriented object array.
    pub row_json_bytes: usize,
    /// Serialized compact JSON byte length of the equivalent [`ColumnarTable`].
    pub columnar_json_bytes: usize,
    /// Saturated reduction ratio `(row_json_bytes - columnar_json_bytes) / row_json_bytes`.
    pub reduction_ratio: f64,
}

/// Errors returned by columnar encoding, decoding, or serialization helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ColumnarError {
    /// An element in the input slice was not a JSON object.
    #[error("columnar encoding requires JSON object items (index {index} is non-object)")]
    NonObjectItem {
        /// Zero-based index of the invalid element.
        index: usize,
    },
    /// Input objects do not share an identical column key set (lossless encoding requires uniformity).
    #[error(
        "columnar encoding requires identical key sets across objects (mismatch at index {index} for column `{column}`)"
    )]
    HeterogeneousKeys {
        /// Zero-based index of the mismatched object.
        index: usize,
        /// Column name missing or extra at `index`.
        column: String,
    },
    /// A [`ColumnarTable`] declares duplicate column names.
    #[error("duplicate column name `{column}` in columnar table")]
    DuplicateColumn {
        /// Duplicated column identifier.
        column: String,
    },
    /// A row width does not match `columns.len()`.
    #[error("columnar row {index} width mismatch: expected {expected} cells, got {actual}")]
    RowWidthMismatch {
        /// Zero-based index of the malformed row.
        index: usize,
        /// Declared column count.
        expected: usize,
        /// Observed row length.
        actual: usize,
    },
    /// JSON serialization failed.
    #[error("failed to serialize JSON for columnar payload comparison: {message}")]
    Serialize {
        /// Underlying serializer message.
        message: String,
    },
}

impl ColumnarTable {
    /// Construct a validated [`ColumnarTable`] from pre-built column names and rows.
    ///
    /// # Errors
    /// Returns [`ColumnarError::DuplicateColumn`] if any column name repeats, or
    /// [`ColumnarError::RowWidthMismatch`] if any row length differs from `columns.len()`.
    pub fn from_parts(columns: Vec<String>, rows: Vec<Vec<Value>>) -> Result<Self, ColumnarError> {
        let mut seen = BTreeSet::new();
        for col in &columns {
            if !seen.insert(col.as_str()) {
                return Err(ColumnarError::DuplicateColumn {
                    column: col.clone(),
                });
            }
        }
        let expected = columns.len();
        for (index, row) in rows.iter().enumerate() {
            if row.len() != expected {
                return Err(ColumnarError::RowWidthMismatch {
                    index,
                    expected,
                    actual: row.len(),
                });
            }
        }
        Ok(Self { columns, rows })
    }

    /// Encode a homogeneous slice of JSON objects into a [`ColumnarTable`] with sorted columns.
    ///
    /// Returns an empty table for an empty input slice. Rejects non-object items and objects
    /// whose key set differs from element `0` so [`Self::to_objects`] is strictly lossless.
    ///
    /// # Errors
    /// Returns [`ColumnarError::NonObjectItem`] or [`ColumnarError::HeterogeneousKeys`].
    pub fn from_homogeneous_objects(items: &[Value]) -> Result<Self, ColumnarError> {
        let Some(first) = items.first() else {
            return Ok(Self::default());
        };
        let Some(first_map) = first.as_object() else {
            return Err(ColumnarError::NonObjectItem { index: 0 });
        };

        let mut columns: Vec<String> = first_map.keys().cloned().collect();
        columns.sort();

        let mut rows = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(ColumnarError::NonObjectItem { index });
            };
            if obj.len() != columns.len() {
                if let Some(missing) = columns.iter().find(|k| !obj.contains_key(*k)) {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: missing.clone(),
                    });
                }
                if let Some(extra) = obj.keys().find(|k| columns.binary_search(k).is_err()) {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: extra.clone(),
                    });
                }
            }
            let mut row = Vec::with_capacity(columns.len());
            for col in &columns {
                let Some(cell) = obj.get(col) else {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: col.clone(),
                    });
                };
                row.push(cell.clone());
            }
            rows.push(row);
        }

        Ok(Self { columns, rows })
    }

    /// Losslessly expand this [`ColumnarTable`] back into row-oriented JSON objects.
    ///
    /// # Errors
    /// Returns [`ColumnarError::DuplicateColumn`] or [`ColumnarError::RowWidthMismatch`] if the
    /// table violates structural invariants.
    pub fn to_objects(&self) -> Result<Vec<Value>, ColumnarError> {
        let mut seen = BTreeSet::new();
        for col in &self.columns {
            if !seen.insert(col.as_str()) {
                return Err(ColumnarError::DuplicateColumn {
                    column: col.clone(),
                });
            }
        }
        let expected = self.columns.len();
        let mut out = Vec::with_capacity(self.rows.len());
        for (index, row) in self.rows.iter().enumerate() {
            if row.len() != expected {
                return Err(ColumnarError::RowWidthMismatch {
                    index,
                    expected,
                    actual: row.len(),
                });
            }
            let mut obj = Map::with_capacity(expected);
            for (col, cell) in self.columns.iter().zip(row.iter()) {
                obj.insert(col.clone(), cell.clone());
            }
            out.push(Value::Object(obj));
        }
        Ok(out)
    }

    /// Compare compact JSON wire bytes between `objects` and their [`ColumnarTable`] encoding.
    ///
    /// # Errors
    /// Returns [`ColumnarError`] if `objects` is non-homogeneous or serialization fails.
    pub fn measure_compact_json_savings(
        objects: &[Value],
    ) -> Result<(Self, PayloadSavings), ColumnarError> {
        let table = Self::from_homogeneous_objects(objects)?;
        let row_bytes = serde_json::to_vec(objects)
            .map_err(|err| ColumnarError::Serialize {
                message: err.to_string(),
            })?
            .len();
        let columnar_bytes = serde_json::to_vec(&table)
            .map_err(|err| ColumnarError::Serialize {
                message: err.to_string(),
            })?
            .len();

        let ratio = if row_bytes == 0 || columnar_bytes >= row_bytes {
            0.0
        } else {
            (row_bytes - columnar_bytes) as f64 / row_bytes as f64
        };

        Ok((
            table,
            PayloadSavings {
                row_json_bytes: row_bytes,
                columnar_json_bytes: columnar_bytes,
                reduction_ratio: ratio,
            },
        ))
    }
}

/// Typed Structure-of-Arrays (SoA) column payload (`OPT-013`).
///
/// Null slots are tracked exclusively by the owning [`SoaColumn::validity`] bitmask; placeholder
/// values in null positions are never surfaced by decoders or filters.
#[derive(Clone, Debug, PartialEq)]
pub enum TypedColumn {
    /// Dense boolean column.
    Bool(Vec<bool>),
    /// Dense signed 64-bit integer column.
    Int64(Vec<i64>),
    /// Dense finite IEEE-754 64-bit float column.
    Float64(Vec<f64>),
    /// Dictionary-encoded UTF-8 string column (`codes[row]` indexes `dict`).
    DictString {
        /// Unique dictionary strings in deterministic first-seen order.
        dict: Vec<String>,
        /// Per-row index into `dict`.
        codes: Vec<u32>,
    },
    /// Lossless JSON fallback for heterogeneous, nested, unsigned->`i64::MAX`, or all-null columns.
    Json(Vec<Value>),
}

impl TypedColumn {
    /// Returns the number of logical slots in this column.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Bool(v) => v.len(),
            Self::Int64(v) => v.len(),
            Self::Float64(v) => v.len(),
            Self::DictString { codes, .. } => codes.len(),
            Self::Json(v) => v.len(),
        }
    }

    /// Returns `true` if this column contains zero rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::Bool(v) => v.capacity().saturating_mul(std::mem::size_of::<bool>()),
            Self::Int64(v) => v.capacity().saturating_mul(std::mem::size_of::<i64>()),
            Self::Float64(v) => v.capacity().saturating_mul(std::mem::size_of::<f64>()),
            Self::DictString { dict, codes } => dict
                .capacity()
                .saturating_mul(std::mem::size_of::<String>())
                .saturating_add(dict.iter().map(String::capacity).sum::<usize>())
                .saturating_add(codes.capacity().saturating_mul(std::mem::size_of::<u32>())),
            Self::Json(v) => v
                .capacity()
                .saturating_mul(std::mem::size_of::<Value>())
                .saturating_add(v.iter().map(estimate_json_value_heap_bytes).sum::<usize>()),
        }
    }
}

/// Named typed column paired with a packed 1-bit-per-row null validity bitmap (`OPT-013`).
#[derive(Clone, Debug, PartialEq)]
pub struct SoaColumn {
    /// Column name.
    pub name: String,
    /// Typed contiguous storage.
    pub data: TypedColumn,
    /// Packed validity bitmap (`bit i == 1` means non-null; `0` means `Value::Null`).
    pub validity: Vec<u64>,
}

impl SoaColumn {
    /// Returns `true` if row `row_idx` is non-null according to [`Self::validity`].
    #[must_use]
    pub fn is_valid(&self, row_idx: usize) -> bool {
        self.validity
            .get(row_idx / 64)
            .is_some_and(|&word| (word & (1_u64 << (row_idx % 64))) != 0)
    }

    /// Returns the number of null cells across `0..self.data.len()`.
    #[must_use]
    pub fn null_count(&self) -> usize {
        let len = self.data.len();
        let mut non_null = 0_usize;
        let full_words = len / 64;
        for &word in self.validity.iter().take(full_words) {
            non_null = non_null.saturating_add(word.count_ones() as usize);
        }
        let rem = len % 64;
        if rem > 0
            && let Some(&word) = self.validity.get(full_words)
        {
            let mask = (1_u64 << rem) - 1;
            non_null = non_null.saturating_add((word & mask).count_ones() as usize);
        }
        len.saturating_sub(non_null)
    }

    fn heap_bytes(&self) -> usize {
        self.name
            .capacity()
            .saturating_add(
                self.validity
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(self.data.heap_bytes())
    }
}

/// Typed Structure-of-Arrays (SoA) table preserving lossless JSON round-trips and wire
/// compatibility with [`ColumnarTable`] (`OPT-013`, `INV-18`, `ADR-024`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ColumnarSoaTable {
    /// Deterministically sorted columns.
    pub columns: Vec<SoaColumn>,
    /// Logical row count shared by every column.
    pub row_count: usize,
}

impl ColumnarSoaTable {
    /// Encodes a homogeneous slice of JSON objects into a typed [`ColumnarSoaTable`].
    ///
    /// Rejects non-object items or heterogeneous key sets with the same [`ColumnarError`] variants
    /// as [`ColumnarTable::from_homogeneous_objects`].
    ///
    /// # Errors
    ///
    /// Returns [`ColumnarError::NonObjectItem`] or [`ColumnarError::HeterogeneousKeys`].
    pub fn from_homogeneous_objects(items: &[Value]) -> Result<Self, ColumnarError> {
        let Some(first) = items.first() else {
            return Ok(Self::default());
        };
        let Some(first_map) = first.as_object() else {
            return Err(ColumnarError::NonObjectItem { index: 0 });
        };

        let mut col_names: Vec<String> = first_map.keys().cloned().collect();
        col_names.sort();

        // Validate homogeneity in a single pass before typed column extraction.
        let mut obj_refs = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(ColumnarError::NonObjectItem { index });
            };
            if obj.len() != col_names.len() {
                if let Some(missing) = col_names.iter().find(|k| !obj.contains_key(*k)) {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: missing.clone(),
                    });
                }
                if let Some(extra) = obj.keys().find(|k| col_names.binary_search(k).is_err()) {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: extra.clone(),
                    });
                }
            }
            for col in &col_names {
                if !obj.contains_key(col) {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index,
                        column: col.clone(),
                    });
                }
            }
            obj_refs.push(obj);
        }

        let row_count = obj_refs.len();
        let word_count = row_count.div_ceil(64);
        let mut columns = Vec::with_capacity(col_names.len());

        for col_name in col_names {
            let mut validity = vec![0_u64; word_count];
            let mut all_bool = true;
            let mut all_i64 = true;
            let mut all_f64 = true;
            let mut all_str = true;
            let mut non_null_seen = false;

            for (row_idx, obj) in obj_refs.iter().enumerate() {
                let Some(val) = obj.get(&col_name) else {
                    return Err(ColumnarError::HeterogeneousKeys {
                        index: row_idx,
                        column: col_name,
                    });
                };
                if val.is_null() {
                    continue;
                }
                non_null_seen = true;
                if let Some(word) = validity.get_mut(row_idx / 64) {
                    *word |= 1_u64 << (row_idx % 64);
                }
                match val {
                    Value::Bool(_) => {
                        all_i64 = false;
                        all_f64 = false;
                        all_str = false;
                    }
                    Value::Number(num) => {
                        all_bool = false;
                        all_str = false;
                        if !num.is_i64() {
                            all_i64 = false;
                        }
                        if !(num.is_f64() && num.as_f64().is_some_and(f64::is_finite)) {
                            all_f64 = false;
                        }
                    }
                    Value::String(_) => {
                        all_bool = false;
                        all_i64 = false;
                        all_f64 = false;
                    }
                    _ => {
                        all_bool = false;
                        all_i64 = false;
                        all_f64 = false;
                        all_str = false;
                    }
                }
            }

            let data = if !non_null_seen {
                TypedColumn::Json(vec![Value::Null; row_count])
            } else if all_bool {
                let mut vals = Vec::with_capacity(row_count);
                for obj in &obj_refs {
                    vals.push(obj.get(&col_name).and_then(Value::as_bool).unwrap_or(false));
                }
                TypedColumn::Bool(vals)
            } else if all_i64 {
                let mut vals = Vec::with_capacity(row_count);
                for obj in &obj_refs {
                    vals.push(obj.get(&col_name).and_then(Value::as_i64).unwrap_or(0));
                }
                TypedColumn::Int64(vals)
            } else if all_f64 {
                let mut vals = Vec::with_capacity(row_count);
                for obj in &obj_refs {
                    vals.push(obj.get(&col_name).and_then(Value::as_f64).unwrap_or(0.0));
                }
                TypedColumn::Float64(vals)
            } else if all_str {
                encode_dict_string_column(&obj_refs, &col_name, row_count)
            } else {
                let mut vals = Vec::with_capacity(row_count);
                for obj in &obj_refs {
                    vals.push(obj.get(&col_name).cloned().unwrap_or(Value::Null));
                }
                TypedColumn::Json(vals)
            };

            columns.push(SoaColumn {
                name: col_name,
                data,
                validity,
            });
        }

        Ok(Self { columns, row_count })
    }

    /// Converts this SoA table losslessly into the wire-compatible [`ColumnarTable`].
    ///
    /// # Errors
    ///
    /// Returns [`ColumnarError::DuplicateColumn`] or [`ColumnarError::RowWidthMismatch`] if the
    /// table violates structural invariants.
    pub fn to_columnar_table(&self) -> Result<ColumnarTable, ColumnarError> {
        self.validate_structure()?;
        let col_names: Vec<String> = self.columns.iter().map(|c| c.name.clone()).collect();
        let mut rows = Vec::with_capacity(self.row_count);
        for row_idx in 0..self.row_count {
            let mut row = Vec::with_capacity(self.columns.len());
            for col in &self.columns {
                row.push(materialize_cell(col, row_idx)?);
            }
            rows.push(row);
        }
        Ok(ColumnarTable {
            columns: col_names,
            rows,
        })
    }

    /// Expands this SoA table losslessly back into row-oriented JSON objects.
    ///
    /// # Errors
    ///
    /// Returns [`ColumnarError::DuplicateColumn`] or [`ColumnarError::RowWidthMismatch`] if the
    /// table violates structural invariants.
    pub fn to_objects(&self) -> Result<Vec<Value>, ColumnarError> {
        self.validate_structure()?;
        let mut out = Vec::with_capacity(self.row_count);
        for row_idx in 0..self.row_count {
            let mut obj = Map::with_capacity(self.columns.len());
            for col in &self.columns {
                obj.insert(col.name.clone(), materialize_cell(col, row_idx)?);
            }
            out.push(Value::Object(obj));
        }
        Ok(out)
    }

    /// Returns row indices where `col_name` is a non-null `i64` equal to `target`.
    ///
    /// Returns `None` if `col_name` does not exist or is not stored as [`TypedColumn::Int64`].
    #[must_use]
    pub fn filter_eq_i64(&self, col_name: &str, target: i64) -> Option<Vec<usize>> {
        let col = self.columns.iter().find(|c| c.name == col_name)?;
        let TypedColumn::Int64(values) = &col.data else {
            return None;
        };
        let mut matches = Vec::new();
        for (word_idx, &word) in col.validity.iter().enumerate() {
            if word == 0 {
                continue;
            }
            let base = word_idx.saturating_mul(64);
            let mut bits = word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let row_idx = base.saturating_add(tz);
                if row_idx < self.row_count && values.get(row_idx).copied() == Some(target) {
                    matches.push(row_idx);
                }
                bits &= bits - 1;
            }
        }
        Some(matches)
    }

    /// Returns row indices where `col_name` is a non-null dictionary-encoded string equal to
    /// `target`.
    ///
    /// Returns `None` if `col_name` does not exist or is not stored as [`TypedColumn::DictString`].
    #[must_use]
    pub fn filter_eq_str(&self, col_name: &str, target: &str) -> Option<Vec<usize>> {
        let col = self.columns.iter().find(|c| c.name == col_name)?;
        let TypedColumn::DictString { dict, codes } = &col.data else {
            return None;
        };
        let Some(target_pos) = dict.iter().position(|entry| entry == target) else {
            return Some(Vec::new());
        };
        let Ok(target_code) = u32::try_from(target_pos) else {
            return Some(Vec::new());
        };
        let mut matches = Vec::new();
        for (word_idx, &word) in col.validity.iter().enumerate() {
            if word == 0 {
                continue;
            }
            let base = word_idx.saturating_mul(64);
            let mut bits = word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let row_idx = base.saturating_add(tz);
                if row_idx < self.row_count && codes.get(row_idx).copied() == Some(target_code) {
                    matches.push(row_idx);
                }
                bits &= bits - 1;
            }
        }
        Some(matches)
    }

    /// Returns an accurate deep heap-memory estimate in bytes for this SoA table.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.columns
            .capacity()
            .saturating_mul(std::mem::size_of::<SoaColumn>())
            .saturating_add(
                self.columns
                    .iter()
                    .map(SoaColumn::heap_bytes)
                    .sum::<usize>(),
            )
    }

    fn validate_structure(&self) -> Result<(), ColumnarError> {
        let mut seen = BTreeSet::new();
        for col in &self.columns {
            if !seen.insert(col.name.as_str()) {
                return Err(ColumnarError::DuplicateColumn {
                    column: col.name.clone(),
                });
            }
            if col.data.len() != self.row_count {
                return Err(ColumnarError::RowWidthMismatch {
                    index: 0,
                    expected: self.row_count,
                    actual: col.data.len(),
                });
            }
        }
        Ok(())
    }
}

fn encode_dict_string_column(
    obj_refs: &[&Map<String, Value>],
    col_name: &str,
    row_count: usize,
) -> TypedColumn {
    let mut dict: Vec<String> = Vec::new();
    let mut index_map: HashMap<&str, u32> = HashMap::new();
    let mut codes = Vec::with_capacity(row_count);
    for obj in obj_refs {
        let Some(s) = obj.get(col_name).and_then(Value::as_str) else {
            codes.push(0);
            continue;
        };
        if let Some(&code) = index_map.get(s) {
            codes.push(code);
        } else {
            let Ok(code) = u32::try_from(dict.len()) else {
                // Exceeds u32 dictionary space: fall back losslessly to Json.
                let vals = obj_refs
                    .iter()
                    .map(|m| m.get(col_name).cloned().unwrap_or(Value::Null))
                    .collect();
                return TypedColumn::Json(vals);
            };
            dict.push(s.to_owned());
            index_map.insert(s, code);
            codes.push(code);
        }
    }
    TypedColumn::DictString { dict, codes }
}

fn materialize_cell(col: &SoaColumn, row_idx: usize) -> Result<Value, ColumnarError> {
    if !col.is_valid(row_idx) {
        return Ok(Value::Null);
    }
    match &col.data {
        TypedColumn::Bool(v) => {
            v.get(row_idx)
                .copied()
                .map(Value::Bool)
                .ok_or(ColumnarError::RowWidthMismatch {
                    index: row_idx,
                    expected: v.len(),
                    actual: row_idx.saturating_add(1),
                })
        }
        TypedColumn::Int64(v) => v
            .get(row_idx)
            .copied()
            .map(|n| Value::Number(Number::from(n)))
            .ok_or(ColumnarError::RowWidthMismatch {
                index: row_idx,
                expected: v.len(),
                actual: row_idx.saturating_add(1),
            }),
        TypedColumn::Float64(v) => {
            let f = v
                .get(row_idx)
                .copied()
                .ok_or(ColumnarError::RowWidthMismatch {
                    index: row_idx,
                    expected: v.len(),
                    actual: row_idx.saturating_add(1),
                })?;
            let num = Number::from_f64(f).ok_or_else(|| ColumnarError::Serialize {
                message: format!("non-finite float in column `{}` row {row_idx}", col.name),
            })?;
            Ok(Value::Number(num))
        }
        TypedColumn::DictString { dict, codes } => {
            let code = codes
                .get(row_idx)
                .copied()
                .ok_or(ColumnarError::RowWidthMismatch {
                    index: row_idx,
                    expected: codes.len(),
                    actual: row_idx.saturating_add(1),
                })?;
            let s = dict
                .get(code as usize)
                .ok_or(ColumnarError::RowWidthMismatch {
                    index: row_idx,
                    expected: dict.len(),
                    actual: (code as usize).saturating_add(1),
                })?;
            Ok(Value::String(s.clone()))
        }
        TypedColumn::Json(v) => v
            .get(row_idx)
            .cloned()
            .ok_or(ColumnarError::RowWidthMismatch {
                index: row_idx,
                expected: v.len(),
                actual: row_idx.saturating_add(1),
            }),
    }
}

fn estimate_json_value_heap_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(s) => s.capacity(),
        Value::Array(items) => items
            .capacity()
            .saturating_mul(std::mem::size_of::<Value>())
            .saturating_add(
                items
                    .iter()
                    .map(estimate_json_value_heap_bytes)
                    .sum::<usize>(),
            ),
        Value::Object(map) => {
            let entry_overhead = map.len().saturating_mul(
                std::mem::size_of::<String>()
                    .saturating_add(std::mem::size_of::<Value>())
                    .saturating_add(24),
            );
            entry_overhead.saturating_add(
                map.iter()
                    .map(|(k, v)| {
                        k.capacity()
                            .saturating_add(estimate_json_value_heap_bytes(v))
                    })
                    .sum::<usize>(),
            )
        }
    }
}

/// Recursively converts homogeneous JSON object lists under keys listed in `columnar_fields`
/// into lossless `{ "columns": [...], "rows": [[...], ...] }` objects (`GQL-073`, `ADR-039`).
///
/// Empty arrays encode as `{"columns":[],"rows":[]}`. Non-array fields and heterogeneous or
/// scalar-element arrays pass through deterministically without error so existing payloads are
/// never corrupted.
pub fn apply_columnar_to_json(
    data: &mut Option<Value>,
    columnar_fields: &BTreeSet<String>,
) -> usize {
    fn visit(value: &mut Value, columnar_fields: &BTreeSet<String>, encoded: &mut usize) {
        match value {
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    if columnar_fields.contains(key)
                        && let Value::Array(items) = val
                        && let Ok(table) = ColumnarTable::from_homogeneous_objects(items)
                        && let Ok(as_json) = serde_json::to_value(table)
                    {
                        *val = as_json;
                        *encoded = encoded.saturating_add(1);
                        continue;
                    }
                    visit(val, columnar_fields, encoded);
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    visit(item, columnar_fields, encoded);
                }
            }
            _ => {}
        }
    }

    let Some(root) = data.as_mut() else {
        return 0;
    };
    if columnar_fields.is_empty() {
        return 0;
    }
    let mut encoded = 0_usize;
    visit(root, columnar_fields, &mut encoded);
    encoded
}

/// Converts homogeneous JSON object lists ONLY at exact annotated GraphQL response-key paths
/// (`columnar_paths`, e.g. `["events"]` or `["order", "events"]`), leaving same-named fields at
/// other depths/paths untouched (`GQL-073`, `ADR-039`).
pub fn apply_columnar_to_json_paths(
    data: &mut Option<Value>,
    columnar_paths: &BTreeSet<Vec<String>>,
) -> usize {
    fn visit(
        value: &mut Value,
        columnar_paths: &BTreeSet<Vec<String>>,
        cur_path: &mut Vec<String>,
        encoded: &mut usize,
    ) {
        match value {
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    cur_path.push(key.clone());
                    if columnar_paths.contains(cur_path)
                        && let Value::Array(items) = val
                        && let Ok(table) = ColumnarTable::from_homogeneous_objects(items)
                        && let Ok(as_json) = serde_json::to_value(table)
                    {
                        *val = as_json;
                        *encoded = encoded.saturating_add(1);
                        cur_path.pop();
                        continue;
                    }
                    visit(val, columnar_paths, cur_path, encoded);
                    cur_path.pop();
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    visit(item, columnar_paths, cur_path, encoded);
                }
            }
            _ => {}
        }
    }

    let Some(root) = data.as_mut() else {
        return 0;
    };
    if columnar_paths.is_empty() {
        return 0;
    }
    let mut encoded = 0_usize;
    let mut cur_path = Vec::new();
    visit(root, columnar_paths, &mut cur_path, &mut encoded);
    encoded
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::{
        ColumnarError, ColumnarSoaTable, ColumnarTable, TypedColumn, estimate_json_value_heap_bytes,
    };

    // spec: GQL-003
    #[test]
    fn x1_columnar_round_trips_homogeneous_objects_losslessly() {
        let input = vec![
            json!({"id": "ord-1", "total": 10.5, "paid": true}),
            json!({"paid": false, "total": 42, "id": "ord-2"}),
            json!({"total": null, "id": "ord-3", "paid": false}),
        ];

        let table = ColumnarTable::from_homogeneous_objects(&input).unwrap();
        assert_eq!(table.columns, vec!["id", "paid", "total"]);
        assert_eq!(
            table.rows,
            vec![
                vec![json!("ord-1"), json!(true), json!(10.5)],
                vec![json!("ord-2"), json!(false), json!(42)],
                vec![json!("ord-3"), json!(false), json!(null)],
            ]
        );

        let wire = serde_json::to_value(&table).unwrap();
        assert_eq!(
            wire,
            json!({
                "columns": ["id", "paid", "total"],
                "rows": [
                    ["ord-1", true, 10.5],
                    ["ord-2", false, 42],
                    ["ord-3", false, null]
                ]
            })
        );

        let expanded = table.to_objects().unwrap();
        assert_eq!(expanded, input);
    }

    // spec: GQL-003
    #[test]
    fn x1_columnar_handles_empty_lists_and_rejects_heterogeneous_inputs() {
        let empty = ColumnarTable::from_homogeneous_objects(&[]).unwrap();
        assert!(empty.columns.is_empty());
        assert!(empty.rows.is_empty());
        assert!(empty.to_objects().unwrap().is_empty());

        let non_obj = ColumnarTable::from_homogeneous_objects(&[json!({"id": 1}), json!(2)]);
        assert_eq!(non_obj, Err(ColumnarError::NonObjectItem { index: 1 }));

        let mismatch = ColumnarTable::from_homogeneous_objects(&[
            json!({"id": 1, "sku": "A"}),
            json!({"id": 2, "status": "OPEN"}),
        ]);
        assert_eq!(
            mismatch,
            Err(ColumnarError::HeterogeneousKeys {
                index: 1,
                column: "sku".to_owned(),
            })
        );

        let dup = ColumnarTable::from_parts(
            vec!["id".to_owned(), "id".to_owned()],
            vec![vec![json!(1), json!(2)]],
        );
        assert_eq!(
            dup,
            Err(ColumnarError::DuplicateColumn {
                column: "id".to_owned(),
            })
        );

        let width_err = ColumnarTable::from_parts(
            vec!["id".to_owned(), "sku".to_owned()],
            vec![vec![json!(1)]],
        );
        assert_eq!(
            width_err,
            Err(ColumnarError::RowWidthMismatch {
                index: 0,
                expected: 2,
                actual: 1,
            })
        );
    }

    // spec: GQL-003
    #[test]
    fn x1_columnar_reduces_large_homogeneous_list_wire_bytes() {
        let large: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                json!({
                    "id": i,
                    "customer_account_id": format!("acct-{i:04}"),
                    "invoice_currency_code": "USD",
                    "settlement_status": "SETTLED",
                    "total_amount_cents": 1250 + i
                })
            })
            .collect();

        let (_table, savings) = ColumnarTable::measure_compact_json_savings(&large).unwrap();
        assert!(
            savings.columnar_json_bytes < savings.row_json_bytes,
            "expected columnar encoding to save wire bytes on 100-row homogeneous objects"
        );
        assert!(
            savings.reduction_ratio > 0.40,
            "expected > 40% payload compression on synthetic 5-column homogeneous array, got {:.3}",
            savings.reduction_ratio
        );
    }

    // spec: GQL-073
    #[test]
    fn gql_073_apply_columnar_to_json_transforms_only_annotated_homogeneous_fields() {
        let mut root = Some(json!({
            "events": [
                {"id": "e1", "tenant_id": "t1", "status": "ok"},
                {"id": "e2", "tenant_id": "t1", "status": "warn"}
            ],
            "other": [
                {"id": "x", "val": 1}
            ],
            "mixed": [
                {"id": "m1"},
                42
            ]
        }));
        let fields = std::collections::BTreeSet::from(["events".to_owned(), "mixed".to_owned()]);
        let encoded = super::apply_columnar_to_json(&mut root, &fields);
        assert_eq!(encoded, 1);
        let root_val = root.unwrap();
        assert_eq!(
            root_val["events"]["columns"],
            json!(["id", "status", "tenant_id"])
        );
        assert_eq!(
            root_val["events"]["rows"],
            json!([["e1", "ok", "t1"], ["e2", "warn", "t1"]])
        );
        // Non-annotated and non-homogeneous lists pass through untouched.
        assert!(root_val["other"].is_array());
        assert!(root_val["mixed"].is_array());
    }

    // spec: GQL-073
    #[test]
    fn gql_073_apply_columnar_to_json_paths_scopes_by_exact_response_path() {
        let mut root = Some(json!({
            "events": [
                {"id": "e1", "status": "ok"},
                {"id": "e2", "status": "warn"}
            ],
            "nested": {
                "events": [
                    {"id": "n1", "status": "nested"}
                ]
            }
        }));
        let paths = std::collections::BTreeSet::from([vec!["events".to_owned()]]);
        let encoded = super::apply_columnar_to_json_paths(&mut root, &paths);
        assert_eq!(encoded, 1);
        let root_val = root.unwrap();
        assert_eq!(root_val["events"]["columns"], json!(["id", "status"]));
        // Same-named field under an unannotated path remains a normal JSON array.
        assert!(root_val["nested"]["events"].is_array());
    }

    // spec: OPT-013
    #[test]
    fn opt_013_soa_round_trips_typed_columns_nulls_and_heterogeneous_json_fallback() {
        let input = vec![
            json!({
                "active": true,
                "amount": 100,
                "mixed": 10.5,
                "nested": {"k": "v1"},
                "ratio": 0.25,
                "status": "OPEN"
            }),
            json!({
                "active": null,
                "amount": null,
                "mixed": 42,
                "nested": null,
                "ratio": null,
                "status": null
            }),
            json!({
                "active": false,
                "amount": 0,
                "mixed": "freeform",
                "nested": {"k": "v2"},
                "ratio": 1.5,
                "status": ""
            }),
            json!({
                "active": true,
                "amount": -7,
                "mixed": null,
                "nested": {"k": "v3"},
                "ratio": -0.5,
                "status": "OPEN"
            }),
        ];

        let soa = ColumnarSoaTable::from_homogeneous_objects(&input).unwrap();
        assert_eq!(soa.row_count, 4);
        assert!(matches!(soa.columns[0].data, TypedColumn::Bool(_)));
        assert_eq!(soa.columns[0].null_count(), 1);
        assert!(matches!(soa.columns[1].data, TypedColumn::Int64(_)));
        assert_eq!(soa.columns[1].null_count(), 1);
        assert!(matches!(soa.columns[2].data, TypedColumn::Json(_)));
        assert!(matches!(soa.columns[3].data, TypedColumn::Json(_)));
        assert!(matches!(soa.columns[4].data, TypedColumn::Float64(_)));
        assert!(matches!(
            &soa.columns[5].data,
            TypedColumn::DictString { dict, codes } if dict == &vec!["OPEN", ""] && codes.len() == 4
        ));

        // Exact lossless round-trip both directly and via wire-compatible ColumnarTable.
        assert_eq!(soa.to_objects().unwrap(), input);
        let wire_tbl = soa.to_columnar_table().unwrap();
        let expected_wire = ColumnarTable::from_homogeneous_objects(&input).unwrap();
        assert_eq!(wire_tbl, expected_wire);
        assert_eq!(wire_tbl.to_objects().unwrap(), input);

        // Filters strictly respect validity bitmask even when target matches null placeholder (0 / "").
        assert_eq!(soa.filter_eq_i64("amount", 0), Some(vec![2]));
        assert_eq!(soa.filter_eq_i64("amount", -7), Some(vec![3]));
        assert_eq!(soa.filter_eq_i64("amount", 999), Some(vec![]));
        assert_eq!(soa.filter_eq_i64("status", 0), None);
        assert_eq!(soa.filter_eq_str("status", "OPEN"), Some(vec![0, 3]));
        assert_eq!(soa.filter_eq_str("status", ""), Some(vec![2]));
        assert_eq!(soa.filter_eq_str("status", "MISSING"), Some(vec![]));
        assert_eq!(soa.filter_eq_str("amount", "OPEN"), None);

        // Mixed int/float column falls back to Json to preserve 42 != 42.0 losslessly.
        let mixed_num = vec![json!({"v": 42}), json!({"v": 42.0})];
        let mixed_soa = ColumnarSoaTable::from_homogeneous_objects(&mixed_num).unwrap();
        assert!(matches!(mixed_soa.columns[0].data, TypedColumn::Json(_)));
        assert_eq!(mixed_soa.to_objects().unwrap(), mixed_num);

        // Empty list round-trips cleanly.
        let empty = ColumnarSoaTable::from_homogeneous_objects(&[]).unwrap();
        assert_eq!(empty.row_count, 0);
        assert!(empty.to_objects().unwrap().is_empty());
        assert!(empty.to_columnar_table().unwrap().rows.is_empty());
    }

    // spec: OPT-013
    #[test]
    fn opt_013_soa_dict_compression_reduces_ram_vs_row_json() {
        let rows: Vec<serde_json::Value> = (0..1_000)
            .map(|i| {
                json!({
                    "active": i % 2 == 0,
                    "amount_cents": (i as i64) * 100,
                    "currency_code": if i % 3 == 0 { "USD" } else { "EUR" },
                    "region_identifier": format!("region-datacenter-{}", i % 4),
                    "settlement_status": "SETTLED_CONFIRMED_FINAL",
                    "unit_price": 19.99
                })
            })
            .collect();

        let soa = ColumnarSoaTable::from_homogeneous_objects(&rows).unwrap();
        let row_heap_bytes: usize = rows
            .capacity()
            .saturating_mul(std::mem::size_of::<serde_json::Value>())
            .saturating_add(
                rows.iter()
                    .map(estimate_json_value_heap_bytes)
                    .sum::<usize>(),
            );
        let soa_bytes = soa.memory_bytes();

        assert!(
            soa_bytes * 4 < row_heap_bytes,
            "expected >4x RAM reduction for SoA vs row-oriented JSON: soa={soa_bytes} vs row={row_heap_bytes}"
        );
        assert_eq!(soa.to_objects().unwrap(), rows);
    }
}
