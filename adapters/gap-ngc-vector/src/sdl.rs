//! GraphQL SDL generation, `OperationDescriptor`s, and deterministic `blake3` `spec_hash` (`VEC-003`, `VEC-004`, `VEC-006`).

use std::collections::HashMap;

use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_proto::ngc::v1::{OpKind, OperationDescriptor, PaginationKind, SideEffectHint};
use gap_sec::crypto::{blake3_hash, hex_encode};
use serde_json::{Map, Value, json};

use crate::config::VectorConfig;

/// Builds the un-namespaced branch-local GraphQL SDL for `gap-ngc-vector` (`VEC-004`, `VEC-006`, `GQL-004`).
///
/// Built-in types (`JSON`, `Provenance`, `@oneOf`, `@sideEffect`, `@cost`, `@compensate`) are
/// referenced from `gap-ql`'s shared built-in schema and never redefined here (`GQL-004`).
#[must_use]
pub fn build_vector_sdl(expose_search_by_text: bool) -> String {
    let search_by_text_field = if expose_search_by_text {
        "\n  searchByText(\n    space: String!\n    queryText: String!\n    topK: Int = 10\n    filter: MetadataFilter\n    minScore: Float\n    includePayload: Boolean = true\n    includeVector: Boolean = false\n  ): [VectorSearchHit!]! @sideEffect(level: NONE) @cost(weight: 10, listSize: 20)"
    } else {
        ""
    };

    format!(
        r#"enum DistanceMetric {{
  COSINE
  DOT
  EUCLIDEAN
}}

input MetadataEq {{
  field: String!
  value: JSON!
}}

input MetadataIn {{
  field: String!
  values: [JSON!]!
}}

input MetadataRange {{
  field: String!
  value: Float!
}}

input MetadataFilter @oneOf {{
  and: [MetadataFilter!]
  or: [MetadataFilter!]
  eq: MetadataEq
  ne: MetadataEq
  in: MetadataIn
  gt: MetadataRange
  gte: MetadataRange
  lt: MetadataRange
  lte: MetadataRange
}}

input VectorSearchInput {{
  space: String!
  vector: [Float!]!
  topK: Int = 10
  filter: MetadataFilter
  minScore: Float
  includePayload: Boolean = true
  includeVector: Boolean = false
}}

type VectorSearchHit {{
  id: ID!
  score: Float!
  payload: JSON
  vector: [Float!]
  provenance: Provenance!
}}

type VectorPoint {{
  id: ID!
  payload: JSON
  vector: [Float!]
  provenance: Provenance!
}}

input VectorPointInput {{
  id: ID!
  vector: [Float!]!
  payload: JSON
}}

input VectorUpsertInput {{
  space: String!
  points: [VectorPointInput!]!
}}

type UpsertResult {{
  upserted: Int!
  ids: [ID!]!
}}

type DeleteResult {{
  deleted: Int!
}}

type Query {{
  searchVectors(input: VectorSearchInput!): [VectorSearchHit!]!
    @sideEffect(level: NONE) @cost(weight: 5, listSize: 20)
  getPoints(
    space: String!
    ids: [ID!]!
    includePayload: Boolean = true
    includeVector: Boolean = false
  ): [VectorPoint!]!
    @sideEffect(level: NONE) @cost(weight: 2, listSize: 20){search_by_text_field}
}}

type Mutation {{
  upsertPoints(input: VectorUpsertInput!): UpsertResult!
    @sideEffect(level: REVERSIBLE, idempotent: true) @compensate(with: "deletePoints") @cost(weight: 5)
  deletePoints(space: String!, ids: [ID!], filter: MetadataFilter): DeleteResult!
    @sideEffect(level: IRREVERSIBLE) @cost(weight: 5)
}}
"#
    )
}

fn json_schema_object(properties: Map<String, Value>, required: Vec<&str>) -> Map<String, Value> {
    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        root.insert(
            "required".to_owned(),
            Value::Array(
                required
                    .into_iter()
                    .map(|s| Value::String(s.to_owned()))
                    .collect(),
            ),
        );
    }
    root.insert("additionalProperties".to_owned(), Value::Bool(false));
    root
}

fn filter_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": true
    })
}

fn provenance_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "source": { "type": "string" },
            "descHash": { "type": "string" },
            "embeddingOwner": { "type": ["string", "null"] }
        },
        "required": ["source"]
    })
}

fn backend_annotations(config: &VectorConfig) -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert(
        crate::VECTOR_BACKEND_CATEGORY.to_owned(),
        config.backend.as_str().to_owned(),
    );
    map
}

/// Builds the [`OperationDescriptor`] list matching [`build_vector_sdl`] 1:1 (`RUN-009`, `VEC-003`, `VEC-004`, `VEC-006`).
#[must_use]
pub fn build_operation_descriptors(config: &VectorConfig) -> Vec<OperationDescriptor> {
    let annotations = backend_annotations(config);

    let hit_output = json_schema_object(
        [
            ("id".to_owned(), json!({ "type": "string" })),
            ("score".to_owned(), json!({ "type": "number" })),
            ("payload".to_owned(), json!({ "type": ["object", "null"] })),
            (
                "vector".to_owned(),
                json!({ "type": ["array", "null"], "items": { "type": "number" } }),
            ),
            ("provenance".to_owned(), provenance_schema()),
        ]
        .into_iter()
        .collect(),
        vec!["id", "score", "provenance"],
    );

    let point_output = json_schema_object(
        [
            ("id".to_owned(), json!({ "type": "string" })),
            ("payload".to_owned(), json!({ "type": ["object", "null"] })),
            (
                "vector".to_owned(),
                json!({ "type": ["array", "null"], "items": { "type": "number" } }),
            ),
            ("provenance".to_owned(), provenance_schema()),
        ]
        .into_iter()
        .collect(),
        vec!["id", "provenance"],
    );

    let search_input = json_schema_object(
        [(
            "input".to_owned(),
            json!({
                "type": "object",
                "properties": {
                    "space": { "type": "string" },
                    "vector": { "type": "array", "items": { "type": "number" } },
                    "topK": { "type": "integer", "minimum": 1 },
                    "filter": filter_schema(),
                    "minScore": { "type": "number" },
                    "includePayload": { "type": "boolean" },
                    "includeVector": { "type": "boolean" }
                },
                "required": ["space", "vector"],
                "additionalProperties": false
            }),
        )]
        .into_iter()
        .collect(),
        vec!["input"],
    );

    let get_points_input = json_schema_object(
        [
            ("space".to_owned(), json!({ "type": "string" })),
            (
                "ids".to_owned(),
                json!({ "type": "array", "items": { "type": "string" } }),
            ),
            ("includePayload".to_owned(), json!({ "type": "boolean" })),
            ("includeVector".to_owned(), json!({ "type": "boolean" })),
        ]
        .into_iter()
        .collect(),
        vec!["space", "ids"],
    );

    let upsert_input = json_schema_object(
        [(
            "input".to_owned(),
            json!({
                "type": "object",
                "properties": {
                    "space": { "type": "string" },
                    "points": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "vector": { "type": "array", "items": { "type": "number" } },
                                "payload": { "type": "object" }
                            },
                            "required": ["id", "vector"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["space", "points"],
                "additionalProperties": false
            }),
        )]
        .into_iter()
        .collect(),
        vec!["input"],
    );

    let upsert_output = json_schema_object(
        [
            ("upserted".to_owned(), json!({ "type": "integer" })),
            (
                "ids".to_owned(),
                json!({ "type": "array", "items": { "type": "string" } }),
            ),
        ]
        .into_iter()
        .collect(),
        vec!["upserted", "ids"],
    );

    let delete_input = json_schema_object(
        [
            ("space".to_owned(), json!({ "type": "string" })),
            (
                "ids".to_owned(),
                json!({ "type": "array", "items": { "type": "string" } }),
            ),
            ("filter".to_owned(), filter_schema()),
        ]
        .into_iter()
        .collect(),
        vec!["space"],
    );

    let delete_output = json_schema_object(
        [("deleted".to_owned(), json!({ "type": "integer" }))]
            .into_iter()
            .collect(),
        vec!["deleted"],
    );

    let mut ops = vec![
        OperationDescriptor {
            name: "searchVectors".to_owned(),
            kind: OpKind::Query as i32,
            description: "Approximate nearest-neighbor vector search with mandatory pre-filtering"
                .to_owned(),
            input_schema: Some(json_map_to_prost_struct(&search_input)),
            output_schema: Some(json_map_to_prost_struct(&hit_output)),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 5,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: vec!["id".to_owned()],
            annotations: annotations.clone(),
        },
        OperationDescriptor {
            name: "getPoints".to_owned(),
            kind: OpKind::Query as i32,
            description: "Fetch vector points by identifier within an embedding space".to_owned(),
            input_schema: Some(json_map_to_prost_struct(&get_points_input)),
            output_schema: Some(json_map_to_prost_struct(&point_output)),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 2,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: vec!["id".to_owned()],
            annotations: annotations.clone(),
        },
    ];

    if config.expose_search_by_text {
        let text_input = json_schema_object(
            [
                ("space".to_owned(), json!({ "type": "string" })),
                ("queryText".to_owned(), json!({ "type": "string" })),
                (
                    "topK".to_owned(),
                    json!({ "type": "integer", "minimum": 1 }),
                ),
                ("filter".to_owned(), filter_schema()),
                ("minScore".to_owned(), json!({ "type": "number" })),
                ("includePayload".to_owned(), json!({ "type": "boolean" })),
                ("includeVector".to_owned(), json!({ "type": "boolean" })),
            ]
            .into_iter()
            .collect(),
            vec!["space", "queryText"],
        );
        ops.push(OperationDescriptor {
            name: "searchByText".to_owned(),
            kind: OpKind::Query as i32,
            description: "Vector search using upstream backend text embedding inference".to_owned(),
            input_schema: Some(json_map_to_prost_struct(&text_input)),
            output_schema: Some(json_map_to_prost_struct(&hit_output)),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 10,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: vec!["id".to_owned()],
            annotations: annotations.clone(),
        });
    }

    ops.push(OperationDescriptor {
        name: "upsertPoints".to_owned(),
        kind: OpKind::Mutation as i32,
        description: "Idempotent upsert of vector points into an embedding space".to_owned(),
        input_schema: Some(json_map_to_prost_struct(&upsert_input)),
        output_schema: Some(json_map_to_prost_struct(&upsert_output)),
        side_effect_hint: SideEffectHint::SeReversible as i32,
        idempotent_hint: true,
        supports_dry_run: true,
        compensation_operation: "deletePoints".to_owned(),
        examples: Vec::new(),
        cost_weight: 5,
        pagination: PaginationKind::PaginationNone as i32,
        key_fields: vec!["id".to_owned()],
        annotations: annotations.clone(),
    });

    ops.push(OperationDescriptor {
        name: "deletePoints".to_owned(),
        kind: OpKind::Mutation as i32,
        description: "Delete vector points by ID or metadata filter from an embedding space"
            .to_owned(),
        input_schema: Some(json_map_to_prost_struct(&delete_input)),
        output_schema: Some(json_map_to_prost_struct(&delete_output)),
        side_effect_hint: SideEffectHint::SeIrreversible as i32,
        idempotent_hint: false,
        supports_dry_run: true,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 5,
        pagination: PaginationKind::PaginationNone as i32,
        key_fields: Vec::new(),
        annotations,
    });

    ops
}

/// Computes a deterministic 64-hex `blake3` `spec_hash` over `config`, `schema_sdl`, and registered spaces (`NGC-010`).
#[must_use]
pub fn compute_spec_hash(config: &VectorConfig, schema_sdl: &str) -> String {
    let mut parts = vec![
        config.connector_id.clone(),
        config.connector_version.clone(),
        config.backend.as_str().to_owned(),
        config.max_in_flight.to_string(),
        config.max_page_size.to_string(),
        config.max_batch_size.to_string(),
        config.max_response_bytes.to_string(),
        config.expose_search_by_text.to_string(),
        schema_sdl.to_owned(),
    ];
    for space in config.spaces.values() {
        parts.push(space.name.clone());
        parts.push(space.collection.clone());
        parts.push(space.dimension.to_string());
        parts.push(space.metric.as_sdl().to_owned());
        parts.push(space.prefilter_supported.to_string());
        parts.push(space.supports_text_search.to_string());
        for (field, ty) in &space.metadata_schema {
            parts.push(format!("{field}:{ty:?}"));
        }
    }
    let joined = parts.join("\x00");
    let digest = blake3_hash(joined.as_bytes());
    hex_encode(&digest)
}
