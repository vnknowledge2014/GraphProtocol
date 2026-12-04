//! Upstream GraphQL SDL / Introspection normalization, branch `<ns>_<Type>` namespacing, Relay connection detection, and Federation `_entities` detection (`spec/09-compat.md` §5.4, `NGC-012`, `NGC-013`, `GQL-004`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use apollo_compiler::Schema;
use apollo_compiler::ast::{Directive as AstDirective, Type as AstType, Value as AstValue};
use apollo_compiler::schema::{Component, ExtendedType};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{
    is_allowed_graphql_identifier, is_reserved_builtin_type, is_valid_graphql_name,
};
use gap_ngc_sdk::connector::NgcResult;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_proto::ngc::v1::{OpKind, OperationDescriptor, PaginationKind, SideEffectHint};
use serde_json::{Map, Value, json};

use crate::config::{
    BatchStrategy, GraphqlConfig, MutationSideEffectOverride, UpstreamSchemaSource,
};

/// Standard GraphQL introspection query sent when `UpstreamSchemaSource::LiveIntrospection` is configured.
pub const INTROSPECTION_QUERY: &str = r#"
query GapIntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          type { ...TypeRef }
          defaultValue
        }
        type { ...TypeRef }
      }
      inputFields {
        name
        description
        type { ...TypeRef }
        defaultValue
      }
      interfaces { name }
      enumValues(includeDeprecated: true) {
        name
        description
      }
      possibleTypes { name }
    }
  }
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}
"#;

/// Apollo Federation v2 subgraph SDL probe sent when standard introspection is unavailable
/// or Federation v2 discovery is configured (`GQLX-003`).
pub const FEDERATION_SERVICE_SDL_QUERY: &str =
    "query GapFederationServiceSdl {\n  _service {\n    sdl\n  }\n}";

const BUILTIN_SCALARS: &[&str] = &["String", "Int", "Float", "Boolean", "ID"];
const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Relay Connection metadata detected on an upstream Query field (`spec/09-compat.md` §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConnectionInfo {
    /// Upstream connection type name (e.g., `"ProductConnection"`).
    pub connection_type: String,
    /// Upstream edge type name (e.g., `"ProductEdge"`).
    pub edge_type: String,
    /// Upstream unwrapped node type name (e.g., `"Product"`).
    pub node_type: String,
    /// Upstream `pageInfo` type name (e.g., `"PageInfo"`).
    pub page_info_type: String,
    /// Query field accepts Relay `first` argument.
    pub has_first_arg: bool,
    /// Query field accepts Relay `after` argument.
    pub has_after_arg: bool,
}

/// Extracted GraphQL argument definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlArgDef {
    /// Argument name.
    pub name: String,
    /// Upstream GraphQL type string (e.g., `"ID!"`, `"[String!]"`, `"ReserveStockInput!"`).
    pub upstream_type: String,
    /// Branch-namespaced GraphQL type string.
    pub branch_type: String,
    /// True if top-level type is non-null (`!`).
    pub required: bool,
}

/// Compiled metadata for one extracted root GraphQL Query or Mutation field.
#[derive(Debug, Clone)]
pub struct ExtractedGraphqlOp {
    /// Operation name exposed to GAP (matches root GraphQL field name).
    pub name: String,
    /// Query vs Mutation.
    pub kind: OpKind,
    /// Ordered arguments of this root field.
    pub args: Vec<GraphqlArgDef>,
    /// Upstream unwrapped return type name (e.g. `"Product"` or `"ProductConnection"`).
    pub return_named_type: String,
    /// True when the return type is an Object/Interface/Union supporting subfields; false for scalars/enums.
    pub returns_composite: bool,
    /// True when top-level return is a list.
    pub returns_list: bool,
    /// Present when this operation returns a Relay Connection (`edges { node cursor } pageInfo`).
    pub relay: Option<RelayConnectionInfo>,
    /// Present when Apollo `_entities(representations: $reps)` batching applies for `foreach`.
    pub entity_batch: Option<crate::config::EntityBatchMapping>,
    /// Prebuilt NGC `OperationDescriptor`.
    pub descriptor: OperationDescriptor,
}

/// Parsed Apollo Federation `@key(fields: ..., resolvable: ...)` specification (`GQLX-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederationKeySpec {
    /// Ordered top-level join key fields parsed from `@key(fields: "...")`.
    pub fields: Vec<String>,
    /// Whether this subgraph can resolve the entity via `_entities` (`true` by default).
    pub resolvable: bool,
}

/// Extracted Apollo Federation v2 and GAP safety directive metadata (`GQLX-003`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FederationMetadata {
    /// `@key` declarations per upstream object/interface type name.
    pub keys_by_type: BTreeMap<String, Vec<FederationKeySpec>>,
    /// Types marked `@shareable`.
    pub shareable_types: BTreeSet<String>,
    /// `(type, field)` pairs marked `@shareable`.
    pub shareable_fields: BTreeSet<(String, String)>,
    /// `(type, field)` pairs marked `@external`.
    pub external_fields: BTreeSet<(String, String)>,
    /// `(type, field)` -> `@provides(fields: ...)` field names.
    pub provides_fields: BTreeMap<(String, String), Vec<String>>,
    /// `(type, field)` -> `@requires(fields: ...)` field names.
    pub requires_fields: BTreeMap<(String, String), Vec<String>>,
    /// `(type, field)` -> `@override(from: ...)` source subgraph name.
    pub override_fields: BTreeMap<(String, String), String>,
    /// Types hidden via `@inaccessible` (fail-closed `GQLX-003`).
    pub inaccessible_types: BTreeSet<String>,
    /// `(type, field)` pairs hidden via `@inaccessible` (or referencing an inaccessible type).
    pub inaccessible_fields: BTreeSet<(String, String)>,
    /// `(type, field, arg)` triples hidden via `@inaccessible`.
    pub inaccessible_args: BTreeSet<(String, String, String)>,
    /// `(enum_type, value)` pairs hidden via `@inaccessible`.
    pub inaccessible_enum_values: BTreeSet<(String, String)>,
    /// `@tag(name: ...)` values on types.
    pub tags_by_type: BTreeMap<String, Vec<String>>,
    /// `@tag(name: ...)` values on `(type, field)`.
    pub tags_by_field: BTreeMap<(String, String), Vec<String>>,
    /// `@pii(kind: ...)` annotations preserved on `(type, field)`.
    pub pii_fields: BTreeMap<(String, String), Option<String>>,
    /// `@sideEffect(level: ...)` annotations preserved on `(type, field)`.
    pub side_effect_fields: BTreeMap<(String, String), String>,
}

/// Complete normalized GraphQL schema bundle (`spec/09-compat.md` §5.4, `GQLX-003`).
#[derive(Debug, Clone)]
pub struct GraphqlSchemaBundle {
    /// Normalized branch-namespaced GAP-QL SDL (`<ns>_<Type>`).
    pub schema_sdl: String,
    /// Deterministic `blake3` hash of the canonical upstream schema.
    pub spec_hash: String,
    /// Upstream root `Query` type name (usually `"Query"`).
    pub upstream_query_root: Option<String>,
    /// Upstream root `Mutation` type name (usually `"Mutation"`).
    pub upstream_mutation_root: Option<String>,
    /// Upstream root `Subscription` type name (usually `"Subscription"`).
    pub upstream_subscription_root: Option<String>,
    /// Map from branch-namespaced type `<ns>_<Type>` to upstream type `<Type>`.
    pub branch_to_upstream_type: BTreeMap<String, String>,
    /// Map from upstream type `<Type>` to branch-namespaced `<ns>_<Type>`.
    pub upstream_to_branch_type: BTreeMap<String, String>,
    /// Extracted operations keyed by operation name.
    pub operations: BTreeMap<String, ExtractedGraphqlOp>,
    /// Ordered NGC operation descriptors.
    pub descriptors: Vec<OperationDescriptor>,
    /// Whether upstream supports Apollo Federation `_entities(representations: [_Any!]!): [_Entity]!`.
    pub supports_federation_entities: bool,
    /// Upstream object types belonging to Federation `_Entity` union or annotated `@key`.
    pub federation_entity_types: BTreeSet<String>,
    /// Parsed Federation v2 directives, `@inaccessible` visibility, `@pii`, and `@sideEffect` metadata.
    pub federation: FederationMetadata,
    /// Parsed upstream `apollo_compiler::Schema`.
    pub upstream_schema: Schema,
}

impl GraphqlSchemaBundle {
    /// Returns `true` if `type_name` is hidden via `@inaccessible` (`GQLX-003`).
    #[must_use]
    pub fn is_type_inaccessible(&self, type_name: &str) -> bool {
        self.federation.inaccessible_types.contains(type_name)
    }

    /// Returns `true` if `(type_name, field_name)` is hidden via `@inaccessible` (`GQLX-003`).
    #[must_use]
    pub fn is_field_inaccessible(&self, type_name: &str, field_name: &str) -> bool {
        self.federation.inaccessible_types.contains(type_name)
            || self
                .federation
                .inaccessible_fields
                .contains(&(type_name.to_owned(), field_name.to_owned()))
    }
}

/// Converts [`UpstreamSchemaSource`] JSON or SDL into a normalized [`GraphqlSchemaBundle`].
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if SDL/introspection JSON is malformed or `namespace` is empty.
pub fn extract_graphql_schema(
    source: &UpstreamSchemaSource,
    config: &GraphqlConfig,
) -> NgcResult<GraphqlSchemaBundle> {
    let raw_sdl = match source {
        UpstreamSchemaSource::Sdl(sdl) => sdl.clone(),
        UpstreamSchemaSource::IntrospectionJson(val) => introspection_to_sdl(val)?,
        UpstreamSchemaSource::LiveIntrospection => {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "LiveIntrospection requires fetching __schema JSON before extraction",
            ));
        }
        UpstreamSchemaSource::FederationServiceSdl => {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "FederationServiceSdl requires probing `{ _service { sdl } }` before extraction",
            ));
        }
    };
    build_bundle_from_sdl(&raw_sdl, config)
}

/// Parses an upstream GraphQL SDL document into a [`GraphqlSchemaBundle`] (`spec/09-compat.md` §5.4, `GQLX-003`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` when SDL fails parsing or `config.branch_namespace` is invalid.
pub fn build_bundle_from_sdl(
    upstream_sdl: &str,
    config: &GraphqlConfig,
) -> NgcResult<GraphqlSchemaBundle> {
    let ns = sanitize_namespace(&config.branch_namespace);
    if ns.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GraphqlConfig.branch_namespace must contain at least one ASCII alphanumeric character",
        ));
    }

    let mut parser = apollo_compiler::parser::Parser::new()
        .recursion_limit(256)
        .token_limit(100_000);
    let mut builder = Schema::builder()
        .adopt_orphan_extensions()
        .ignore_builtin_redefinitions();
    parser.parse_into_schema_builder(upstream_sdl, "upstream.graphql", &mut builder);
    let upstream_schema = builder.build().map_err(|with_errs| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("failed to parse upstream GraphQL SDL: {}", with_errs.errors),
        )
    })?;

    let spec_hash = blake3::hash(upstream_sdl.as_bytes()).to_hex().to_string();

    let query_root_name = upstream_schema
        .schema_definition
        .query
        .as_ref()
        .map(|n| n.name.to_string())
        .or_else(|| {
            upstream_schema
                .types
                .contains_key("Query")
                .then(|| "Query".to_owned())
        });
    let mutation_root_name = upstream_schema
        .schema_definition
        .mutation
        .as_ref()
        .map(|n| n.name.to_string())
        .or_else(|| {
            upstream_schema
                .types
                .contains_key("Mutation")
                .then(|| "Mutation".to_owned())
        });
    let subscription_root_name = upstream_schema
        .schema_definition
        .subscription
        .as_ref()
        .map(|n| n.name.to_string())
        .or_else(|| {
            upstream_schema
                .types
                .contains_key("Subscription")
                .then(|| "Subscription".to_owned())
        });

    let mut root_names = BTreeSet::new();
    if let Some(q) = &query_root_name {
        root_names.insert(q.as_str());
    }
    if let Some(m) = &mutation_root_name {
        root_names.insert(m.as_str());
    }
    if let Some(s) = &subscription_root_name {
        root_names.insert(s.as_str());
    }

    let federation = extract_federation_metadata(&upstream_schema);

    // Build bidirectional type namespace mapping (<ns>_<Type>), excluding @inaccessible types.
    let mut upstream_to_branch_type = BTreeMap::new();
    let mut branch_to_upstream_type = BTreeMap::new();
    let mut used_branch_types = BTreeSet::new();

    for (name, ext_ty) in &upstream_schema.types {
        let up_name = name.as_str();
        if up_name.starts_with("__")
            || BUILTIN_SCALARS.contains(&up_name)
            || root_names.contains(up_name)
            || is_federation_internal_type(up_name)
            || federation.inaccessible_types.contains(up_name)
        {
            continue;
        }
        // Keep GAP `JSON` scalar unprefixed if already JSON scalar, otherwise prefix cleanly.
        if matches!(ext_ty, ExtendedType::Scalar(_)) && up_name == "JSON" {
            upstream_to_branch_type.insert("JSON".to_owned(), "JSON".to_owned());
            branch_to_upstream_type.insert("JSON".to_owned(), "JSON".to_owned());
            continue;
        }
        let br_name = make_branch_type_name(&ns, up_name, &mut used_branch_types);
        upstream_to_branch_type.insert(up_name.to_owned(), br_name.clone());
        branch_to_upstream_type.insert(br_name, up_name.to_owned());
    }

    // Check Federation `_entities` support from `_Entity` union AND resolvable `@key` entities (`GQLX-003`).
    let mut federation_entity_types = detect_federation_entities(&upstream_schema);
    let mut has_resolvable_key_entities = false;
    for (ty_name, key_specs) in &federation.keys_by_type {
        if !federation.inaccessible_types.contains(ty_name)
            && key_specs.iter().any(|k| k.resolvable)
        {
            federation_entity_types.insert(ty_name.clone());
            has_resolvable_key_entities = true;
        }
    }
    let has_entities_root_field = query_root_name
        .as_deref()
        .and_then(|q| upstream_schema.get_object(q))
        .is_some_and(|obj| obj.fields.contains_key("_entities"));
    let supports_federation_entities = !federation_entity_types.is_empty()
        && (has_entities_root_field || has_resolvable_key_entities);

    let mut operations = BTreeMap::new();
    let mut descriptors = Vec::new();
    let mut query_sdl_fields = Vec::new();
    let mut mutation_sdl_fields = Vec::new();
    let mut subscription_sdl_fields = Vec::new();

    if let Some(q_root) = &query_root_name
        && let Some(q_obj) = upstream_schema.get_object(q_root.as_str())
    {
        for (fname, fcomp) in &q_obj.fields {
            let op_name = fname.as_str();
            if op_name == "_entities"
                || op_name == "_service"
                || op_name.starts_with("__")
                || is_field_hidden(q_root, op_name, &fcomp.ty, &federation)
            {
                continue;
            }
            let op = extract_root_operation(
                q_root,
                op_name,
                OpKind::Query,
                fcomp,
                &upstream_schema,
                &upstream_to_branch_type,
                supports_federation_entities,
                &federation_entity_types,
                &federation,
                config,
            );
            query_sdl_fields.push(format_field_sdl(
                q_root,
                fcomp,
                &upstream_to_branch_type,
                &federation,
            ));
            descriptors.push(op.descriptor.clone());
            operations.insert(op_name.to_owned(), op);
        }
    }

    if !config.read_only
        && let Some(m_root) = &mutation_root_name
        && let Some(m_obj) = upstream_schema.get_object(m_root.as_str())
    {
        for (fname, fcomp) in &m_obj.fields {
            let op_name = fname.as_str();
            if op_name.starts_with("__") || is_field_hidden(m_root, op_name, &fcomp.ty, &federation)
            {
                continue;
            }
            let op = extract_root_operation(
                m_root,
                op_name,
                OpKind::Mutation,
                fcomp,
                &upstream_schema,
                &upstream_to_branch_type,
                supports_federation_entities,
                &federation_entity_types,
                &federation,
                config,
            );
            mutation_sdl_fields.push(format_field_sdl(
                m_root,
                fcomp,
                &upstream_to_branch_type,
                &federation,
            ));
            descriptors.push(op.descriptor.clone());
            operations.insert(op_name.to_owned(), op);
        }
    }

    if let Some(s_root) = &subscription_root_name
        && let Some(s_obj) = upstream_schema.get_object(s_root.as_str())
    {
        for (fname, fcomp) in &s_obj.fields {
            let op_name = fname.as_str();
            if op_name.starts_with("__") || is_field_hidden(s_root, op_name, &fcomp.ty, &federation)
            {
                continue;
            }
            let op = extract_root_operation(
                s_root,
                op_name,
                OpKind::Subscription,
                fcomp,
                &upstream_schema,
                &upstream_to_branch_type,
                supports_federation_entities,
                &federation_entity_types,
                &federation,
                config,
            );
            subscription_sdl_fields.push(format_field_sdl(
                s_root,
                fcomp,
                &upstream_to_branch_type,
                &federation,
            ));
            descriptors.push(op.descriptor.clone());
            operations.insert(op_name.to_owned(), op);
        }
    }

    let schema_sdl = render_namespaced_sdl(
        &upstream_schema,
        &root_names,
        &upstream_to_branch_type,
        &federation,
        &query_sdl_fields,
        &mutation_sdl_fields,
        &subscription_sdl_fields,
    );

    Ok(GraphqlSchemaBundle {
        schema_sdl,
        spec_hash,
        upstream_query_root: query_root_name,
        upstream_mutation_root: mutation_root_name,
        upstream_subscription_root: subscription_root_name,
        branch_to_upstream_type,
        upstream_to_branch_type,
        operations,
        descriptors,
        supports_federation_entities,
        federation_entity_types,
        federation,
        upstream_schema,
    })
}

fn sanitize_namespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if ch == '_' && !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    if out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        out.insert(0, 'b');
    }
    out
}

fn is_federation_internal_type(name: &str) -> bool {
    matches!(
        name,
        "_Any"
            | "_Entity"
            | "_Service"
            | "_FieldSet"
            | "FieldSet"
            | "link__Import"
            | "link__Purpose"
            | "federation__FieldSet"
            | "federation__Policy"
            | "federation__Scope"
    )
}

fn make_branch_type_name(ns: &str, raw_name: &str, used: &mut BTreeSet<String>) -> String {
    let trimmed = raw_name.trim_start_matches('_');
    let base = format!("{ns}_{trimmed}");
    let cand = if is_allowed_graphql_identifier(&base)
        && !is_reserved_builtin_type(&base)
        && !matches!(
            base.as_str(),
            "Query" | "Mutation" | "Subscription" | "String" | "Int" | "Float" | "Boolean" | "ID"
        ) {
        base
    } else {
        format!("gql_{base}")
    };
    if used.insert(cand.clone()) {
        return cand;
    }
    for i in 2_u32.. {
        let alt = format!("{cand}_{i}");
        if used.insert(alt.clone()) {
            return alt;
        }
    }
    cand
}

fn detect_federation_entities(schema: &Schema) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(ExtendedType::Union(u)) = schema.types.get("_Entity") {
        for member in &u.members {
            out.insert(member.name.to_string());
        }
    }
    out
}

/// Strips optional Apollo `@link` namespace prefix (`federation__key` -> `key`).
fn canonical_directive_name(raw: &str) -> &str {
    raw.strip_prefix("federation__").unwrap_or(raw)
}

fn parse_field_set_keys(raw: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut depth = 0_usize;
    let mut current = String::new();
    let flush = |buf: &mut String, out: &mut Vec<String>, d: usize| {
        if buf.is_empty() {
            return;
        }
        let tok = std::mem::take(buf);
        if d == 0 && is_valid_graphql_name(&tok) && !out.contains(&tok) {
            out.push(tok);
        }
    };

    for ch in raw.chars() {
        if ch == '{' {
            flush(&mut current, &mut keys, depth);
            depth = depth.saturating_add(1);
        } else if ch == '}' {
            flush(&mut current, &mut keys, depth);
            depth = depth.saturating_sub(1);
        } else if ch.is_ascii_whitespace() || ch == ',' {
            flush(&mut current, &mut keys, depth);
        } else {
            current.push(ch);
        }
    }
    flush(&mut current, &mut keys, depth);
    keys
}

fn directive_string_arg(dir: &AstDirective, arg_name: &str) -> Option<String> {
    dir.arguments.iter().find_map(|arg| {
        if arg.name.as_str() == arg_name {
            match &*arg.value {
                AstValue::String(s) => Some(s.clone()),
                AstValue::Enum(e) => Some(e.to_string()),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn directive_bool_arg(dir: &AstDirective, arg_name: &str) -> Option<bool> {
    dir.arguments.iter().find_map(|arg| {
        if arg.name.as_str() == arg_name {
            match &*arg.value {
                AstValue::Boolean(b) => Some(*b),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn extract_federation_metadata(schema: &Schema) -> FederationMetadata {
    let mut fed = FederationMetadata::default();

    for (type_name, ext_ty) in &schema.types {
        let up_type = type_name.as_str();
        if up_type.starts_with("__") || is_federation_internal_type(up_type) {
            continue;
        }

        let type_directives: Vec<&AstDirective> = match ext_ty {
            ExtendedType::Object(o) => o.directives.iter().map(|d| &***d).collect(),
            ExtendedType::Interface(i) => i.directives.iter().map(|d| &***d).collect(),
            ExtendedType::Union(u) => u.directives.iter().map(|d| &***d).collect(),
            ExtendedType::Enum(e) => e.directives.iter().map(|d| &***d).collect(),
            ExtendedType::Scalar(s) => s.directives.iter().map(|d| &***d).collect(),
            ExtendedType::InputObject(inp) => inp.directives.iter().map(|d| &***d).collect(),
        };

        for dir in type_directives {
            match canonical_directive_name(dir.name.as_str()) {
                "inaccessible" => {
                    fed.inaccessible_types.insert(up_type.to_owned());
                }
                "shareable" => {
                    fed.shareable_types.insert(up_type.to_owned());
                }
                "tag" => {
                    if let Some(tag) = directive_string_arg(dir, "name") {
                        fed.tags_by_type
                            .entry(up_type.to_owned())
                            .or_default()
                            .push(tag);
                    }
                }
                "key" => {
                    if let Some(fields_str) = directive_string_arg(dir, "fields") {
                        let fields = parse_field_set_keys(&fields_str);
                        if !fields.is_empty() {
                            let resolvable = directive_bool_arg(dir, "resolvable").unwrap_or(true);
                            fed.keys_by_type
                                .entry(up_type.to_owned())
                                .or_default()
                                .push(FederationKeySpec { fields, resolvable });
                        }
                    }
                }
                _ => {}
            }
        }

        match ext_ty {
            ExtendedType::Object(o) => {
                collect_fields_metadata(up_type, o.fields.values(), &mut fed);
            }
            ExtendedType::Interface(i) => {
                collect_fields_metadata(up_type, i.fields.values(), &mut fed);
            }
            ExtendedType::InputObject(inp) => {
                for f in inp.fields.values() {
                    if f.directives
                        .iter()
                        .any(|d| canonical_directive_name(d.name.as_str()) == "inaccessible")
                    {
                        fed.inaccessible_fields
                            .insert((up_type.to_owned(), f.name.to_string()));
                    }
                }
            }
            ExtendedType::Enum(e) => {
                for (val_name, ev) in &e.values {
                    if ev
                        .directives
                        .iter()
                        .any(|d| canonical_directive_name(d.name.as_str()) == "inaccessible")
                    {
                        fed.inaccessible_enum_values
                            .insert((up_type.to_owned(), val_name.to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    if !fed.inaccessible_types.is_empty() {
        for (ty_name, ext_ty) in &schema.types {
            let up_type = ty_name.as_str();
            match ext_ty {
                ExtendedType::Object(o) => {
                    propagate_inaccessible_type_refs(up_type, o.fields.values(), &mut fed);
                }
                ExtendedType::Interface(i) => {
                    propagate_inaccessible_type_refs(up_type, i.fields.values(), &mut fed);
                }
                ExtendedType::InputObject(inp) => {
                    for f in inp.fields.values() {
                        let (ret_ty, _, _) = unwrap_ast_type(&f.ty);
                        if fed.inaccessible_types.contains(&ret_ty) {
                            fed.inaccessible_fields
                                .insert((up_type.to_owned(), f.name.to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fed
}

fn propagate_inaccessible_type_refs<'a, I>(
    parent_type: &str,
    fields: I,
    fed: &mut FederationMetadata,
) where
    I: IntoIterator<Item = &'a Component<apollo_compiler::ast::FieldDefinition>>,
{
    for field in fields {
        let fname = field.name.as_str();
        let (ret_ty, _, _) = unwrap_ast_type(&field.ty);
        if fed.inaccessible_types.contains(&ret_ty) {
            fed.inaccessible_fields
                .insert((parent_type.to_owned(), fname.to_owned()));
        }
        for arg in &field.arguments {
            let (arg_ty, _, _) = unwrap_ast_type(&arg.ty);
            if fed.inaccessible_types.contains(&arg_ty) {
                fed.inaccessible_args.insert((
                    parent_type.to_owned(),
                    fname.to_owned(),
                    arg.name.to_string(),
                ));
            }
        }
    }
}

fn collect_fields_metadata<'a, I>(parent_type: &str, fields: I, fed: &mut FederationMetadata)
where
    I: IntoIterator<Item = &'a Component<apollo_compiler::ast::FieldDefinition>>,
{
    for field in fields {
        let fname = field.name.as_str();
        let coord = (parent_type.to_owned(), fname.to_owned());

        for dir in &field.directives {
            match canonical_directive_name(dir.name.as_str()) {
                "inaccessible" => {
                    fed.inaccessible_fields.insert(coord.clone());
                }
                "shareable" => {
                    fed.shareable_fields.insert(coord.clone());
                }
                "external" => {
                    fed.external_fields.insert(coord.clone());
                }
                "provides" => {
                    if let Some(raw) = directive_string_arg(dir, "fields") {
                        let parsed = parse_field_set_keys(&raw);
                        if !parsed.is_empty() {
                            fed.provides_fields.insert(coord.clone(), parsed);
                        }
                    }
                }
                "requires" => {
                    if let Some(raw) = directive_string_arg(dir, "fields") {
                        let parsed = parse_field_set_keys(&raw);
                        if !parsed.is_empty() {
                            fed.requires_fields.insert(coord.clone(), parsed);
                        }
                    }
                }
                "override" => {
                    if let Some(from) = directive_string_arg(dir, "from") {
                        fed.override_fields.insert(coord.clone(), from);
                    }
                }
                "tag" => {
                    if let Some(tag) = directive_string_arg(dir, "name") {
                        fed.tags_by_field
                            .entry(coord.clone())
                            .or_default()
                            .push(tag);
                    }
                }
                "pii" => {
                    let kind = directive_string_arg(dir, "kind");
                    fed.pii_fields.insert(coord.clone(), kind);
                }
                "sideEffect" => {
                    if let Some(level) = directive_string_arg(dir, "level") {
                        fed.side_effect_fields.insert(coord.clone(), level);
                    }
                }
                _ => {}
            }
        }

        for arg in &field.arguments {
            if arg
                .directives
                .iter()
                .any(|d| canonical_directive_name(d.name.as_str()) == "inaccessible")
            {
                fed.inaccessible_args.insert((
                    parent_type.to_owned(),
                    fname.to_owned(),
                    arg.name.to_string(),
                ));
            }
        }
    }
}

fn is_field_hidden(
    parent_type: &str,
    field_name: &str,
    ty: &AstType,
    fed: &FederationMetadata,
) -> bool {
    if fed
        .inaccessible_fields
        .contains(&(parent_type.to_owned(), field_name.to_owned()))
    {
        return true;
    }
    let (named_ty, _, _) = unwrap_ast_type(ty);
    fed.inaccessible_types.contains(&named_ty)
}

fn is_arg_hidden(
    parent_type: &str,
    field_name: &str,
    arg: &apollo_compiler::Node<apollo_compiler::ast::InputValueDefinition>,
    fed: &FederationMetadata,
) -> bool {
    if fed.inaccessible_args.contains(&(
        parent_type.to_owned(),
        field_name.to_owned(),
        arg.name.to_string(),
    )) {
        return true;
    }
    let (named_ty, _, _) = unwrap_ast_type(&arg.ty);
    fed.inaccessible_types.contains(&named_ty)
}

fn unwrap_ast_type(ty: &AstType) -> (String, bool, bool) {
    fn walk(t: &AstType, is_list: bool, top_non_null: bool) -> (String, bool, bool) {
        match t {
            AstType::Named(n) => (n.to_string(), is_list, top_non_null),
            AstType::NonNullNamed(n) => (n.to_string(), is_list, top_non_null),
            AstType::List(inner) | AstType::NonNullList(inner) => walk(inner, true, top_non_null),
        }
    }
    let required = matches!(ty, AstType::NonNullNamed(_) | AstType::NonNullList(_));
    walk(ty, false, required)
}

fn format_ast_type(ty: &AstType, map: &BTreeMap<String, String>) -> String {
    match ty {
        AstType::Named(n) => map
            .get(n.as_str())
            .cloned()
            .unwrap_or_else(|| n.to_string()),
        AstType::NonNullNamed(n) => {
            let mapped = map
                .get(n.as_str())
                .cloned()
                .unwrap_or_else(|| n.to_string());
            format!("{mapped}!")
        }
        AstType::List(inner) => format!("[{}]", format_ast_type(inner, map)),
        AstType::NonNullList(inner) => format!("[{}]!", format_ast_type(inner, map)),
    }
}

fn format_preserved_field_directives(directives: &apollo_compiler::ast::DirectiveList) -> String {
    let mut parts = Vec::new();
    for dir in directives {
        if matches!(dir.name.as_str(), "pii" | "sideEffect") {
            parts.push(dir.serialize().to_string());
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join(" "))
    }
}

fn format_field_sdl(
    parent_type: &str,
    field: &apollo_compiler::schema::Component<apollo_compiler::ast::FieldDefinition>,
    map: &BTreeMap<String, String>,
    fed: &FederationMetadata,
) -> String {
    let fname = field.name.as_str();
    let visible_args: Vec<String> = field
        .arguments
        .iter()
        .filter(|a| !is_arg_hidden(parent_type, fname, a, fed))
        .map(|a| format!("{}: {}", a.name, format_ast_type(&a.ty, map)))
        .collect();
    let args = if visible_args.is_empty() {
        String::new()
    } else {
        format!("({})", visible_args.join(", "))
    };
    let dirs = format_preserved_field_directives(&field.directives);
    format!("  {fname}{args}: {}{dirs}", format_ast_type(&field.ty, map))
}

#[allow(clippy::too_many_arguments)]
fn extract_root_operation(
    parent_type: &str,
    op_name: &str,
    kind: OpKind,
    field: &apollo_compiler::schema::Component<apollo_compiler::ast::FieldDefinition>,
    schema: &Schema,
    type_map: &BTreeMap<String, String>,
    supports_federation_entities: bool,
    federation_entity_types: &BTreeSet<String>,
    fed: &FederationMetadata,
    config: &GraphqlConfig,
) -> ExtractedGraphqlOp {
    let empty_map = BTreeMap::new();
    let mut args = Vec::with_capacity(field.arguments.len());
    for arg in &field.arguments {
        if is_arg_hidden(parent_type, op_name, arg, fed) {
            continue;
        }
        let (_, _, required) = unwrap_ast_type(&arg.ty);
        args.push(GraphqlArgDef {
            name: arg.name.to_string(),
            upstream_type: format_ast_type(&arg.ty, &empty_map),
            branch_type: format_ast_type(&arg.ty, type_map),
            required,
        });
    }

    let (return_named_type, returns_list, _) = unwrap_ast_type(&field.ty);
    let returns_composite = matches!(
        schema.types.get(return_named_type.as_str()),
        Some(ExtendedType::Object(_) | ExtendedType::Interface(_) | ExtendedType::Union(_))
    );

    let relay = if kind == OpKind::Query && !returns_list {
        detect_relay_connection(schema, &return_named_type, &args)
    } else {
        None
    };

    let matching_fed_key =
        select_matching_key_spec(fed.keys_by_type.get(&return_named_type), &args);

    let entity_batch = if kind == OpKind::Query && config.prefer_federation_entities {
        config.entity_mappings.get(op_name).cloned().or_else(|| {
            if supports_federation_entities
                && federation_entity_types.contains(&return_named_type)
                && !returns_list
            {
                if let Some(key_spec) = matching_fed_key.filter(|k| k.resolvable) {
                    Some(crate::config::EntityBatchMapping {
                        upstream_typename: return_named_type.clone(),
                        key_fields: key_spec.fields.clone(),
                    })
                } else if !args.is_empty() && !fed.keys_by_type.contains_key(&return_named_type) {
                    Some(crate::config::EntityBatchMapping {
                        upstream_typename: return_named_type.clone(),
                        key_fields: args.iter().map(|a| a.name.clone()).collect(),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        })
    } else {
        None
    };

    let pagination = if relay.is_some() {
        PaginationKind::PaginationCursor
    } else {
        PaginationKind::PaginationNone
    };

    let mut side_effect_dir_level: Option<String> = None;
    let mut side_effect_dir_idempotent: Option<bool> = None;
    if let Some(se_dir) = field
        .directives
        .iter()
        .find(|d| d.name.as_str() == "sideEffect")
    {
        side_effect_dir_level = directive_string_arg(se_dir, "level");
        side_effect_dir_idempotent = directive_bool_arg(se_dir, "idempotent");
    }

    let side_effect_level_upper = side_effect_dir_level
        .as_deref()
        .map(str::to_ascii_uppercase);
    let (side_effect_hint, idempotent_hint) = match kind {
        OpKind::Query | OpKind::Subscription => match side_effect_level_upper.as_deref() {
            Some("REVERSIBLE") => (
                SideEffectHint::SeReversible,
                side_effect_dir_idempotent.unwrap_or(false),
            ),
            Some("IRREVERSIBLE") => (
                SideEffectHint::SeIrreversible,
                side_effect_dir_idempotent.unwrap_or(false),
            ),
            Some("UNKNOWN") => (
                SideEffectHint::SideEffectUnspecified,
                side_effect_dir_idempotent.unwrap_or(false),
            ),
            _ => (
                SideEffectHint::SeNone,
                side_effect_dir_idempotent.unwrap_or(true),
            ),
        },
        _ => match config.mutation_side_effects.get(op_name) {
            Some(MutationSideEffectOverride::Reversible) => (SideEffectHint::SeReversible, false),
            Some(MutationSideEffectOverride::Irreversible) => {
                (SideEffectHint::SeIrreversible, false)
            }
            None => match side_effect_level_upper.as_deref() {
                Some("NONE") => (
                    SideEffectHint::SeNone,
                    side_effect_dir_idempotent.unwrap_or(true),
                ),
                Some("REVERSIBLE") => (
                    SideEffectHint::SeReversible,
                    side_effect_dir_idempotent.unwrap_or(false),
                ),
                Some("IRREVERSIBLE") => (
                    SideEffectHint::SeIrreversible,
                    side_effect_dir_idempotent.unwrap_or(false),
                ),
                _ => (
                    SideEffectHint::SideEffectUnspecified,
                    side_effect_dir_idempotent.unwrap_or(false),
                ),
            },
        },
    };

    let input_json_schema = build_input_json_schema(parent_type, op_name, schema, field, fed);
    let output_json_schema = build_type_json_schema(schema, &return_named_type, fed);

    let input_struct = match &input_json_schema {
        Value::Object(m) => json_map_to_prost_struct(m),
        _ => prost_types::Struct::default(),
    };
    let output_struct = match &output_json_schema {
        Value::Object(m) => json_map_to_prost_struct(m),
        _ => prost_types::Struct::default(),
    };

    let hasura_targets_op = matches!(
        &config.batch_strategy,
        BatchStrategy::HasuraInFilter { query_field, .. }
            if kind == OpKind::Query && (query_field.trim().is_empty() || query_field == op_name)
    );

    let mut annotations = HashMap::new();
    annotations.insert(
        "graphql.return_type".to_owned(),
        type_map
            .get(&return_named_type)
            .cloned()
            .unwrap_or_else(|| return_named_type.clone()),
    );
    annotations.insert(
        "graphql.upstream_type".to_owned(),
        return_named_type.clone(),
    );
    if let Some(r) = &relay {
        annotations.insert("graphql.relay_connection".to_owned(), "true".to_owned());
        annotations.insert("graphql.relay_node_type".to_owned(), r.node_type.clone());
    }
    annotations.insert(
        "batch".to_owned(),
        if hasura_targets_op {
            "hasura_in_filter".to_owned()
        } else if entity_batch.is_some() {
            "apollo_entities".to_owned()
        } else {
            "aliased_root_fields".to_owned()
        },
    );

    if let Some(se_level) = &side_effect_dir_level {
        annotations.insert("gap.side_effect".to_owned(), se_level.clone());
    }
    let op_coord = (parent_type.to_owned(), op_name.to_owned());
    if let Some(pii_kind) = fed.pii_fields.get(&op_coord) {
        annotations.insert(
            "gap.pii".to_owned(),
            pii_kind.clone().unwrap_or_else(|| "true".to_owned()),
        );
    }
    let return_pii_fields: Vec<&str> = fed
        .pii_fields
        .keys()
        .filter(|(ty, f)| {
            ty == &return_named_type && !fed.inaccessible_fields.contains(&(ty.clone(), f.clone()))
        })
        .map(|(_, f)| f.as_str())
        .collect();
    if !return_pii_fields.is_empty() {
        annotations.insert("gap.pii_fields".to_owned(), return_pii_fields.join(","));
    }

    if let Some(keys) = fed.keys_by_type.get(&return_named_type) {
        let joined: Vec<String> = keys.iter().map(|k| k.fields.join(" ")).collect();
        if !joined.is_empty() {
            annotations.insert("federation.keys".to_owned(), joined.join(";"));
        }
    }
    if fed.shareable_fields.contains(&op_coord) || fed.shareable_types.contains(&return_named_type)
    {
        annotations.insert("federation.shareable".to_owned(), "true".to_owned());
    }
    if fed.external_fields.contains(&op_coord) {
        annotations.insert("federation.external".to_owned(), "true".to_owned());
    }
    if let Some(prov) = fed.provides_fields.get(&op_coord) {
        annotations.insert("federation.provides".to_owned(), prov.join(","));
    }
    if let Some(reqs) = fed.requires_fields.get(&op_coord) {
        annotations.insert("federation.requires".to_owned(), reqs.join(","));
    }
    if let Some(ov) = fed.override_fields.get(&op_coord) {
        annotations.insert("federation.override".to_owned(), ov.clone());
    }
    let mut tags: Vec<&str> = Vec::new();
    if let Some(ft) = fed.tags_by_field.get(&op_coord) {
        tags.extend(ft.iter().map(String::as_str));
    }
    if let Some(tt) = fed.tags_by_type.get(&return_named_type) {
        tags.extend(tt.iter().map(String::as_str));
    }
    if !tags.is_empty() {
        annotations.insert("federation.tags".to_owned(), tags.join(","));
    }

    let key_fields = if let BatchStrategy::HasuraInFilter {
        query_field,
        key_field,
        ..
    } = &config.batch_strategy
        && kind == OpKind::Query
        && (query_field.trim().is_empty() || query_field == op_name)
    {
        vec![key_field.clone()]
    } else if let Some(eb) = &entity_batch {
        eb.key_fields.clone()
    } else if let Some(k) = matching_fed_key {
        k.fields.clone()
    } else if let Some(first_key) = fed
        .keys_by_type
        .get(&return_named_type)
        .and_then(|v| v.first())
    {
        first_key.fields.clone()
    } else {
        args.iter().map(|a| a.name.clone()).collect()
    };

    let descriptor = OperationDescriptor {
        name: op_name.to_owned(),
        kind: kind.into(),
        description: field
            .description
            .as_ref()
            .map_or_else(|| format!("GraphQL field {op_name}"), |d| d.to_string()),
        input_schema: Some(input_struct),
        output_schema: Some(output_struct),
        side_effect_hint: side_effect_hint.into(),
        idempotent_hint,
        supports_dry_run: kind == OpKind::Mutation && config.supports_dry_run,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: pagination.into(),
        key_fields,
        annotations,
    };

    ExtractedGraphqlOp {
        name: op_name.to_owned(),
        kind,
        args,
        return_named_type,
        returns_composite,
        returns_list,
        relay,
        entity_batch,
        descriptor,
    }
}

fn select_matching_key_spec<'a>(
    keys: Option<&'a Vec<FederationKeySpec>>,
    args: &[GraphqlArgDef],
) -> Option<&'a FederationKeySpec> {
    let keys = keys?;
    let arg_names: BTreeSet<&str> = args.iter().map(|a| a.name.as_str()).collect();
    keys.iter()
        .filter(|k| k.fields.iter().all(|f| arg_names.contains(f.as_str())))
        .max_by_key(|k| (k.resolvable, k.fields.len()))
}

fn detect_relay_connection(
    schema: &Schema,
    type_name: &str,
    args: &[GraphqlArgDef],
) -> Option<RelayConnectionInfo> {
    let conn_obj = schema.get_object(type_name)?;
    let edges_field = conn_obj.fields.get("edges")?;
    let page_info_field = conn_obj.fields.get("pageInfo")?;

    let (edge_type_name, edges_is_list, _) = unwrap_ast_type(&edges_field.ty);
    if !edges_is_list {
        return None;
    }
    let edge_obj = schema.get_object(&edge_type_name)?;
    let node_field = edge_obj.fields.get("node")?;
    let _cursor_field = edge_obj.fields.get("cursor")?;
    let (node_type, _, _) = unwrap_ast_type(&node_field.ty);

    let (page_info_type_name, _, _) = unwrap_ast_type(&page_info_field.ty);
    let page_info_obj = schema.get_object(&page_info_type_name)?;
    page_info_obj.fields.get("hasNextPage")?;
    page_info_obj.fields.get("endCursor")?;

    let has_first_arg = args.iter().any(|a| a.name == "first");
    let has_after_arg = args.iter().any(|a| a.name == "after");

    Some(RelayConnectionInfo {
        connection_type: type_name.to_owned(),
        edge_type: edge_type_name,
        node_type,
        page_info_type: page_info_type_name,
        has_first_arg,
        has_after_arg,
    })
}

fn format_key_directives_for_type(type_name: &str, fed: &FederationMetadata) -> String {
    let Some(keys) = fed.keys_by_type.get(type_name) else {
        return String::new();
    };
    let mut parts = Vec::with_capacity(keys.len());
    for k in keys {
        parts.push(format!("@key(fields: \"{}\")", k.fields.join(" ")));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join(" "))
    }
}

#[allow(clippy::too_many_arguments)]
fn render_namespaced_sdl(
    schema: &Schema,
    root_names: &BTreeSet<&str>,
    type_map: &BTreeMap<String, String>,
    fed: &FederationMetadata,
    query_sdl_fields: &[String],
    mutation_sdl_fields: &[String],
    subscription_sdl_fields: &[String],
) -> String {
    let mut out = String::new();
    let mut names: Vec<_> = schema.types.keys().collect();
    names.sort_by(|a, b| a.as_str().cmp(b.as_str()));

    for name in names {
        let up = name.as_str();
        if up.starts_with("__")
            || BUILTIN_SCALARS.contains(&up)
            || root_names.contains(up)
            || is_federation_internal_type(up)
            || fed.inaccessible_types.contains(up)
        {
            continue;
        }
        let Some(br_name) = type_map.get(up) else {
            continue;
        };
        let Some(ext) = schema.types.get(up) else {
            continue;
        };
        match ext {
            ExtendedType::Scalar(_) => {
                if br_name != "JSON" {
                    out.push_str(&format!("scalar {br_name}\n\n"));
                }
            }
            ExtendedType::Enum(e) => {
                let vals: Vec<String> = e
                    .values
                    .keys()
                    .filter(|v| {
                        !fed.inaccessible_enum_values
                            .contains(&(up.to_owned(), v.to_string()))
                    })
                    .map(|v| format!("  {v}"))
                    .collect();
                if !vals.is_empty() {
                    out.push_str(&format!("enum {br_name} {{\n{}\n}}\n\n", vals.join("\n")));
                }
            }
            ExtendedType::Union(u) => {
                let members: Vec<String> = u
                    .members
                    .iter()
                    .filter(|m| !fed.inaccessible_types.contains(m.name.as_str()))
                    .map(|m| {
                        type_map
                            .get(m.name.as_str())
                            .cloned()
                            .unwrap_or_else(|| m.name.to_string())
                    })
                    .collect();
                if !members.is_empty() {
                    out.push_str(&format!("union {br_name} = {}\n\n", members.join(" | ")));
                }
            }
            ExtendedType::Interface(i) => {
                let fields: Vec<String> = i
                    .fields
                    .values()
                    .filter(|f| !is_field_hidden(up, f.name.as_str(), &f.ty, fed))
                    .map(|f| format_field_sdl(up, f, type_map, fed))
                    .collect();
                if !fields.is_empty() {
                    out.push_str(&format!(
                        "interface {br_name} {{\n{}\n}}\n\n",
                        fields.join("\n")
                    ));
                }
            }
            ExtendedType::InputObject(inp) => {
                let fields: Vec<String> = inp
                    .fields
                    .values()
                    .filter(|f| !is_field_hidden(up, f.name.as_str(), &f.ty, fed))
                    .map(|f| format!("  {}: {}", f.name, format_ast_type(&f.ty, type_map)))
                    .collect();
                if !fields.is_empty() {
                    out.push_str(&format!(
                        "input {br_name} {{\n{}\n}}\n\n",
                        fields.join("\n")
                    ));
                }
            }
            ExtendedType::Object(obj) => {
                let impls = if obj.implements_interfaces.is_empty() {
                    String::new()
                } else {
                    let mapped: Vec<String> = obj
                        .implements_interfaces
                        .iter()
                        .filter(|n| !fed.inaccessible_types.contains(n.name.as_str()))
                        .map(|n| {
                            type_map
                                .get(n.name.as_str())
                                .cloned()
                                .unwrap_or_else(|| n.name.to_string())
                        })
                        .collect();
                    if mapped.is_empty() {
                        String::new()
                    } else {
                        format!(" implements {}", mapped.join(" & "))
                    }
                };
                let key_dirs = format_key_directives_for_type(up, fed);
                let fields: Vec<String> = obj
                    .fields
                    .values()
                    .filter(|f| !is_field_hidden(up, f.name.as_str(), &f.ty, fed))
                    .map(|f| format_field_sdl(up, f, type_map, fed))
                    .collect();
                if !fields.is_empty() {
                    out.push_str(&format!(
                        "type {br_name}{impls}{key_dirs} {{\n{}\n}}\n\n",
                        fields.join("\n")
                    ));
                }
            }
        }
    }

    if !query_sdl_fields.is_empty() {
        out.push_str(&format!(
            "type Query {{\n{}\n}}\n\n",
            query_sdl_fields.join("\n")
        ));
    }
    if !mutation_sdl_fields.is_empty() {
        out.push_str(&format!(
            "type Mutation {{\n{}\n}}\n\n",
            mutation_sdl_fields.join("\n")
        ));
    }
    if !subscription_sdl_fields.is_empty() {
        out.push_str(&format!(
            "type Subscription {{\n{}\n}}\n\n",
            subscription_sdl_fields.join("\n")
        ));
    }
    out
}

fn build_input_json_schema(
    parent_type: &str,
    op_name: &str,
    schema: &Schema,
    field: &apollo_compiler::schema::Component<apollo_compiler::ast::FieldDefinition>,
    fed: &FederationMetadata,
) -> Value {
    let mut props = Map::new();
    let mut req = Vec::new();
    let mut visiting = BTreeSet::new();
    for arg in &field.arguments {
        if is_arg_hidden(parent_type, op_name, arg, fed) {
            continue;
        }
        let (_, _, non_null) = unwrap_ast_type(&arg.ty);
        if non_null {
            req.push(Value::String(arg.name.to_string()));
        }
        props.insert(
            arg.name.to_string(),
            ast_type_to_json_schema(schema, &arg.ty, &mut visiting, fed),
        );
    }
    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String(JSON_SCHEMA_DRAFT_2020_12.to_owned()),
    );
    root.insert("title".to_owned(), Value::String(format!("{op_name}Args")));
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("properties".to_owned(), Value::Object(props));
    if !req.is_empty() {
        root.insert("required".to_owned(), Value::Array(req));
    }
    Value::Object(root)
}

fn build_type_json_schema(schema: &Schema, type_name: &str, fed: &FederationMetadata) -> Value {
    let mut visiting = BTreeSet::new();
    let mut v = named_type_to_json_schema(schema, type_name, &mut visiting, fed);
    if let Value::Object(ref mut m) = v {
        m.insert(
            "$schema".to_owned(),
            Value::String(JSON_SCHEMA_DRAFT_2020_12.to_owned()),
        );
    }
    v
}

fn ast_type_to_json_schema(
    schema: &Schema,
    ty: &AstType,
    visiting: &mut BTreeSet<String>,
    fed: &FederationMetadata,
) -> Value {
    match ty {
        AstType::Named(n) | AstType::NonNullNamed(n) => {
            named_type_to_json_schema(schema, n.as_str(), visiting, fed)
        }
        AstType::List(inner) | AstType::NonNullList(inner) => {
            json!({
                "type": "array",
                "items": ast_type_to_json_schema(schema, inner, visiting, fed),
            })
        }
    }
}

fn named_type_to_json_schema(
    schema: &Schema,
    name: &str,
    visiting: &mut BTreeSet<String>,
    fed: &FederationMetadata,
) -> Value {
    if fed.inaccessible_types.contains(name) {
        return json!({ "type": "object" });
    }
    match name {
        "String" | "ID" => json!({ "type": "string" }),
        "Int" => json!({ "type": "integer" }),
        "Float" => json!({ "type": "number" }),
        "Boolean" => json!({ "type": "boolean" }),
        "JSON" => json!({ "type": "object" }),
        other => match schema.types.get(other) {
            Some(ExtendedType::Scalar(_)) => json!({ "type": "string" }),
            Some(ExtendedType::Enum(e)) => {
                let vals: Vec<Value> = e
                    .values
                    .keys()
                    .filter(|k| {
                        !fed.inaccessible_enum_values
                            .contains(&(other.to_owned(), k.to_string()))
                    })
                    .map(|k| Value::String(k.to_string()))
                    .collect();
                json!({ "type": "string", "enum": vals })
            }
            Some(ExtendedType::InputObject(inp)) => {
                if !visiting.insert(other.to_owned()) {
                    return json!({ "type": "object" });
                }
                let mut props = Map::new();
                for f in inp.fields.values() {
                    if is_field_hidden(other, f.name.as_str(), &f.ty, fed) {
                        continue;
                    }
                    props.insert(
                        f.name.to_string(),
                        ast_type_to_json_schema(schema, &f.ty, visiting, fed),
                    );
                }
                visiting.remove(other);
                json!({ "type": "object", "properties": props })
            }
            Some(ExtendedType::Object(obj)) => {
                if !visiting.insert(other.to_owned()) {
                    return json!({ "type": "object" });
                }
                let mut props = Map::new();
                for f in obj.fields.values() {
                    if is_field_hidden(other, f.name.as_str(), &f.ty, fed) {
                        continue;
                    }
                    props.insert(
                        f.name.to_string(),
                        ast_type_to_json_schema(schema, &f.ty, visiting, fed),
                    );
                }
                visiting.remove(other);
                json!({ "type": "object", "properties": props })
            }
            _ => json!({ "type": "object" }),
        },
    }
}

/// Renders an upstream GraphQL `__schema` introspection JSON payload into SDL text (`spec/09-compat.md` §5.4).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` / `UPSTREAM_ERROR` if the JSON lacks `__schema.types`.
pub fn introspection_to_sdl(val: &Value) -> NgcResult<String> {
    let schema_obj = val
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| val.get("__schema"))
        .unwrap_or(val);

    let types_arr = schema_obj
        .get("types")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "introspection JSON missing `__schema.types` array",
            )
        })?;

    let q_name = schema_obj
        .get("queryType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("Query");
    let m_name = schema_obj
        .get("mutationType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);
    let s_name = schema_obj
        .get("subscriptionType")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str);

    let mut out = String::new();
    let mut needs_schema_block = false;
    if q_name != "Query"
        || m_name.is_some_and(|n| n != "Mutation")
        || s_name.is_some_and(|n| n != "Subscription")
    {
        needs_schema_block = true;
    }
    if needs_schema_block {
        out.push_str("schema {\n");
        out.push_str(&format!("  query: {q_name}\n"));
        if let Some(m) = m_name {
            out.push_str(&format!("  mutation: {m}\n"));
        }
        if let Some(s) = s_name {
            out.push_str(&format!("  subscription: {s}\n"));
        }
        out.push_str("}\n\n");
    }

    for ty in types_arr {
        let Some(name) = ty.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.starts_with("__") || BUILTIN_SCALARS.contains(&name) {
            continue;
        }
        let kind = ty.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "SCALAR" => {
                out.push_str(&format!("scalar {name}\n\n"));
            }
            "ENUM" => {
                let vals = ty
                    .get("enumValues")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.get("name").and_then(Value::as_str))
                            .map(|n| format!("  {n}"))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !vals.is_empty() {
                    out.push_str(&format!("enum {name} {{\n{}\n}}\n\n", vals.join("\n")));
                }
            }
            "UNION" => {
                let members = ty
                    .get("possibleTypes")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| m.get("name").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !members.is_empty() {
                    out.push_str(&format!("union {name} = {}\n\n", members.join(" | ")));
                }
            }
            "INPUT_OBJECT" => {
                let fields = ty
                    .get("inputFields")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|f| {
                                let fnm = f.get("name").and_then(Value::as_str)?;
                                let fty = render_introspection_type_ref(f.get("type")?).ok()?;
                                Some(format!("  {fnm}: {fty}"))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !fields.is_empty() {
                    out.push_str(&format!("input {name} {{\n{}\n}}\n\n", fields.join("\n")));
                }
            }
            "INTERFACE" | "OBJECT" => {
                let kw = if kind == "INTERFACE" {
                    "interface"
                } else {
                    "type"
                };
                let impls = ty
                    .get("interfaces")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|i| i.get("name").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                    })
                    .filter(|v| !v.is_empty())
                    .map_or_else(String::new, |v| format!(" implements {}", v.join(" & ")));
                let fields = ty
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|f| {
                                let fnm = f.get("name").and_then(Value::as_str)?;
                                let fty = render_introspection_type_ref(f.get("type")?).ok()?;
                                let args = f
                                    .get("args")
                                    .and_then(Value::as_array)
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|arg| {
                                                let anm =
                                                    arg.get("name").and_then(Value::as_str)?;
                                                let aty =
                                                    render_introspection_type_ref(arg.get("type")?)
                                                        .ok()?;
                                                Some(format!("{anm}: {aty}"))
                                            })
                                            .collect::<Vec<_>>()
                                    })
                                    .filter(|v| !v.is_empty())
                                    .map_or_else(String::new, |v| format!("({})", v.join(", ")));
                                Some(format!("  {fnm}{args}: {fty}"))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !fields.is_empty() {
                    out.push_str(&format!(
                        "{kw} {name}{impls} {{\n{}\n}}\n\n",
                        fields.join("\n")
                    ));
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn render_introspection_type_ref(t: &Value) -> NgcResult<String> {
    let kind = t.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "NON_NULL" => {
            let inner = t.get("ofType").ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "introspection NON_NULL type missing ofType",
                )
            })?;
            Ok(format!("{}!", render_introspection_type_ref(inner)?))
        }
        "LIST" => {
            let inner = t.get("ofType").ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "introspection LIST type missing ofType",
                )
            })?;
            Ok(format!("[{}]", render_introspection_type_ref(inner)?))
        }
        _ => t
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "introspection named type missing `name`",
                )
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gap_proto::ngc::v1::OpKind;

    // spec: GQLX-003
    #[test]
    fn federation_v2_directives_inaccessible_hiding_and_safety_annotations() {
        let sdl = r#"
            extend schema
              @link(
                url: "https://specs.apollo.dev/federation/v2.3",
                import: [
                  "@key", "@shareable", "@external", "@provides", "@requires",
                  "@override", "@inaccessible", "@tag"
                ]
              )

            directive @pii(kind: String) on FIELD_DEFINITION | ARGUMENT_DEFINITION
            directive @sideEffect(level: String!) on FIELD_DEFINITION

            enum OrderState {
              OPEN
              CLOSED
              INTERNAL_AUDIT @inaccessible
            }

            type InternalAuditRecord @inaccessible {
              secretNote: String!
            }

            type Customer @key(fields: "id") @shareable @tag(name: "core-entity") {
              id: ID!
              email: String! @external @pii(kind: "email")
              displayName: String! @shareable @override(from: "legacy-crm")
              internalFlag: String @inaccessible
              secretRecord: InternalAuditRecord
            }

            type Order @key(fields: "id org { id }") @key(fields: "sku", resolvable: false) {
              id: ID!
              sku: String!
              customer: Customer! @provides(fields: "email")
              riskScore: Float! @requires(fields: "customer { email }") @tag(name: "risk")
              state: OrderState!
            }

            type Query {
              order(id: ID!, hiddenFilter: String @inaccessible): Order
              secretQuery: InternalAuditRecord
              hiddenOp: String @inaccessible
            }

            type Mutation {
              cancelOrder(id: ID!): Order @sideEffect(level: "irreversible")
              nukeHidden(id: ID!): Boolean @inaccessible
            }

            type Subscription {
              orderUpdated(id: ID!): Order @tag(name: "realtime")
              internalStream: InternalAuditRecord
            }
        "#;

        let bundle = build_bundle_from_sdl(sdl, &GraphqlConfig::default())
            .expect("Fed v2 SDL with @link must normalize cleanly");

        // All Fed v2 directives extracted without dropping metadata.
        let order_keys = bundle
            .federation
            .keys_by_type
            .get("Order")
            .expect("Order @key directives");
        assert_eq!(order_keys.len(), 2);
        assert_eq!(
            order_keys[0].fields,
            vec!["id".to_owned(), "org".to_owned()]
        );
        assert!(order_keys[0].resolvable);
        assert_eq!(order_keys[1].fields, vec!["sku".to_owned()]);
        assert!(!order_keys[1].resolvable);

        assert!(bundle.federation.shareable_types.contains("Customer"));
        assert!(
            bundle
                .federation
                .shareable_fields
                .contains(&("Customer".to_owned(), "displayName".to_owned()))
        );
        assert!(
            bundle
                .federation
                .external_fields
                .contains(&("Customer".to_owned(), "email".to_owned()))
        );
        assert_eq!(
            bundle
                .federation
                .override_fields
                .get(&("Customer".to_owned(), "displayName".to_owned()))
                .map(String::as_str),
            Some("legacy-crm")
        );
        assert_eq!(
            bundle
                .federation
                .provides_fields
                .get(&("Order".to_owned(), "customer".to_owned())),
            Some(&vec!["email".to_owned()])
        );
        assert_eq!(
            bundle
                .federation
                .requires_fields
                .get(&("Order".to_owned(), "riskScore".to_owned())),
            Some(&vec!["customer".to_owned()])
        );
        assert_eq!(
            bundle.federation.tags_by_type.get("Customer"),
            Some(&vec!["core-entity".to_owned()])
        );
        assert_eq!(
            bundle
                .federation
                .tags_by_field
                .get(&("Order".to_owned(), "riskScore".to_owned())),
            Some(&vec!["risk".to_owned()])
        );

        // Safety annotations preserved.
        assert_eq!(
            bundle
                .federation
                .pii_fields
                .get(&("Customer".to_owned(), "email".to_owned())),
            Some(&Some("email".to_owned()))
        );
        assert!(bundle.schema_sdl.contains("@pii"));
        assert!(bundle.schema_sdl.contains("@sideEffect"));

        let cancel_desc = bundle
            .descriptors
            .iter()
            .find(|d| d.name == "cancelOrder")
            .expect("cancelOrder descriptor");
        assert!(!cancel_desc.idempotent_hint);
        assert_eq!(
            cancel_desc.side_effect_hint,
            gap_proto::ngc::v1::SideEffectHint::SeIrreversible as i32
        );

        // `@inaccessible` elements hidden fail-closed everywhere.
        assert!(bundle.is_type_inaccessible("InternalAuditRecord"));
        assert!(bundle.is_field_inaccessible("Customer", "internalFlag"));
        assert!(bundle.is_field_inaccessible("Customer", "secretRecord"));
        assert!(!bundle.operations.contains_key("hiddenOp"));
        assert!(!bundle.operations.contains_key("secretQuery"));
        assert!(!bundle.operations.contains_key("nukeHidden"));
        assert!(!bundle.operations.contains_key("internalStream"));
        assert!(!bundle.schema_sdl.contains("InternalAuditRecord"));
        assert!(!bundle.schema_sdl.contains("internalFlag"));
        assert!(!bundle.schema_sdl.contains("INTERNAL_AUDIT"));
        assert!(!bundle.schema_sdl.contains("hiddenFilter"));

        // Subscription root operation captured.
        assert_eq!(
            bundle.upstream_subscription_root.as_deref(),
            Some("Subscription")
        );
        let sub_op = bundle
            .operations
            .get("orderUpdated")
            .expect("orderUpdated subscription extracted");
        assert_eq!(sub_op.kind, OpKind::Subscription);
        assert!(bundle.schema_sdl.contains("orderUpdated("));
    }
}
