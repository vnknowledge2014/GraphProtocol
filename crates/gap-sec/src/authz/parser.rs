//! Pure-Rust Cedar policy lexer, parser, and schema-checked AST (`SEC-020`..`SEC-022`).

use std::collections::BTreeSet;
use std::fmt;

use gap_core::error::{ErrorCode, GapError, GapResult};

use super::schema::{AuthzAction, CedarSchema, SchemaAttrType};

/// Policy statement effect (`permit` or `forbid`; `SEC-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// Grants access when matched unless overridden by an explicit `forbid`.
    Permit,
    /// Explicitly denies access; always overrides every matching `permit`.
    Forbid,
}

/// Entity reference (`Type::"id"`, e.g. `Group::"agents-readonly"` or `Action::"Mutate"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntityUid {
    /// Entity type name (`Group`, `Action`, `Principal`, etc.).
    pub entity_type: String,
    /// Entity identifier string.
    pub id: String,
}

/// Principal scope constraint in a Cedar policy head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalConstraint {
    /// Unconstrained (`principal`).
    Any,
    /// Exact match (`principal == Type::"id"`).
    Eq(EntityUid),
    /// Group / hierarchy membership (`principal in Group::"id"`).
    In(EntityUid),
}

/// Action scope constraint in a Cedar policy head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionConstraint {
    /// Unconstrained (`action`).
    Any,
    /// Exact match (`action == Action::"Name"`).
    Eq(AuthzAction),
    /// Set membership (`action in [Action::"A", Action::"B"]`).
    In(Vec<AuthzAction>),
}

/// Resource scope constraint in a Cedar policy head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceConstraint {
    /// Unconstrained (`resource`).
    Any,
    /// Exact match (`resource == Type::"id"`).
    Eq(EntityUid),
    /// Ancestor/branch membership (`resource in Type::"id"`).
    In(EntityUid),
    /// Entity type restriction (`resource is Type`).
    IsType(String),
}

/// Optional condition clause kind (`when { ... }` or `unless { ... }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClauseKind {
    /// Matches when expression evaluates to `true`.
    When,
    /// Matches when expression evaluates to `false`.
    Unless,
}

/// Literal scalar/set value inside a Cedar expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Literal {
    /// Boolean literal (`true` / `false`).
    Bool(bool),
    /// 64-bit signed integer literal.
    Long(i64),
    /// UTF-8 string literal.
    String(String),
    /// Entity UID (`Type::"id"`).
    Entity(EntityUid),
}

/// Root object of an attribute path (`principal`, `resource`, or `context`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrRoot {
    /// Immediate or delegated principal entity.
    Principal,
    /// Target resource entity.
    Resource,
    /// Request evaluation context.
    Context,
}

/// Comparison operators supported in Cedar policy conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

/// Compiled Cedar `like` wildcard pattern (`*` matches 0+ chars, `\*` matches literal `*`; `FLOW-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LikePattern {
    has_wildcard: bool,
    leading: String,
    middles: Vec<String>,
    trailing: String,
}

impl LikePattern {
    /// Matches `input` in deterministic `O(N + M)` time with zero backtracking (`FLOW-007`).
    #[must_use]
    pub fn matches(&self, input: &str) -> bool {
        if !self.has_wildcard {
            return input == self.leading;
        }
        let Some(rest) = input.strip_prefix(&self.leading) else {
            return false;
        };
        let Some(mut rest) = rest.strip_suffix(&self.trailing) else {
            return false;
        };
        for mid in &self.middles {
            let Some(pos) = rest.find(mid.as_str()) else {
                return false;
            };
            rest = &rest[pos + mid.len()..];
        }
        true
    }
}

/// Cedar boolean/value condition AST node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// Literal value.
    Literal(Literal),
    /// Explicit set literal (`[...]`).
    Set(Vec<Expr>),
    /// Attribute access (`principal.tenant`, `resource.sideEffect`, `context.riskScore`).
    Attr {
        /// Root object.
        root: AttrRoot,
        /// Attribute name.
        attr: String,
    },
    /// Bare entity reference (`principal` or `resource`, e.g. `resource in Branch::"b"`).
    RootEntity(AttrRoot),
    /// Attribute presence predicate (`principal has attr` or `resource has attr`).
    Has {
        /// Root entity (`principal` or `resource`).
        root: AttrRoot,
        /// Attribute name.
        attr: String,
    },
    /// Logical negation (`!expr`).
    Not(Box<Expr>),
    /// Logical conjunction (`lhs && rhs`).
    And(Box<Expr>, Box<Expr>),
    /// Logical disjunction (`lhs || rhs`).
    Or(Box<Expr>, Box<Expr>),
    /// Binary comparison.
    Cmp {
        /// Comparison operator.
        op: CmpOp,
        /// Left-hand expression.
        lhs: Box<Expr>,
        /// Right-hand expression.
        rhs: Box<Expr>,
    },
    /// Membership check (`lhs in rhs`).
    In {
        /// Left-hand expression.
        lhs: Box<Expr>,
        /// Right-hand set/hierarchy expression.
        rhs: Box<Expr>,
    },
    /// Set `.contains(item)` predicate.
    Contains {
        /// Target set expression.
        target: Box<Expr>,
        /// Candidate element expression.
        item: Box<Expr>,
    },
    /// String `.startsWith(prefix)` predicate.
    StartsWith {
        /// Target string expression.
        target: Box<Expr>,
        /// Prefix string expression.
        prefix: Box<Expr>,
    },
    /// Wildcard pattern match (`lhs like "pattern"`; `FLOW-007`).
    Like {
        /// Left-hand string expression.
        lhs: Box<Expr>,
        /// Compiled linear-time wildcard pattern.
        pattern: LikePattern,
    },
}

/// Parsed single Cedar policy (`SEC-020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Policy identifier (`@id("...")` annotation or synthesized deterministic ID).
    pub id: String,
    /// `permit` or `forbid`.
    pub effect: Effect,
    /// Principal scope constraint.
    pub principal: PrincipalConstraint,
    /// Action scope constraint.
    pub action: ActionConstraint,
    /// Resource scope constraint.
    pub resource: ResourceConstraint,
    /// Optional `when` / `unless` condition clauses in source order.
    pub clauses: Vec<(ClauseKind, Expr)>,
}

/// Parses and validates Cedar policies against `schema` (`SEC-020`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] on syntax errors, unclosed quotes/delimiters,
/// unknown actions/entities, or attributes absent from `schema`.
pub fn parse_and_validate_policies(raw: &str, schema: &CedarSchema) -> GapResult<Vec<Policy>> {
    let tokens = tokenize(raw)?;
    let mut parser = Parser { tokens, pos: 0 };
    let mut policies = Vec::new();
    let mut idx = 0_usize;
    while !parser.at_end() {
        let mut pol = parser.parse_policy(idx)?;
        validate_policy(&pol, schema)?;
        if pol.id.is_empty() {
            pol.id = format!("policy#{idx}");
        }
        policies.push(pol);
        idx += 1;
    }
    Ok(policies)
}

fn validate_policy(policy: &Policy, schema: &CedarSchema) -> GapResult<()> {
    match &policy.principal {
        PrincipalConstraint::Any => {}
        PrincipalConstraint::Eq(uid) => {
            if uid.entity_type != "Principal" {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "invalid principal equality entity type `{}`",
                        uid.entity_type
                    ),
                ));
            }
        }
        PrincipalConstraint::In(uid) => {
            let allowed = schema.self_and_ancestors("Principal");
            if !allowed.contains(&uid.entity_type) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("principal cannot be `in` entity type `{}`", uid.entity_type),
                ));
            }
        }
    }
    match &policy.action {
        ActionConstraint::Any => {}
        ActionConstraint::Eq(act) => {
            if !schema.has_action(act.as_str()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("action `{}` is not declared in schema", act.as_str()),
                ));
            }
        }
        ActionConstraint::In(acts) => {
            for act in acts {
                if !schema.has_action(act.as_str()) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("action `{}` is not declared in schema", act.as_str()),
                    ));
                }
            }
        }
    }
    match &policy.resource {
        ResourceConstraint::Any => {}
        ResourceConstraint::Eq(uid) => {
            if !schema.is_resource_entity(&uid.entity_type) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unknown or non-resource entity type `{}`", uid.entity_type),
                ));
            }
        }
        ResourceConstraint::In(uid) => {
            if !schema.is_resource_entity(&uid.entity_type) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("resource cannot be `in` entity type `{}`", uid.entity_type),
                ));
            }
        }
        ResourceConstraint::IsType(ty) => {
            if !schema.is_resource_entity(ty) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unknown or non-resource type `{ty}`"),
                ));
            }
        }
    }
    for (_, expr) in &policy.clauses {
        let ty = infer_expr_type(expr, policy, schema)?;
        if ty != ExprType::Bool {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("Cedar policy `when`/`unless` clause must evaluate to Bool, got {ty:?}"),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SetElemKind {
    Empty,
    Bool,
    Long,
    String,
    Entity(BTreeSet<String>),
    ResourceWildcard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExprType {
    Bool,
    Long,
    String,
    Set(SetElemKind),
    Principal,
    ResourceAny,
    Entity(String),
}

impl From<SchemaAttrType> for ExprType {
    fn from(ty: SchemaAttrType) -> Self {
        match ty {
            SchemaAttrType::String => Self::String,
            SchemaAttrType::Long => Self::Long,
            SchemaAttrType::Bool => Self::Bool,
            SchemaAttrType::SetString => Self::Set(SetElemKind::String),
        }
    }
}

enum AllowedInTargets {
    ExactOrAncestors(BTreeSet<String>),
    AnyResourceEntity,
}

impl AllowedInTargets {
    fn allows(&self, rhs_entity_type: &str, schema: &CedarSchema) -> bool {
        match self {
            Self::ExactOrAncestors(allowed) => allowed.contains(rhs_entity_type),
            Self::AnyResourceEntity => schema.is_resource_entity(rhs_entity_type),
        }
    }

    fn allows_any_resource(&self, schema: &CedarSchema) -> bool {
        match self {
            Self::AnyResourceEntity => true,
            Self::ExactOrAncestors(allowed) => {
                allowed.iter().any(|ty| schema.is_resource_entity(ty))
            }
        }
    }
}

fn infer_expr_type(expr: &Expr, policy: &Policy, schema: &CedarSchema) -> GapResult<ExprType> {
    match expr {
        Expr::Literal(Literal::Bool(_)) => Ok(ExprType::Bool),
        Expr::Literal(Literal::Long(_)) => Ok(ExprType::Long),
        Expr::Literal(Literal::String(_)) => Ok(ExprType::String),
        Expr::Literal(Literal::Entity(uid)) => {
            if !schema.has_entity(&uid.entity_type) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unknown entity type `{}` in expression", uid.entity_type),
                ));
            }
            Ok(ExprType::Entity(uid.entity_type.clone()))
        }
        Expr::Set(items) => {
            if items.is_empty() {
                return Ok(ExprType::Set(SetElemKind::Empty));
            }
            let mut elem_kind: Option<SetElemKind> = None;
            for item in items {
                let item_ty = infer_expr_type(item, policy, schema)?;
                let item_kind = match item_ty {
                    ExprType::Bool => SetElemKind::Bool,
                    ExprType::Long => SetElemKind::Long,
                    ExprType::String => SetElemKind::String,
                    ExprType::Entity(ty) => SetElemKind::Entity(BTreeSet::from([ty])),
                    ExprType::Principal => {
                        SetElemKind::Entity(BTreeSet::from(["Principal".to_owned()]))
                    }
                    ExprType::ResourceAny => SetElemKind::ResourceWildcard,
                    ExprType::Set(_) => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "nested sets are not supported in Cedar expressions",
                        ));
                    }
                };
                match (&mut elem_kind, item_kind) {
                    (None, k) => elem_kind = Some(k),
                    (Some(SetElemKind::Bool), SetElemKind::Bool)
                    | (Some(SetElemKind::Long), SetElemKind::Long)
                    | (Some(SetElemKind::String), SetElemKind::String)
                    | (Some(SetElemKind::ResourceWildcard), SetElemKind::ResourceWildcard) => {}
                    (Some(SetElemKind::Entity(existing)), SetElemKind::Entity(new_tys)) => {
                        existing.extend(new_tys);
                    }
                    (Some(SetElemKind::ResourceWildcard), SetElemKind::Entity(new_tys))
                        if new_tys.iter().all(|t| schema.is_resource_entity(t)) => {}
                    (Some(SetElemKind::Entity(existing)), SetElemKind::ResourceWildcard)
                        if existing.iter().all(|t| schema.is_resource_entity(t)) =>
                    {
                        elem_kind = Some(SetElemKind::ResourceWildcard);
                    }
                    _ => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "heterogeneous element types in Cedar set literal",
                        ));
                    }
                }
            }
            Ok(ExprType::Set(elem_kind.unwrap_or(SetElemKind::Empty)))
        }
        Expr::Attr { root, attr } => {
            let attr_ty = match root {
                AttrRoot::Principal => schema.principal_attrs.get(attr),
                AttrRoot::Resource => match &policy.resource {
                    ResourceConstraint::IsType(ty) => {
                        schema.entities.get(ty).and_then(|attrs| attrs.get(attr))
                    }
                    ResourceConstraint::Eq(uid) => schema
                        .entities
                        .get(&uid.entity_type)
                        .and_then(|attrs| attrs.get(attr)),
                    ResourceConstraint::Any | ResourceConstraint::In(_) => {
                        schema.resource_attrs.get(attr)
                    }
                },
                AttrRoot::Context => schema.context_attrs.get(attr),
            };
            let Some(&expected) = attr_ty else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("attribute `{root}.{attr}` is not declared in Cedar schema"),
                ));
            };
            Ok(ExprType::from(expected))
        }
        Expr::RootEntity(AttrRoot::Principal) => Ok(ExprType::Principal),
        Expr::RootEntity(AttrRoot::Resource) => match &policy.resource {
            ResourceConstraint::IsType(ty) => Ok(ExprType::Entity(ty.clone())),
            ResourceConstraint::Eq(uid) => Ok(ExprType::Entity(uid.entity_type.clone())),
            ResourceConstraint::Any | ResourceConstraint::In(_) => Ok(ExprType::ResourceAny),
        },
        Expr::RootEntity(AttrRoot::Context) => Err(GapError::new(
            ErrorCode::ValidationError,
            "`context` is a record, not an entity reference",
        )),
        Expr::Has { root, attr } => {
            let valid = match root {
                AttrRoot::Principal => schema.principal_attrs.contains_key(attr),
                AttrRoot::Resource => schema.resource_attrs.contains_key(attr),
                AttrRoot::Context => schema.context_attrs.contains_key(attr),
            };
            if !valid {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("attribute `{root}.{attr}` is not declared in Cedar schema"),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::Not(inner) => {
            let inner_ty = infer_expr_type(inner, policy, schema)?;
            if inner_ty != ExprType::Bool {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("logical negation `!` requires Bool operand, got {inner_ty:?}"),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::And(lhs, rhs) | Expr::Or(lhs, rhs) => {
            let lt = infer_expr_type(lhs, policy, schema)?;
            let rt = infer_expr_type(rhs, policy, schema)?;
            if lt != ExprType::Bool || rt != ExprType::Bool {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "logical boolean operator requires Bool operands, got {lt:?} and {rt:?}"
                    ),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::Cmp { op, lhs, rhs } => {
            let lt = infer_expr_type(lhs, policy, schema)?;
            let rt = infer_expr_type(rhs, policy, schema)?;
            match op {
                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                    if lt != ExprType::Long || rt != ExprType::Long {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "ordered comparison requires Long operands on both sides, got {lt:?} and {rt:?}"
                            ),
                        ));
                    }
                }
                CmpOp::Eq | CmpOp::Ne => {
                    if !types_eq_compatible(&lt, &rt, schema) {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("type mismatch comparing {lt:?} with {rt:?}"),
                        ));
                    }
                }
            }
            Ok(ExprType::Bool)
        }
        Expr::In { lhs, rhs } => {
            let lt = infer_expr_type(lhs, policy, schema)?;
            let rt = infer_expr_type(rhs, policy, schema)?;
            let allowed = match lt {
                ExprType::Principal => {
                    AllowedInTargets::ExactOrAncestors(schema.self_and_ancestors("Principal"))
                }
                ExprType::Entity(ref ty) => {
                    AllowedInTargets::ExactOrAncestors(schema.self_and_ancestors(ty))
                }
                ExprType::ResourceAny => AllowedInTargets::AnyResourceEntity,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("left-hand side of `in` must be an entity, got {other:?}"),
                    ));
                }
            };
            let ok = match rt {
                ExprType::Principal => allowed.allows("Principal", schema),
                ExprType::Entity(ref ty) => allowed.allows(ty, schema),
                ExprType::ResourceAny => allowed.allows_any_resource(schema),
                ExprType::Set(SetElemKind::Empty) => true,
                ExprType::Set(SetElemKind::Entity(ref tys)) => {
                    !tys.is_empty() && tys.iter().all(|ty| allowed.allows(ty, schema))
                }
                ExprType::Set(SetElemKind::ResourceWildcard) => allowed.allows_any_resource(schema),
                _ => false,
            };
            if !ok {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid `in` operand types: {lt:?} in {rt:?}"),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::Contains { target, item } => {
            let tt = infer_expr_type(target, policy, schema)?;
            let it = infer_expr_type(item, policy, schema)?;
            let ok = match tt {
                ExprType::Set(SetElemKind::Empty) => !matches!(it, ExprType::Set(_)),
                ExprType::Set(SetElemKind::Bool) => it == ExprType::Bool,
                ExprType::Set(SetElemKind::Long) => it == ExprType::Long,
                ExprType::Set(SetElemKind::String) => it == ExprType::String,
                ExprType::Set(SetElemKind::Entity(ref tys)) => match it {
                    ExprType::Entity(ref ty) => tys.contains(ty),
                    ExprType::Principal => tys.contains("Principal"),
                    ExprType::ResourceAny => tys.iter().any(|t| schema.is_resource_entity(t)),
                    _ => false,
                },
                ExprType::Set(SetElemKind::ResourceWildcard) => match it {
                    ExprType::ResourceAny => true,
                    ExprType::Entity(ref ty) => schema.is_resource_entity(ty),
                    _ => false,
                },
                _ => false,
            };
            if !ok {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid `.contains(...)` operand types: {tt:?}.contains({it:?})"),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::StartsWith { target, prefix } => {
            let tt = infer_expr_type(target, policy, schema)?;
            let pt = infer_expr_type(prefix, policy, schema)?;
            if tt != ExprType::String || pt != ExprType::String {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "`.startsWith(...)` requires String target and prefix, got {tt:?} and {pt:?}"
                    ),
                ));
            }
            Ok(ExprType::Bool)
        }
        Expr::Like { lhs, .. } => {
            let lt = infer_expr_type(lhs, policy, schema)?;
            if lt != ExprType::String {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("`like` requires String left-hand operand, got {lt:?}"),
                ));
            }
            Ok(ExprType::Bool)
        }
    }
}

fn types_eq_compatible(lhs: &ExprType, rhs: &ExprType, schema: &CedarSchema) -> bool {
    match (lhs, rhs) {
        (ExprType::Bool, ExprType::Bool)
        | (ExprType::Long, ExprType::Long)
        | (ExprType::String, ExprType::String)
        | (ExprType::Principal, ExprType::Principal)
        | (ExprType::ResourceAny, ExprType::ResourceAny) => true,
        (ExprType::Principal, ExprType::Entity(ty))
        | (ExprType::Entity(ty), ExprType::Principal) => ty == "Principal",
        (ExprType::ResourceAny, ExprType::Entity(ty))
        | (ExprType::Entity(ty), ExprType::ResourceAny) => schema.is_resource_entity(ty),
        (ExprType::Entity(a), ExprType::Entity(b)) => a == b,
        (ExprType::Set(a), ExprType::Set(b)) => set_kinds_eq_compatible(a, b, schema),
        _ => false,
    }
}

fn set_kinds_eq_compatible(a: &SetElemKind, b: &SetElemKind, schema: &CedarSchema) -> bool {
    match (a, b) {
        (SetElemKind::Empty, _) | (_, SetElemKind::Empty) => true,
        (SetElemKind::Bool, SetElemKind::Bool)
        | (SetElemKind::Long, SetElemKind::Long)
        | (SetElemKind::String, SetElemKind::String)
        | (SetElemKind::ResourceWildcard, SetElemKind::ResourceWildcard) => true,
        (SetElemKind::Entity(ta), SetElemKind::Entity(tb)) => ta.iter().any(|x| tb.contains(x)),
        (SetElemKind::ResourceWildcard, SetElemKind::Entity(tys))
        | (SetElemKind::Entity(tys), SetElemKind::ResourceWildcard) => {
            tys.iter().any(|t| schema.is_resource_entity(t))
        }
        _ => false,
    }
}

impl fmt::Display for AttrRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Principal => f.write_str("principal"),
            Self::Resource => f.write_str("resource"),
            Self::Context => f.write_str("context"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    String { value: String, raw: String },
    Int(i64),
    At,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    ColonColon,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Bang,
}

fn tokenize(raw: &str) -> GapResult<Vec<Token>> {
    let mut tokens = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'@' => {
                tokens.push(Token::At);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b':' if bytes.get(i + 1) == Some(&b':') => {
                tokens.push(Token::ColonColon);
                i += 2;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::EqEq);
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::BangEq);
                i += 2;
            }
            b'!' => {
                tokens.push(Token::Bang);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Le);
                i += 2;
            }
            b'<' => {
                tokens.push(Token::Lt);
                i += 1;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Ge);
                i += 2;
            }
            b'>' => {
                tokens.push(Token::Gt);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                tokens.push(Token::AndAnd);
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                tokens.push(Token::OrOr);
                i += 2;
            }
            b'"' => {
                i += 1;
                let raw_start = i;
                let mut raw_end = i;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = raw[i..].chars().next().ok_or_else(|| {
                        GapError::new(ErrorCode::ValidationError, "invalid UTF-8 in policy string")
                    })?;
                    i += ch.len_utf8();
                    if ch == '"' {
                        raw_end = i - 1;
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        let esc = raw[i..].chars().next().ok_or_else(|| {
                            GapError::new(ErrorCode::ValidationError, "unterminated string escape")
                        })?;
                        i += esc.len_utf8();
                        match esc {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            other => s.push(other),
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "unterminated string literal in Cedar policy",
                    ));
                }
                tokens.push(Token::String {
                    value: s,
                    raw: raw[raw_start..raw_end].to_owned(),
                });
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let num_str = &raw[start..i];
                let val = num_str.parse::<i64>().map_err(|_| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("invalid integer `{num_str}` in Cedar policy"),
                    )
                })?;
                tokens.push(Token::Int(val));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Ident(raw[start..i].to_owned()));
            }
            _ => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "unexpected character `{}` in Cedar policy",
                        raw[i..].chars().next().unwrap_or('?')
                    ),
                ));
            }
        }
    }
    Ok(tokens)
}

const MAX_EXPR_DEPTH: usize = 64;

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn at_end(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> GapResult<Token> {
        let tok = self.tokens.get(self.pos).cloned().ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "unexpected end of Cedar policy")
        })?;
        self.pos += 1;
        Ok(tok)
    }

    fn expect(&mut self, expected: &Token) -> GapResult<()> {
        let tok = self.next()?;
        if &tok != expected {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unexpected Cedar token `{tok:?}`, expected `{expected:?}`"),
            ));
        }
        Ok(())
    }

    fn expect_ident(&mut self, expected: &str) -> GapResult<()> {
        match self.next()? {
            Token::Ident(ref s) if s == expected => Ok(()),
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("expected identifier `{expected}`, got `{other:?}`"),
            )),
        }
    }

    fn parse_policy(&mut self, idx: usize) -> GapResult<Policy> {
        let mut id = String::new();
        while matches!(self.peek(), Some(Token::At)) {
            self.next()?;
            let ann = match self.next()? {
                Token::Ident(name) => name,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("expected annotation name, got `{other:?}`"),
                    ));
                }
            };
            self.expect(&Token::LParen)?;
            let val = match self.next()? {
                Token::String { value: s, .. } => s,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("expected annotation string value, got `{other:?}`"),
                    ));
                }
            };
            self.expect(&Token::RParen)?;
            if ann == "id" {
                id = val;
            }
        }

        let effect = match self.next()? {
            Token::Ident(ref kw) if kw == "permit" => Effect::Permit,
            Token::Ident(ref kw) if kw == "forbid" => Effect::Forbid,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("expected `permit` or `forbid`, got `{other:?}`"),
                ));
            }
        };

        self.expect(&Token::LParen)?;
        let principal = self.parse_principal_constraint()?;
        self.expect(&Token::Comma)?;
        let action = self.parse_action_constraint()?;
        self.expect(&Token::Comma)?;
        let resource = self.parse_resource_constraint()?;
        self.expect(&Token::RParen)?;

        let mut clauses = Vec::new();
        while let Some(Token::Ident(kw)) = self.peek().cloned() {
            let kind = match kw.as_str() {
                "when" => ClauseKind::When,
                "unless" => ClauseKind::Unless,
                _ => break,
            };
            self.next()?;
            self.expect(&Token::LBrace)?;
            let expr = self.parse_expr(0)?;
            self.expect(&Token::RBrace)?;
            clauses.push((kind, expr));
        }

        self.expect(&Token::Semi)?;
        if id.is_empty() {
            id = format!("policy#{idx}");
        }
        Ok(Policy {
            id,
            effect,
            principal,
            action,
            resource,
            clauses,
        })
    }

    fn parse_entity_uid(&mut self) -> GapResult<EntityUid> {
        let ty = match self.next()? {
            Token::Ident(s) => s,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("expected entity type, got `{other:?}`"),
                ));
            }
        };
        self.expect(&Token::ColonColon)?;
        let id = match self.next()? {
            Token::String { value: s, .. } => s,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("expected entity string id, got `{other:?}`"),
                ));
            }
        };
        Ok(EntityUid {
            entity_type: ty,
            id,
        })
    }

    fn parse_principal_constraint(&mut self) -> GapResult<PrincipalConstraint> {
        self.expect_ident("principal")?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next()?;
                Ok(PrincipalConstraint::Eq(self.parse_entity_uid()?))
            }
            Some(Token::Ident(kw)) if kw == "in" => {
                self.next()?;
                Ok(PrincipalConstraint::In(self.parse_entity_uid()?))
            }
            _ => Ok(PrincipalConstraint::Any),
        }
    }

    fn parse_action_constraint(&mut self) -> GapResult<ActionConstraint> {
        self.expect_ident("action")?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next()?;
                let uid = self.parse_entity_uid()?;
                if uid.entity_type != "Action" {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "action constraint must reference `Action::\"...\"`",
                    ));
                }
                Ok(ActionConstraint::Eq(AuthzAction::parse(&uid.id)?))
            }
            Some(Token::Ident(kw)) if kw == "in" => {
                self.next()?;
                if matches!(self.peek(), Some(Token::LBracket)) {
                    self.next()?;
                    let mut actions = Vec::new();
                    while !matches!(self.peek(), Some(Token::RBracket)) {
                        let uid = self.parse_entity_uid()?;
                        if uid.entity_type != "Action" {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                "action set must contain `Action::\"...\"` items",
                            ));
                        }
                        actions.push(AuthzAction::parse(&uid.id)?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.next()?;
                        } else {
                            break;
                        }
                    }
                    self.expect(&Token::RBracket)?;
                    Ok(ActionConstraint::In(actions))
                } else {
                    let uid = self.parse_entity_uid()?;
                    if uid.entity_type != "Action" {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            "action constraint must reference `Action::\"...\"`",
                        ));
                    }
                    Ok(ActionConstraint::In(vec![AuthzAction::parse(&uid.id)?]))
                }
            }
            _ => Ok(ActionConstraint::Any),
        }
    }

    fn parse_resource_constraint(&mut self) -> GapResult<ResourceConstraint> {
        self.expect_ident("resource")?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next()?;
                Ok(ResourceConstraint::Eq(self.parse_entity_uid()?))
            }
            Some(Token::Ident(kw)) if kw == "in" => {
                self.next()?;
                Ok(ResourceConstraint::In(self.parse_entity_uid()?))
            }
            Some(Token::Ident(kw)) if kw == "is" => {
                self.next()?;
                match self.next()? {
                    Token::Ident(ty) => Ok(ResourceConstraint::IsType(ty)),
                    other => Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("expected entity type after `resource is`, got `{other:?}`"),
                    )),
                }
            }
            _ => Ok(ResourceConstraint::Any),
        }
    }

    fn parse_expr(&mut self, depth: usize) -> GapResult<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("Cedar expression nesting exceeds maximum depth {MAX_EXPR_DEPTH}"),
            ));
        }
        self.parse_or(depth)
    }

    fn parse_or(&mut self, depth: usize) -> GapResult<Expr> {
        let mut lhs = self.parse_and(depth)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next()?;
            let rhs = self.parse_and(depth)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> GapResult<Expr> {
        let mut lhs = self.parse_cmp(depth)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next()?;
            let rhs = self.parse_cmp(depth)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, depth: usize) -> GapResult<Expr> {
        let lhs = self.parse_unary(depth)?;
        let op = match self.peek() {
            Some(Token::EqEq) => Some(CmpOp::Eq),
            Some(Token::BangEq) => Some(CmpOp::Ne),
            Some(Token::Lt) => Some(CmpOp::Lt),
            Some(Token::Le) => Some(CmpOp::Le),
            Some(Token::Gt) => Some(CmpOp::Gt),
            Some(Token::Ge) => Some(CmpOp::Ge),
            Some(Token::Ident(kw)) if kw == "in" => {
                self.next()?;
                let rhs = self.parse_unary(depth)?;
                return Ok(Expr::In {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                });
            }
            Some(Token::Ident(kw)) if kw == "like" => {
                self.next()?;
                let raw_pattern = match self.next()? {
                    Token::String { raw, .. } => raw,
                    other => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "`like` operator requires a string literal pattern, got `{other:?}`"
                            ),
                        ));
                    }
                };
                let pattern = parse_like_pattern(&raw_pattern)?;
                return Ok(Expr::Like {
                    lhs: Box::new(lhs),
                    pattern,
                });
            }
            _ => None,
        };
        if let Some(cmp_op) = op {
            self.next()?;
            let rhs = self.parse_unary(depth)?;
            Ok(Expr::Cmp {
                op: cmp_op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            })
        } else {
            Ok(lhs)
        }
    }

    fn parse_unary(&mut self, depth: usize) -> GapResult<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("Cedar expression nesting exceeds maximum depth {MAX_EXPR_DEPTH}"),
            ));
        }
        if matches!(self.peek(), Some(Token::Bang)) {
            self.next()?;
            Ok(Expr::Not(Box::new(self.parse_unary(depth + 1)?)))
        } else {
            self.parse_postfix(depth)
        }
    }

    fn parse_postfix(&mut self, depth: usize) -> GapResult<Expr> {
        let mut expr = self.parse_primary(depth)?;
        while matches!(self.peek(), Some(Token::Dot)) {
            self.next()?;
            let method = match self.next()? {
                Token::Ident(s) => s,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("expected attribute/method name after `.`, got `{other:?}`"),
                    ));
                }
            };
            if matches!(self.peek(), Some(Token::LParen)) {
                self.next()?;
                let arg = self.parse_expr(depth + 1)?;
                self.expect(&Token::RParen)?;
                match method.as_str() {
                    "contains" => {
                        expr = Expr::Contains {
                            target: Box::new(expr),
                            item: Box::new(arg),
                        };
                    }
                    "startsWith" => {
                        expr = Expr::StartsWith {
                            target: Box::new(expr),
                            prefix: Box::new(arg),
                        };
                    }
                    other => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("unsupported Cedar method `.{other}(...)`"),
                        ));
                    }
                }
            } else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unexpected nested property `.{method}`"),
                ));
            }
        }
        if matches!(self.peek(), Some(Token::Ident(kw)) if kw == "has") {
            self.next()?;
            let attr = match self.next()? {
                Token::Ident(a) | Token::String { value: a, .. } => a,
                other => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("expected attribute name after `has`, got `{other:?}`"),
                    ));
                }
            };
            let Expr::RootEntity(root) = expr else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`has` operator requires `principal` or `resource` on the left-hand side",
                ));
            };
            expr = Expr::Has { root, attr };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> GapResult<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("Cedar expression nesting exceeds maximum depth {MAX_EXPR_DEPTH}"),
            ));
        }
        match self.next()? {
            Token::LParen => {
                let inner = self.parse_expr(depth + 1)?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Token::LBracket => {
                let mut items = Vec::new();
                while !matches!(self.peek(), Some(Token::RBracket)) {
                    items.push(self.parse_expr(depth + 1)?);
                    if matches!(self.peek(), Some(Token::Comma)) {
                        self.next()?;
                    } else {
                        break;
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::Set(items))
            }
            Token::String { value: s, .. } => Ok(Expr::Literal(Literal::String(s))),
            Token::Int(n) => Ok(Expr::Literal(Literal::Long(n))),
            Token::Ident(ident) => match ident.as_str() {
                "true" => Ok(Expr::Literal(Literal::Bool(true))),
                "false" => Ok(Expr::Literal(Literal::Bool(false))),
                "principal" | "resource" | "context" if matches!(self.peek(), Some(Token::Dot)) => {
                    self.next()?;
                    let attr = match self.next()? {
                        Token::Ident(a) => a,
                        other => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("expected attribute after `{ident}.`, got `{other:?}`"),
                            ));
                        }
                    };
                    let root = match ident.as_str() {
                        "principal" => AttrRoot::Principal,
                        "resource" => AttrRoot::Resource,
                        _ => AttrRoot::Context,
                    };
                    Ok(Expr::Attr { root, attr })
                }
                "principal" => Ok(Expr::RootEntity(AttrRoot::Principal)),
                "resource" => Ok(Expr::RootEntity(AttrRoot::Resource)),
                _ if matches!(self.peek(), Some(Token::ColonColon)) => {
                    self.next()?;
                    let id = match self.next()? {
                        Token::String { value: s, .. } => s,
                        other => {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("expected entity string id after `::`, got `{other:?}`"),
                            ));
                        }
                    };
                    Ok(Expr::Literal(Literal::Entity(EntityUid {
                        entity_type: ident,
                        id,
                    })))
                }
                other => Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unexpected identifier `{other}` in Cedar expression"),
                )),
            },
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unexpected token `{other:?}` in Cedar expression"),
            )),
        }
    }
}

fn parse_like_pattern(raw: &str) -> GapResult<LikePattern> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => {
                parts.push(std::mem::take(&mut current));
            }
            '\\' => {
                let Some(esc) = chars.next() else {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        "unterminated escape sequence in Cedar `like` pattern",
                    ));
                };
                match esc {
                    '*' => current.push('*'),
                    '\\' => current.push('\\'),
                    '"' => current.push('"'),
                    '\'' => current.push('\''),
                    'n' => current.push('\n'),
                    'r' => current.push('\r'),
                    't' => current.push('\t'),
                    '0' => current.push('\0'),
                    'x' => {
                        let h1 = chars.next().ok_or_else(|| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                "truncated `\\xHH` escape in Cedar `like` pattern",
                            )
                        })?;
                        let h2 = chars.next().ok_or_else(|| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                "truncated `\\xHH` escape in Cedar `like` pattern",
                            )
                        })?;
                        let hex = format!("{h1}{h2}");
                        let byte = u8::from_str_radix(&hex, 16).map_err(|_| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                format!("invalid `\\x{hex}` escape in Cedar `like` pattern"),
                            )
                        })?;
                        if byte > 0x7F {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("non-ASCII `\\x{hex}` escape in Cedar `like` pattern"),
                            ));
                        }
                        current.push(byte as char);
                    }
                    'u' => {
                        if chars.next() != Some('{') {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                "expected `{` after `\\u` in Cedar `like` pattern",
                            ));
                        }
                        let mut hex = String::new();
                        let mut closed = false;
                        for c in chars.by_ref() {
                            if c == '}' {
                                closed = true;
                                break;
                            }
                            hex.push(c);
                            if hex.len() > 6 {
                                return Err(GapError::new(
                                    ErrorCode::ValidationError,
                                    "overlong `\\u{...}` escape in Cedar `like` pattern",
                                ));
                            }
                        }
                        if !closed || hex.is_empty() {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                "malformed `\\u{...}` escape in Cedar `like` pattern",
                            ));
                        }
                        let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                format!("invalid `\\u{{{hex}}}` escape in Cedar `like` pattern"),
                            )
                        })?;
                        let decoded = char::from_u32(cp).ok_or_else(|| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                format!("invalid Unicode scalar `\\u{{{hex}}}` in `like` pattern"),
                            )
                        })?;
                        current.push(decoded);
                    }
                    other => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("invalid escape `\\{other}` in Cedar `like` pattern"),
                        ));
                    }
                }
            }
            other => current.push(other),
        }
    }
    parts.push(current);

    if parts.len() == 1 {
        let literal = parts.into_iter().next().unwrap_or_default();
        Ok(LikePattern {
            has_wildcard: false,
            leading: literal,
            middles: Vec::new(),
            trailing: String::new(),
        })
    } else {
        let mut iter = parts.into_iter();
        let leading = iter.next().unwrap_or_default();
        let mut middle_and_tail: Vec<String> = iter.collect();
        let trailing = middle_and_tail.pop().unwrap_or_default();
        let middles = middle_and_tail
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        Ok(LikePattern {
            has_wildcard: true,
            leading,
            middles,
            trailing,
        })
    }
}
