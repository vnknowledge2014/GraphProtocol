#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::gates::{
    DefaultSecurityLintStub, G1SchemaConfig, G2CoercionConfig, G6BoundednessConfig,
    G7SecurityConfig, GateOutcome, evaluate_gate_g1, evaluate_gate_g2, evaluate_gate_g6,
    evaluate_gate_g7,
};

const SAAS_PRISMA: &str = r#"
/// Multi-tenant PostgreSQL schema for GAP Prisma extraction tests.
datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

generator client {
  provider = "prisma-client-js"
}

/// Customer account role enum.
enum Role {
  ADMIN
  MEMBER
  VIEWER
}

model Tenant {
  id        String   @id @default(uuid()) @db.Uuid
  slug      String   @unique
  createdAt DateTime @default(now()) @map("created_at")
  users     User[]
  orders    Order[]

  @@map("tenants")
}

/// Tenant-scoped user entity.
model User {
  id       String  @id @default(uuid()) @db.Uuid
  tenantId String  @map("tenant_id") @db.Uuid
  email    String
  role     Role    @default(MEMBER)
  tenant   Tenant  @relation(fields: [tenantId], references: [id], onDelete: Cascade)
  orders   Order[]

  @@unique([tenantId, email])
  @@index([tenantId])
  @@map("users")
}

model Order {
  id          Int      @id @default(autoincrement())
  tenantId    String   @map("tenant_id") @db.Uuid
  userId      String   @map("user_id") @db.Uuid
  totalCents  Int      @map("total_cents")
  notes       String?
  metadata    Json?
  tenant      Tenant   @relation(fields: [tenantId], references: [id])
  user        User     @relation(fields: [userId], references: [id])

  @@index([tenantId, userId])
  @@map("orders")
}
"#;

// spec: GQLX-008
// spec: ING-010
#[test]
fn prisma_extractor_parses_models_enums_mappings_and_fk_joins_deterministically() {
    let opts = PrismaExtractOptions {
        branch_id: Some(BranchId::new("billing-prisma").unwrap()),
        tenant_id: Some("acme".to_owned()),
        dialect_override: None,
    };
    let ext_a = extract_prisma_from_str(
        "file:///workspace/schema.prisma",
        SAAS_PRISMA,
        &ExtractLimits::default(),
        &opts,
    )
    .expect("prisma extract");
    let ext_b = extract_prisma_from_str(
        "file:///workspace/schema.prisma",
        SAAS_PRISMA,
        &ExtractLimits::default(),
        &opts,
    )
    .expect("prisma deterministic extract");
    assert_eq!(ext_a, ext_b, "Prisma extraction must be byte-deterministic");
    assert_eq!(
        ext_a.to_canonical_json().unwrap(),
        ext_b.to_canonical_json().unwrap()
    );

    assert_eq!(ext_a.datasources.len(), 1);
    assert_eq!(ext_a.datasources[0].dialect, PrismaSqlDialect::Postgres);
    assert_eq!(ext_a.datasources[0].dsn_redacted, "${DATABASE_URL}");
    assert!(ext_a.datasources[0].uses_env_url);

    assert_eq!(ext_a.enums.len(), 1);
    assert_eq!(ext_a.enums[0].name, "Role");
    assert_eq!(ext_a.enums[0].values, vec!["ADMIN", "MEMBER", "VIEWER"]);

    assert_eq!(ext_a.tables.len(), 3);
    let orders = ext_a
        .tables
        .iter()
        .find(|t| t.table_name == "orders")
        .expect("orders table");
    assert_eq!(orders.model_name, "Order");
    assert_eq!(orders.gap_name, "Order");
    assert!(orders.has_tenant_id);
    assert_eq!(orders.tenant_column.as_deref(), Some("tenant_id"));
    assert_eq!(orders.primary_key, vec!["id".to_owned()]);
    assert!(
        orders
            .columns
            .iter()
            .any(|c| c.name == "notes" && c.nullable)
    );
    assert!(
        orders
            .columns
            .iter()
            .any(|c| c.name == "user_id" && c.sql_type == PrismaSqlType::Uuid)
    );
    assert!(
        ext_a
            .sql_config
            .tenant_aware_tables
            .contains(&"orders".to_owned())
    );
    assert!(
        ext_a
            .sql_config
            .tenant_aware_tables
            .contains(&"users".to_owned())
    );
    assert!(
        !ext_a
            .sql_config
            .tenant_aware_tables
            .contains(&"tenants".to_owned())
    );

    // `sql_config` JSON contains `gap-ngc-sql`-compatible fields.
    let sql_json = ext_a.sql_config.to_sql_config_json().unwrap();
    assert!(sql_json.contains("\"connector_id\":\"prisma-billing-prisma\""));
    assert!(sql_json.contains("\"dialect\":\"postgres\""));
    assert!(sql_json.contains("\"get_orders_by_id\""));
    assert!(sql_json.contains("\"list_orders\""));
    assert!(sql_json.contains("\"kind\":\"get_by_key\""));

    // `@relation` FKs emit `JoinEvidence::Fk` CandidateJoins.
    assert!(
        ext_a.candidate_joins.iter().any(|j| {
            j.from.type_name == "Order"
                && j.from.field_path == "user_id"
                && j.to.type_name == "User"
                && j.to.field_path == "id"
                && j.evidence == JoinEvidence::Fk
                && j.cardinality == JoinCardinality::ManyToOne
        }),
        "expected Order.user_id -> User.id FK join, got {:?}",
        ext_a.candidate_joins
    );
    assert!(
        ext_a.candidate_joins.iter().any(|j| {
            j.from.type_name == "User"
                && j.from.field_path == "tenant_id"
                && j.to.type_name == "Tenant"
                && j.to.field_path == "id"
                && j.evidence == JoinEvidence::Fk
        }),
        "expected User.tenant_id -> Tenant.id FK join"
    );

    // `Cisg` extracted from `PrismaSchemaExtractor` matches and clears G1/G2/G6/G7.
    let src = SourceHandle::new(
        Protocol::Sql,
        "file:///workspace/schema.prisma",
        SAAS_PRISMA.as_bytes().to_vec(),
        &ExtractLimits::default(),
    )
    .unwrap();
    let mut trait_cisg = PrismaSchemaExtractor
        .extract(&src, &ExtractLimits::default())
        .expect("Extractor trait extract");
    assert_eq!(trait_cisg, ext_a.cisg);
    let g1 = evaluate_gate_g1(&trait_cisg, &G1SchemaConfig::default());
    assert_eq!(
        g1.outcome,
        GateOutcome::Passed,
        "G1 findings: {:?}",
        g1.findings
    );
    let g2 = evaluate_gate_g2(&mut trait_cisg, &G2CoercionConfig::default());
    assert_eq!(
        g2.outcome,
        GateOutcome::Passed,
        "G2 findings: {:?}",
        g2.findings
    );
    let g6 = evaluate_gate_g6(&trait_cisg, &G6BoundednessConfig::default());
    assert_eq!(
        g6.outcome,
        GateOutcome::Passed,
        "G6 findings: {:?}",
        g6.findings
    );
    let g7 = evaluate_gate_g7(
        &trait_cisg,
        &G7SecurityConfig::default(),
        &DefaultSecurityLintStub,
    );
    assert_eq!(
        g7.outcome,
        GateOutcome::Passed,
        "G7 findings: {:?}",
        g7.findings
    );
}

// spec: GQLX-008
#[test]
fn prisma_extractor_supports_composite_id_one_to_one_sqlite_and_redacts_credentials() {
    let psl = r#"
datasource db {
  provider = "sqlite"
  url      = "postgresql://admin:super_secret_pw@db.example.internal:5432/app"
}

model Profile {
  userId Int    @id
  bio    String?
  user   Account @relation(fields: [userId], references: [id])
}

model Account {
  id       Int      @id @default(autoincrement())
  tenantId Int
  code     String
  profile  Profile?

  @@unique([tenantId, code])
}
"#;
    let ext = extract_prisma_from_str(
        "mem://app.prisma",
        psl,
        &ExtractLimits::default(),
        &PrismaExtractOptions::default(),
    )
    .expect("extract sqlite + 1:1 relation");
    assert_eq!(ext.datasources[0].dialect, PrismaSqlDialect::Sqlite);
    assert!(
        !ext.datasources[0].dsn_redacted.contains("super_secret_pw"),
        "plaintext password must be redacted"
    );
    assert!(
        ext.datasources[0]
            .dsn_redacted
            .contains("***@db.example.internal")
    );

    assert!(
        ext.candidate_joins.iter().any(|j| {
            j.from.type_name == "Profile"
                && j.from.field_path == "userId"
                && j.to.type_name == "Account"
                && j.to.field_path == "id"
                && j.cardinality == JoinCardinality::OneToOne
                && j.evidence == JoinEvidence::Fk
        }),
        "PK FK on Profile.userId must yield OneToOne join"
    );
}

// spec: GQLX-008
// spec: ING-012
#[test]
fn prisma_extractor_rejects_malformed_unterminated_and_oversized_schemas() {
    let unterminated = "model User {\n  id Int @id\n";
    assert!(matches!(
        extract_prisma_from_str(
            "mem://unterminated.prisma",
            unterminated,
            &ExtractLimits::default(),
            &PrismaExtractOptions::default()
        ),
        Err(ExtractError::Malformed { .. })
    ));

    let unterminated_comment = "/* unclosed comment\nmodel A { id Int @id }";
    assert!(matches!(
        extract_prisma_from_str(
            "mem://comment.prisma",
            unterminated_comment,
            &ExtractLimits::default(),
            &PrismaExtractOptions::default()
        ),
        Err(ExtractError::Malformed { .. })
    ));

    let bad_relation = r#"
model User { id Int @id }
model Post {
  id Int @id
  user User @relation(fields: [missingField], references: [id])
}
"#;
    assert!(matches!(
        extract_prisma_from_str(
            "mem://bad_rel.prisma",
            bad_relation,
            &ExtractLimits::default(),
            &PrismaExtractOptions::default()
        ),
        Err(ExtractError::Malformed { .. })
    ));

    let tight_limits = ExtractLimits {
        max_bytes: 32,
        max_depth: 2,
        max_items: 4,
        ..ExtractLimits::default()
    };
    assert!(matches!(
        extract_prisma_from_str(
            "mem://big.prisma",
            SAAS_PRISMA,
            &tight_limits,
            &PrismaExtractOptions::default()
        ),
        Err(ExtractError::TooLarge { .. })
    ));

    let deep = "datasource db { provider = \"sqlite\" }\nmodel A {\n  id Int @id @default(foo(bar(baz(1))))\n}\n";
    assert!(matches!(
        extract_prisma_from_str(
            "mem://deep.prisma",
            deep,
            &ExtractLimits {
                max_depth: 2,
                ..ExtractLimits::default()
            },
            &PrismaExtractOptions::default()
        ),
        Err(ExtractError::DepthExceeded { .. })
    ));
}

// spec: GQLX-004, INV-15
#[test]
fn prisma_redact_dsn_credentials_handles_authority_at_and_query_secrets() {
    // `@` inside authority password must scrub up to the LAST `@` in authority.
    assert_eq!(
        super::redact_dsn_credentials(
            "postgresql://svc:p@ss@word@db.example.com:5432/app?sslmode=require"
        ),
        "postgresql://***@db.example.com:5432/app?sslmode=require"
    );
    // `@` inside path or non-secret query value must not corrupt an unauthenticated host.
    assert_eq!(
        super::redact_dsn_credentials(
            "postgresql://db.example.com:5432/org/@team?owner=alice@example.com&sslmode=require"
        ),
        "postgresql://db.example.com:5432/org/@team?owner=alice@example.com&sslmode=require"
    );
    // Sensitive query parameters must be scrubbed while preserving benign query params and fragments.
    assert_eq!(
        super::redact_dsn_credentials(
            "postgresql://db.example.com:5432/app?password=topsecret&token=tok123&sslmode=verify-full#main"
        ),
        "postgresql://db.example.com:5432/app?password=***&token=***&sslmode=verify-full#main"
    );
}
