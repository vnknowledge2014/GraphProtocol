//! Integration verification for M8 built-in GraphQL SDL extensions (`FLOW-001`, `VEC-006`, `GQL-010`).

use apollo_compiler::ExecutableDocument;
use gap_ql::builtin_schema;

#[test]
fn m8_builtin_sdl_exposes_pipeline_task_and_provenance_extensions() {
    // spec: FLOW-001, VEC-006, GQL-010
    let schema = builtin_schema().expect("built-in M8 SDL must validate");

    for ty in [
        "BindingMode",
        "MissingBindingPolicy",
        "PipelineStepStatus",
        "StepBindingInput",
        "PipelineStepInput",
        "PipelineInput",
        "MutatingPipelineInput",
        "PipelineStepResult",
        "PipelineResult",
    ] {
        assert!(
            schema.types.contains_key(ty),
            "missing M8 pipeline type `{ty}` in builtin schema"
        );
    }

    let gap_query = schema
        .get_object("GapQuery")
        .expect("GapQuery object must exist");
    assert!(
        gap_query.fields.contains_key("pipeline"),
        "GapQuery.pipeline must exist"
    );

    let gap_mutation = schema
        .get_object("GapMutation")
        .expect("GapMutation object must exist");
    assert!(
        gap_mutation.fields.contains_key("runPipeline"),
        "GapMutation.runPipeline must exist"
    );

    let provenance = schema
        .get_object("Provenance")
        .expect("Provenance object must exist");
    assert!(
        provenance.fields.contains_key("embeddingOwner"),
        "Provenance.embeddingOwner must exist"
    );

    let submit_task_input = schema
        .get_input_object("SubmitTaskInput")
        .expect("SubmitTaskInput must exist");
    assert!(
        submit_task_input.fields.contains_key("saga"),
        "SubmitTaskInput.saga must exist"
    );

    let task_step_input = schema
        .get_input_object("TaskStepInput")
        .expect("TaskStepInput must exist");
    for field in ["operation", "persistedOperationId", "bindings"] {
        assert!(
            task_step_input.fields.contains_key(field),
            "TaskStepInput.{field} must exist"
        );
    }

    let read_pipeline_doc = r#"
        query TestPipeline {
          gap {
            pipeline(input: {
              contextId: "ctx-1"
              failFast: true
              steps: [
                {
                  id: "s1"
                  operation: "vec.searchVectors"
                  variables: { query: [0.1, 0.2] }
                }
                {
                  id: "s2"
                  dependsOn: ["s1"]
                  gapql: "{ gap { metaGraph { generation } } }"
                  bindings: [
                    {
                      fromStep: "s1"
                      path: "/hits"
                      toVar: "hits"
                      mode: FOREACH_ITEM
                      onMissing: SKIP
                    }
                  ]
                }
              ]
            }) {
              taskId
              state
              partial
              steps {
                id
                status
                data
                errors { code message retryable }
              }
            }
          }
        }
    "#;
    ExecutableDocument::parse_and_validate(&schema, read_pipeline_doc, "read_pipeline.graphql")
        .expect("valid M8 GapQuery.pipeline document must validate");

    let mutate_pipeline_doc = r#"
        mutation TestMutatingPipeline {
          gap {
            runPipeline(input: {
              contextId: "ctx-2"
              saga: true
              idempotencyKey: "idem-1"
              steps: [
                {
                  id: "m1"
                  persistedOperationId: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                  variables: { ok: true }
                }
              ]
            }) {
              taskId
              state
              partial
              pendingApproval { id action summary sideEffect expiresAt }
            }
          }
        }
    "#;
    ExecutableDocument::parse_and_validate(&schema, mutate_pipeline_doc, "mutate_pipeline.graphql")
        .expect("valid M8 GapMutation.runPipeline document must validate");
}
