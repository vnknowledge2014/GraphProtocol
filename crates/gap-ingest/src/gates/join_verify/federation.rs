//! Federated cross-node `@join` verification via tenant-salted `Sketch` (`G4`) and two-person
//! `admin:ingest` proposal staging (`FED-006`, `ING-040`, `ING-041`, `INV-06`, `NGC-050`..`NGC-052`).

use std::fmt;

use gap_core::ids::{BranchId, BranchUid, ProposalId, TenantScope};
use gap_core::snapshot::{Protocol, TrustTier};
use gap_proto::ngc::v1::{SketchRequest, SketchResponse};

use crate::cisg::{CandidateJoin, ExtractError, FieldRef, JoinEvidence};
use crate::extractors::graphql::ExtractedSdlJoin;
use crate::proposals::service::ProposalService;
use crate::proposals::types::{
    AdminCaller, GateCheckResult, ProposalError, ProposalReport, ProposeSourceInput,
};

use super::{
    G4Thresholds, JoinG4Evaluation, JoinLifecycleRecord, JoinSketchContext, JoinVerificationInput,
    JoinVerificationStatus, SketchValidationError, build_sketch_request, evaluate_join_g4,
};

/// Typed errors emitted while verifying federated cross-node `@join` candidates (`FED-006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinVerifyError {
    /// `SketchRequest` / `SketchResponse` validation failed (`NGC-050`..`NGC-052`).
    Validation(SketchValidationError),
    /// Remote `Sketch` RPC failed.
    SketchTransport(String),
    /// GraphQL SDL extraction failed.
    Extract(ExtractError),
    /// Proposal staging failed (`ING-040`).
    Proposal(ProposalError),
    /// Join key specification is missing or malformed.
    InvalidJoinSpec(String),
}

impl fmt::Display for JoinVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(err) => write!(f, "sketch validation error: {err}"),
            Self::SketchTransport(msg) => write!(f, "sketch RPC error: {msg}"),
            Self::Extract(err) => write!(f, "SDL extraction error: {err}"),
            Self::Proposal(err) => write!(f, "proposal workflow error: {err}"),
            Self::InvalidJoinSpec(msg) => write!(f, "invalid federated join spec: {msg}"),
        }
    }
}

impl std::error::Error for JoinVerifyError {}

impl From<SketchValidationError> for JoinVerifyError {
    fn from(value: SketchValidationError) -> Self {
        Self::Validation(value)
    }
}

impl From<ExtractError> for JoinVerifyError {
    fn from(value: ExtractError) -> Self {
        Self::Extract(value)
    }
}

impl From<ProposalError> for JoinVerifyError {
    fn from(value: ProposalError) -> Self {
        Self::Proposal(value)
    }
}

/// Layer-neutral `Sketch` RPC client trait implemented by `gap-ngc-peer` / `gap-server` (`FED-006`).
pub trait SketchClient {
    /// Issues a `SketchRequest` to the branch identified by `branch_uid`.
    ///
    /// # Errors
    ///
    /// Returns [`JoinVerifyError::SketchTransport`] when the peer call fails.
    fn sketch(
        &self,
        branch_uid: BranchUid,
        request: SketchRequest,
    ) -> Result<SketchResponse, JoinVerifyError>;
}

/// Cross-node join candidate metadata gathered from composed peer branches (`FED-006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerJoinVerificationRequest {
    /// Branch UID owning the LHS type/operation.
    pub lhs_branch_uid: BranchUid,
    /// Branch slug owning the LHS type/operation.
    pub lhs_branch_id: BranchId,
    /// LHS root operation name used to sample LHS join keys.
    pub lhs_operation: String,
    /// LHS branch trust tier.
    pub lhs_trust: TrustTier,
    /// Branch UID owning the RHS target operation.
    pub rhs_branch_uid: BranchUid,
    /// Branch slug owning the RHS target operation.
    pub rhs_branch_id: BranchId,
    /// RHS target operation name.
    pub rhs_operation: String,
    /// RHS branch trust tier (`TrustTier::T2` by default for new peers).
    pub rhs_trust: TrustTier,
    /// Canonical RHS endpoint URI used for proposal idempotency (`ING-002`).
    pub rhs_location: String,
    /// Whether the LHS key is a declared primary/unique key.
    pub lhs_declared_unique: bool,
    /// Whether the RHS key is a declared primary/unique key.
    pub rhs_declared_unique: bool,
    /// Whether the RHS peer branch supports `foreach` / `IN` batch lookup (`G3`/`INV-18`).
    pub rhs_supports_batch: bool,
    /// Extracted `@join` directive from SDL (forced `PROPOSED` per `GQL-030`).
    pub candidate_sdl: ExtractedSdlJoin,
}

/// Context for emitting and staging a two-person `admin:ingest` `Proposal` (`ING-040`, `ING-051`).
pub struct PeerJoinProposalContext<'a> {
    /// Persistent proposal service.
    pub service: &'a ProposalService,
    /// Owning tenant scope (`INV-09`).
    pub tenant: &'a TenantScope,
    /// Ingestion actor identifier recorded in audit chain.
    pub actor: &'a str,
    /// Optional `admin:ingest` caller required by `ING-003` when `rhs_trust == TrustTier::T2`.
    pub admin_caller: Option<&'a AdminCaller>,
    /// Shadow snapshot identifier associated with this verification run (`ING-050`).
    pub shadow_snapshot_id: &'a str,
    /// Spec hash recorded in the proposal verification report.
    pub spec_hash: &'a str,
}

/// Outcome of running Gate `G4` `Sketch` verification on a federated cross-node `@join` (`FED-006`).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerJoinVerificationOutcome {
    /// Gate `G4` evaluation details.
    pub g4: JoinG4Evaluation,
    /// Join lifecycle record starting `Proposed` and advancing at most to `Verified` until
    /// admin approval + canary soak complete (`INV-06`, `ING-041`).
    pub lifecycle: JoinLifecycleRecord,
    /// Staged `AWAITING_APPROVAL` proposal ID if `G4` passed and proposal context was provided.
    pub proposal_id: Option<ProposalId>,
}

/// Executes privacy-preserving tenant-salted `Sketch` `G4` verification across two peer branches
/// and optionally stages a two-person `admin:ingest` `Proposal` (`FED-006`, `ING-040`, `INV-06`).
///
/// Never activates the join directly: even after passing `G4`, `lifecycle.status` is at most
/// [`JoinVerificationStatus::Verified`] (`visible_to_planner() == false`) until two distinct
/// `admin:ingest` principals approve and shadow canary completes (`ING-040`, `ING-041`).
///
/// # Errors
///
/// Returns [`JoinVerifyError`] on invalid join keys, invalid `JoinSketchContext`, `Sketch` RPC
/// failure, or proposal persistence errors.
pub fn verify_peer_join_with_sketch<C: SketchClient + ?Sized>(
    sketch_ctx: &JoinSketchContext,
    req: &PeerJoinVerificationRequest,
    thresholds: &G4Thresholds,
    client: &C,
    proposal_ctx: Option<PeerJoinProposalContext<'_>>,
) -> Result<PeerJoinVerificationOutcome, JoinVerifyError> {
    if req.candidate_sdl.keys.is_empty() {
        return Err(JoinVerifyError::InvalidJoinSpec(format!(
            "candidate join `{}.{}` has no `on` key pair",
            req.candidate_sdl.source_type, req.candidate_sdl.field_name
        )));
    }
    for (lhs_key, rhs_key) in &req.candidate_sdl.keys {
        if lhs_key.trim().is_empty() || rhs_key.trim().is_empty() {
            return Err(JoinVerifyError::InvalidJoinSpec(format!(
                "candidate join `{}.{}` has an empty `on` key field or argument",
                req.candidate_sdl.source_type, req.candidate_sdl.field_name
            )));
        }
    }

    let mut chosen_candidate: Option<CandidateJoin> = None;
    let mut chosen_g4: Option<JoinG4Evaluation> = None;
    let mut chosen_lhs_null = 0.0_f64;
    let mut chosen_rhs_uniq = 0.0_f64;

    for (lhs_key, rhs_key) in &req.candidate_sdl.keys {
        let lhs_req = build_sketch_request(&req.lhs_operation, lhs_key, sketch_ctx)?;
        let rhs_req = build_sketch_request(&req.rhs_operation, rhs_key, sketch_ctx)?;

        let lhs_resp = client.sketch(req.lhs_branch_uid, lhs_req)?;
        let rhs_resp = client.sketch(req.rhs_branch_uid, rhs_req)?;

        let candidate = CandidateJoin {
            from: FieldRef {
                type_name: req.candidate_sdl.source_type.clone(),
                field_path: lhs_key.clone(),
            },
            to: FieldRef {
                type_name: req.candidate_sdl.target_op.clone(),
                field_path: rhs_key.clone(),
            },
            cardinality: req.candidate_sdl.cardinality,
            evidence: JoinEvidence::Declared,
        };

        let g4 = evaluate_join_g4(
            &JoinVerificationInput {
                candidate: &candidate,
                lhs_sketch: Some(&lhs_resp),
                rhs_sketch: Some(&rhs_resp),
                lhs_declared_unique: req.lhs_declared_unique,
                rhs_declared_unique: req.rhs_declared_unique,
                rhs_supports_batch: req.rhs_supports_batch,
            },
            thresholds,
        );

        let is_verified = g4.status == JoinVerificationStatus::Verified;
        if !is_verified {
            chosen_candidate = Some(candidate);
            chosen_g4 = Some(g4);
            chosen_lhs_null = lhs_resp.null_ratio;
            chosen_rhs_uniq = rhs_resp.uniqueness_ratio;
            break;
        }

        let replace = match &chosen_g4 {
            None => true,
            Some(prev) => {
                let prev_c = prev.containment.map_or(0.0, |c| c.containment);
                let cur_c = g4.containment.map_or(0.0, |c| c.containment);
                cur_c < prev_c
            }
        };
        if replace {
            chosen_candidate = Some(candidate);
            chosen_g4 = Some(g4);
            chosen_lhs_null = lhs_resp.null_ratio;
            chosen_rhs_uniq = rhs_resp.uniqueness_ratio;
        }
    }

    let candidate = chosen_candidate.ok_or_else(|| {
        JoinVerifyError::InvalidJoinSpec(format!(
            "candidate join `{}.{}` produced no evaluation",
            req.candidate_sdl.source_type, req.candidate_sdl.field_name
        ))
    })?;
    let g4 = chosen_g4.ok_or_else(|| {
        JoinVerifyError::InvalidJoinSpec(format!(
            "candidate join `{}.{}` produced no G4 outcome",
            req.candidate_sdl.source_type, req.candidate_sdl.field_name
        ))
    })?;

    let cross_trust = req.lhs_trust != req.rhs_trust || req.rhs_trust == TrustTier::T2;
    let mut lifecycle = JoinLifecycleRecord::new(candidate, req.rhs_trust, cross_trust);
    lifecycle.apply_g4_evaluation(&g4);

    let proposal_id = if g4.status == JoinVerificationStatus::Verified
        && let Some(pctx) = proposal_ctx
    {
        let containment = g4.containment.map_or(0.0, |c| c.containment);
        let rhs_loc_digest = gap_sec::crypto::blake3_hash(req.rhs_location.as_bytes());
        let mut rhs_loc_hex = String::with_capacity(16);
        for b in &rhs_loc_digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(rhs_loc_hex, "{b:02x}");
        }
        let join_proposal_location = format!(
            "join://federated-join/{}/{}/{}/{}/{}?loc={rhs_loc_hex}",
            req.lhs_branch_id,
            req.candidate_sdl.source_type,
            req.candidate_sdl.field_name,
            req.rhs_branch_id,
            req.rhs_operation,
        );
        let proposal = pctx.service.propose_source(
            pctx.tenant,
            pctx.actor,
            ProposeSourceInput {
                kind: Protocol::Custom,
                location: join_proposal_location,
                branch: Some(req.rhs_branch_id.clone()),
                trust: req.rhs_trust,
                notes: Some(format!(
                    "federated @join {}.{} -> {} (containment={containment:.4})",
                    req.candidate_sdl.source_type,
                    req.candidate_sdl.field_name,
                    req.candidate_sdl.target_op
                )),
            },
        )?;
        let _ = pctx
            .service
            .begin_extracting(pctx.tenant, pctx.admin_caller, proposal.id)?;
        let _ = pctx
            .service
            .begin_enriching(pctx.tenant, pctx.actor, proposal.id)?;
        let _ = pctx
            .service
            .begin_verifying(pctx.tenant, pctx.actor, proposal.id)?;

        let report = ProposalReport {
            source: req.rhs_location.clone(),
            spec_hash: pctx.spec_hash.to_owned(),
            gate_results: vec![GateCheckResult {
                gate: "G4".to_owned(),
                passed: true,
                evidence: format!(
                    "join={} containment={containment:.4} lhs_null={chosen_lhs_null:.4} rhs_uniq={chosen_rhs_uniq:.4}",
                    g4.join_id
                ),
            }],
            cross_trust_join: true,
            ..ProposalReport::default()
        };
        let staged = pctx.service.stage_verified(
            pctx.tenant,
            pctx.actor,
            proposal.id,
            pctx.shadow_snapshot_id.to_owned(),
            report,
        )?;
        Some(staged.id)
    } else {
        None
    };

    Ok(PeerJoinVerificationOutcome {
        g4,
        lifecycle,
        proposal_id,
    })
}
