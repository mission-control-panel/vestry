//! D26 canary protocol — synthetic state machine (LLD §1 "D26 canary
//! protocol", A.2.6).
//!
//! Track 1 owns this subtree (T41 §6.3). Live canary runs stay **NOT RUN**:
//! no child process, provider or model is ever started here. What this module
//! contributes is the fail-closed evaluation a canary record must pass before
//! a dispatch can be admitted, plus the explicit distinction between an
//! **ask rejection** (the tool exists but its permission request was denied)
//! and an **absent denied tool** (the tool is not in the final inventory).
//!
//! A synthetic PASS produced from machine-evidence fixtures is integration
//! evidence, never adapter qualification (§A.4). Qualification itself refuses
//! in Phase B, so no production manifest can claim a supported final-tool
//! policy; the capability stays `unverified`.

use crate::contracts::adapter::{
    CanaryError, CanaryEvidence, CanaryEvidenceGap, CanaryRecord, CanaryValidity,
    CapabilityManifest, CapabilityState, DispatchDenial, ToolName,
};
use crate::contracts::primitives::{CanaryId, RouteFingerprint, Sha256Digest};
use crate::contracts::status::{EvidenceState, NotRunReason};

/// The seven D26 steps, in protocol order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryStep {
    /// 1. Current version/binary/config/role/model/fence; policy parsed.
    Preconditions,
    /// 2. Owned inspection context (`debug config`, `debug agent`).
    Inspection,
    /// 3. Deny-all canary dispatch before real work.
    DenyAll,
    /// 4. Machine final-inventory evidence only.
    MachineEvidence,
    /// 5. Positive/negative controls.
    Controls,
    /// 6. At most one bounded retry.
    BoundedRetry,
    /// 7. Bind the proof to the actual work profile fingerprint.
    Bind,
}

pub const STEPS: [CanaryStep; 7] = [
    CanaryStep::Preconditions,
    CanaryStep::Inspection,
    CanaryStep::DenyAll,
    CanaryStep::MachineEvidence,
    CanaryStep::Controls,
    CanaryStep::BoundedRetry,
    CanaryStep::Bind,
];

/// Initial attempt plus one bounded retry (step 6).
pub const MAX_CANARY_ATTEMPTS: u8 = 2;

/// Explicit deny-probe classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyProbeOutcome {
    /// The denied tool is provably absent from the complete final inventory.
    ToolAbsent,
    /// The tool exists and a permission request was denied: this is **not**
    /// evidence of absence and cannot substantiate the deny-all claim.
    AskRejected,
    /// The denied tool is present in the final inventory.
    ToolPresent,
    /// Anything less than machine evidence.
    Insufficient(CanaryEvidenceGap),
}

/// Classifies a deny probe without conflating ask rejection and absence.
pub fn classify_deny_probe(
    evidence: &CanaryEvidence,
    denied_tool: &ToolName,
    saw_permission_rejection: bool,
) -> DenyProbeOutcome {
    if saw_permission_rejection {
        return DenyProbeOutcome::AskRejected;
    }
    match evidence {
        CanaryEvidence::UnavailableToolProof {
            absent_tool,
            complete_tool_list,
            ..
        } => {
            if absent_tool == denied_tool && !complete_tool_list.contains(denied_tool) {
                DenyProbeOutcome::ToolAbsent
            } else if complete_tool_list.contains(denied_tool) {
                DenyProbeOutcome::ToolPresent
            } else {
                DenyProbeOutcome::Insufficient(CanaryEvidenceGap::SessionNotObserved)
            }
        }
        CanaryEvidence::FinalToolInventory { tool_names, .. } => {
            if tool_names.contains(denied_tool) {
                DenyProbeOutcome::ToolPresent
            } else {
                DenyProbeOutcome::ToolAbsent
            }
        }
        CanaryEvidence::Insufficient { reason } => DenyProbeOutcome::Insufficient(*reason),
    }
}

/// Outcome of evaluating one canary record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryOutcome {
    /// Machine evidence present. Synthetic/integration evidence only.
    Pass { canary_id: CanaryId },
    /// No usable evidence: NOT RUN with a reason, capability unverified.
    NotRun { reason: NotRunReason },
    /// Evidence failed; the capability stays unverified and dispatch denies.
    Fail { reason: NotRunReason },
}

impl CanaryOutcome {
    /// Never `Supported`: Phase B cannot establish a supported
    /// final-session attestation, so the capability remains unverified.
    pub fn capability(self) -> CapabilityState {
        CapabilityState::Unverified
    }
}

/// Evaluates a stored canary record against its manifest/policy bindings.
///
/// A stale binding is an error (the record cannot be used at all); a record
/// that is simply not a current PASS is `NotRun`/`Fail`, which denies the
/// dispatch without rewriting anything.
pub fn evaluate(
    record: &CanaryRecord,
    manifest: &CapabilityManifest,
    policy_digest: Sha256Digest,
    route_fingerprint: RouteFingerprint,
) -> Result<CanaryOutcome, CanaryError> {
    record.validate()?;
    if record.manifest_id != manifest.manifest_id
        || record.policy_digest != policy_digest
        || record.route_fingerprint != route_fingerprint
        || record.model_pin != manifest.requested_model_pin
    {
        return Err(CanaryError::StaleBinding);
    }
    if matches!(record.validity, CanaryValidity::Invalidated { .. }) {
        return Ok(CanaryOutcome::NotRun {
            reason: NotRunReason::CanaryEvidenceIncomplete,
        });
    }
    match record.result.state {
        EvidenceState::Pass => Ok(CanaryOutcome::Pass {
            canary_id: record.canary_id.clone(),
        }),
        EvidenceState::NotRun => Ok(CanaryOutcome::NotRun {
            reason: record
                .result
                .not_run_reason
                .unwrap_or(NotRunReason::CanaryEvidenceIncomplete),
        }),
        EvidenceState::Fail => Ok(CanaryOutcome::Fail {
            reason: NotRunReason::CanaryEvidenceIncomplete,
        }),
    }
}

/// A canary PASS is only usable for dispatch when it is current and bound to
/// the same manifest/policy/route; otherwise the dispatch denies closed.
pub fn require_for_dispatch(
    record: &CanaryRecord,
    manifest: &CapabilityManifest,
    policy_digest: Sha256Digest,
    route_fingerprint: RouteFingerprint,
) -> Result<(), DispatchDenial> {
    match evaluate(record, manifest, policy_digest, route_fingerprint) {
        Ok(CanaryOutcome::Pass { .. }) => Ok(()),
        Ok(_) | Err(_) => Err(DispatchDenial::CanaryNotPass),
    }
}

/// One bounded retry within the attempt budget; never a third attempt.
#[derive(Debug, Default)]
pub struct CanaryAttempts {
    used: u8,
}

impl CanaryAttempts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn used(&self) -> u8 {
        self.used
    }

    /// Returns the 1-based attempt ordinal, or NOT RUN once the bound is hit.
    pub fn begin_attempt(&mut self) -> Result<u8, NotRunReason> {
        if self.used >= MAX_CANARY_ATTEMPTS {
            return Err(NotRunReason::CanaryEvidenceIncomplete);
        }
        self.used += 1;
        Ok(self.used)
    }
}
