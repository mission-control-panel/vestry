//! Adapter: typed operations, admission preflight and per-dispatch
//! environment (LLD §1, A.2.1–A.2.3).
//!
//! Track 1 owns this subtree (T41 §6.3). Phase B is synthetic and model-free
//! (§A.4): the typed operations below are the boundary Track 2 and B3 will
//! consume, but [`PhaseBFailClosedAdapter`] refuses every live path with
//! `AdapterError::PhaseBNotImplemented`. Nothing here starts a process, reads
//! a credential value, or calls a provider.
//!
//! Contract anchors: `contracts/adapter.rs` (capabilities, manifest, canary,
//! environment, usage, failure taxonomy) and `contracts/dispatch.rs`
//! (`DispatchBinding`, `RoleBinding`, `GateRef`).

use crate::contracts::adapter::{
    AdapterError, CanaryRecord, CapabilityId, CapabilityManifest, DispatchDenial,
    EnvironmentAllowlist, EnvironmentError, EnvironmentValue, SessionObservation, UsageStep,
};
use crate::contracts::certificate::CertificateVerdict;
use crate::contracts::dispatch::{DispatchBinding, RoleBinding};
use crate::contracts::pin::{AdapterId, AdapterVersion, EnvironmentName};
use crate::contracts::primitives::{
    AdmissionId, CanaryId, ConditionId, DispatchId, EnvironmentFingerprint, Fence, ManifestId,
    RouteFingerprint, SafeId, SessionId, Sha256Digest, WindowsAbsolutePath,
};
use crate::contracts::process::TerminationProof;
use crate::contracts::status::EvidenceRecord;
use crate::ndjson;
use crate::policy::OrderedPermission;

// ---------------------------------------------------------------------------
// Environment construction (A.2.3)
// ---------------------------------------------------------------------------

/// The ordered permission value injected into the child.
pub const PERMISSION_VARIABLE: &str = "OPENCODE_PERMISSION";
/// Project configs are never inherited.
pub const DISABLE_PROJECT_CONFIG: &str = "OPENCODE_DISABLE_PROJECT_CONFIG";
/// Auto-update is never inherited.
pub const DISABLE_AUTOUPDATE: &str = "OPENCODE_DISABLE_AUTOUPDATE";
/// Windows-absolute per-attempt store identity.
pub const DATABASE_VARIABLE: &str = "OPENCODE_DB";
/// Pinned shell resolution where a shell is used.
pub const GIT_BASH_PATH: &str = "OPENCODE_GIT_BASH_PATH";

/// Inherited names that are **always cleared**: auto-approval aliases,
/// automatic sharing, provider credentials and OTLP egress. A caller may not
/// re-introduce them through the explicit allowlist; credentials are only
/// ever referenced by name and injected into the owned child at spawn time.
pub const CLEARED_VARIABLES: [&str; 13] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENCODE_AUTO_APPROVE",
    "OPENCODE_AUTO_SHARE",
    "OPENCODE_SHARE",
    "OPENCODE_SERVER_PASSWORD",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
];

fn is_cleared(name: &str) -> bool {
    CLEARED_VARIABLES.contains(&name)
}

fn is_managed(name: &str) -> bool {
    matches!(
        name,
        PERMISSION_VARIABLE
            | DISABLE_PROJECT_CONFIG
            | DISABLE_AUTOUPDATE
            | DATABASE_VARIABLE
            | GIT_BASH_PATH
    )
}

/// The complete child environment for one dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentPlan {
    pub allowlist: EnvironmentAllowlist,
    pub permission: OrderedPermission,
    pub fingerprint: EnvironmentFingerprint,
}

/// Builds the explicit allowlist. No inherited environment is consulted; the
/// result *is* the environment (absence is the default).
///
/// Malformed `OPENCODE_PERMISSION` JSON is rejected here, before any spawn.
/// Managed names cannot be supplied by the caller, and secret-shaped literals
/// are rejected so a value can never stand in for a reference.
pub fn build_environment(
    allowlist: &EnvironmentAllowlist,
    permission_json: &[u8],
    database: WindowsAbsolutePath,
    git_bash: Option<WindowsAbsolutePath>,
) -> Result<EnvironmentPlan, EnvironmentError> {
    allowlist.validate()?;
    let mut entries = allowlist.entries.clone();
    for (name, value) in &entries {
        if is_cleared(&name.0) || is_managed(&name.0) {
            return Err(EnvironmentError::InvalidName);
        }
        if let EnvironmentValue::Literal(literal) = value {
            if ndjson::redact_secrets(literal).redactions > 0 {
                return Err(EnvironmentError::SecretValue);
            }
        }
    }
    let permission = OrderedPermission::parse(permission_json)?;

    insert_literal(
        &mut entries,
        PERMISSION_VARIABLE,
        permission.serialized().to_owned(),
    )?;
    insert_literal(&mut entries, DISABLE_PROJECT_CONFIG, "1".to_owned())?;
    insert_literal(&mut entries, DISABLE_AUTOUPDATE, "1".to_owned())?;
    insert_literal(
        &mut entries,
        DATABASE_VARIABLE,
        database.as_str().to_owned(),
    )?;
    if let Some(git_bash) = git_bash {
        insert_literal(&mut entries, GIT_BASH_PATH, git_bash.as_str().to_owned())?;
    }

    let allowlist = EnvironmentAllowlist { entries };
    allowlist.validate()?;
    let fingerprint = allowlist.fingerprint()?;
    Ok(EnvironmentPlan {
        allowlist,
        permission,
        fingerprint,
    })
}

fn insert_literal(
    entries: &mut std::collections::BTreeMap<EnvironmentName, EnvironmentValue>,
    name: &str,
    value: String,
) -> Result<(), EnvironmentError> {
    let name = EnvironmentName::new(name).map_err(|_| EnvironmentError::InvalidName)?;
    entries.insert(name, EnvironmentValue::Literal(value));
    Ok(())
}

// ---------------------------------------------------------------------------
// Typed operations (A.2.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverRequest {
    pub adapter_id: AdapterId,
    /// The configured executable reference; discovery may not substitute it.
    pub configured_executable: WindowsAbsolutePath,
    pub expected_digest: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredInstallation {
    pub adapter_id: AdapterId,
    pub installation: WindowsAbsolutePath,
    pub executable_digest: Sha256Digest,
    pub version: AdapterVersion,
    pub shell_requirements: Vec<EnvironmentName>,
}

impl DiscoveredInstallation {
    /// Discovery never silently chooses a different installation: the observed
    /// path and digest must be exactly the configured reference.
    pub fn matches(&self, request: &DiscoverRequest) -> bool {
        self.adapter_id == request.adapter_id
            && self.installation == request.configured_executable
            && self.executable_digest == request.expected_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifyRequest {
    pub manifest: CapabilityManifest,
    pub evidence_digests: Vec<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifyOutcome {
    pub manifest: CapabilityManifest,
    pub evidence_digests: Vec<Sha256Digest>,
}

/// A committed admission handle produced by [`preflight`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub manifest_id: ManifestId,
    pub canary_id: CanaryId,
    pub environment_fingerprint: EnvironmentFingerprint,
    pub policy_digest: Sha256Digest,
    pub route_fingerprint: RouteFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRequest {
    pub admission_id: AdmissionId,
    pub binding: DispatchBinding,
    pub session_scope: SafeId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartObservation {
    pub admission_id: AdmissionId,
    pub session_id: SessionId,
    /// The owned process identity is established by the platform boundary;
    /// a start without ownership is not an observation.
    pub owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveRequest {
    pub admission_id: AdmissionId,
    pub session_id: SessionId,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObserveOutcome {
    pub observation: SessionObservation,
    /// Deduplicated usage steps (attempt/session/part identity).
    pub usage: Vec<UsageStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelRequest {
    pub dispatch_id: DispatchId,
    pub fence: Fence,
}

/// Acknowledgement and termination proof are separate values: only the
/// supervisor can establish that every owned process exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelAck {
    Acknowledged,
    AlreadyExited,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelOutcome {
    pub ack: CancelAck,
    /// Independent proof; never inferred from the acknowledgement.
    pub proof: Option<TerminationProof>,
}

impl CancelOutcome {
    pub fn has_independent_proof(&self) -> bool {
        self.proof.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileRequest {
    pub intent: SafeId,
}

/// Facts observed during reconciliation. Reconciliation never re-executes the
/// interrupted tool; unknown outcome is `recovery_required`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownFact {
    AttemptPresent,
    SessionObserved(SessionId),
    ProcessTerminated,
    StoreNotExported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub facts: Vec<KnownFact>,
    pub recovery_required: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExportEvidenceRequest {
    pub observation: SessionObservation,
    pub store: SafeId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedEvidence {
    /// Sanitized structured evidence; no raw export is persisted.
    pub evidence: EvidenceRecord,
    pub redactions: usize,
}

/// The eight typed operations. Implementations are injected; the trait itself
/// carries no I/O.
pub trait AdapterOperations {
    fn discover(
        &mut self,
        request: &DiscoverRequest,
    ) -> Result<DiscoveredInstallation, AdapterError>;
    fn qualify(&mut self, request: &QualifyRequest) -> Result<QualifyOutcome, AdapterError>;
    fn preflight(&mut self, request: &PreflightRequest<'_>) -> Result<Admission, AdapterError>;
    fn start(&mut self, request: &StartRequest) -> Result<StartObservation, AdapterError>;
    fn observe(&mut self, request: &ObserveRequest) -> Result<ObserveOutcome, AdapterError>;
    fn cancel(&mut self, request: &CancelRequest) -> Result<CancelOutcome, AdapterError>;
    fn reconcile(&mut self, request: &ReconcileRequest) -> Result<ReconcileOutcome, AdapterError>;
    fn export_evidence(
        &mut self,
        request: &ExportEvidenceRequest,
    ) -> Result<ExportedEvidence, AdapterError>;
}

/// Production Phase B adapter: every live path is refused closed.
#[derive(Debug, Default)]
pub struct PhaseBFailClosedAdapter;

impl AdapterOperations for PhaseBFailClosedAdapter {
    fn discover(
        &mut self,
        _request: &DiscoverRequest,
    ) -> Result<DiscoveredInstallation, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn qualify(&mut self, _request: &QualifyRequest) -> Result<QualifyOutcome, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn preflight(&mut self, _request: &PreflightRequest<'_>) -> Result<Admission, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn start(&mut self, _request: &StartRequest) -> Result<StartObservation, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn observe(&mut self, _request: &ObserveRequest) -> Result<ObserveOutcome, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn cancel(&mut self, _request: &CancelRequest) -> Result<CancelOutcome, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn reconcile(&mut self, _request: &ReconcileRequest) -> Result<ReconcileOutcome, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }

    fn export_evidence(
        &mut self,
        _request: &ExportEvidenceRequest,
    ) -> Result<ExportedEvidence, AdapterError> {
        Err(AdapterError::PhaseBNotImplemented)
    }
}

// ---------------------------------------------------------------------------
// Preflight (A.2.2, A.2.3, A.2.6)
// ---------------------------------------------------------------------------

/// Everything the admission decision depends on. Required capabilities are
/// supplied by the caller's profile, so this function never invents a
/// role-to-capability mapping.
pub struct PreflightRequest<'a> {
    pub binding: &'a DispatchBinding,
    pub manifest: &'a CapabilityManifest,
    pub canary: &'a CanaryRecord,
    pub policy_digest: Sha256Digest,
    pub route_fingerprint: RouteFingerprint,
    pub environment: &'a EnvironmentAllowlist,
    pub permission: &'a OrderedPermission,
    pub required: &'a [CapabilityId],
    /// Conditions independently current at admission time.
    pub current_conditions: &'a [ConditionId],
    /// D27 verdict for a Worker dispatch; absent for every other role.
    pub certificate: Option<&'a CertificateVerdict>,
}

/// Fail-closed admission.
///
/// Order matters: the binding, environment, manifest and canary are checked
/// before capabilities, and a Worker without a current D27 certificate is
/// denied last so the caller gets the most specific refusal.
pub fn preflight(request: &PreflightRequest<'_>) -> Result<Admission, AdapterError> {
    request
        .binding
        .validate()
        .map_err(AdapterError::BindingInvalid)?;
    request
        .environment
        .validate()
        .map_err(AdapterError::EnvironmentInvalid)?;
    let environment_fingerprint = request
        .environment
        .fingerprint()
        .map_err(AdapterError::EnvironmentInvalid)?;
    if environment_fingerprint != request.manifest.environment_fingerprint {
        return Err(AdapterError::EnvironmentInvalid(
            EnvironmentError::Fingerprint,
        ));
    }
    request
        .manifest
        .validate()
        .map_err(|_| AdapterError::ManifestInvalid(request.manifest.manifest_id.clone()))?;
    if !request.manifest.is_current() {
        return Err(AdapterError::ManifestNotCurrent(
            request.manifest.manifest_id.clone(),
        ));
    }
    crate::canary::require_for_dispatch(
        request.canary,
        request.manifest,
        request.policy_digest,
        request.route_fingerprint,
    )
    .map_err(AdapterError::DispatchDenied)?;
    for id in request.required {
        let entry = request
            .manifest
            .capabilities
            .iter()
            .find(|entry| entry.id == *id)
            .ok_or(AdapterError::DispatchDenied(
                DispatchDenial::CapabilityUnavailable,
            ))?;
        let conditions_current = entry
            .conditions
            .iter()
            .all(|condition| request.current_conditions.contains(condition));
        if !entry.state.is_available(conditions_current) {
            return Err(AdapterError::DispatchDenied(
                DispatchDenial::CapabilityUnavailable,
            ));
        }
    }
    if let DispatchBinding::AnchoredInvocation(anchored) = request.binding {
        if let RoleBinding::Worker { certificate_id, .. } = &anchored.role_binding {
            match request.certificate {
                Some(CertificateVerdict::Current {
                    certificate_id: current,
                    ..
                }) if current == certificate_id => {}
                Some(CertificateVerdict::Current { .. }) => {
                    return Err(AdapterError::DispatchDenied(
                        DispatchDenial::D27FingerprintMismatch,
                    ))
                }
                Some(CertificateVerdict::Invalid { .. }) => {
                    return Err(AdapterError::DispatchDenied(
                        DispatchDenial::D27CertificateStale,
                    ))
                }
                Some(CertificateVerdict::Absent { .. }) | None => {
                    return Err(AdapterError::DispatchDenied(
                        DispatchDenial::D27CertificateAbsent,
                    ))
                }
            }
        }
    }
    Ok(Admission {
        manifest_id: request.manifest.manifest_id.clone(),
        canary_id: request.canary.canary_id.clone(),
        environment_fingerprint,
        policy_digest: request.policy_digest,
        route_fingerprint: request.route_fingerprint,
    })
}
