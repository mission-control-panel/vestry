//! C4 state API: the only mutation/read surface Track 2 may use.
//!
//! One dedicated writer thread owns the only `rusqlite::Connection`; audit and
//! outbox intents commit atomically with state (LLD §3 lines 109–198).

use std::collections::HashSet;

use super::adapter::{CanaryRecord, CapabilityManifest, PinFailure, UsageStep};
use super::audit::{AuditEventDraft, AuditHead};
use super::certificate::CertificateInvalidReason;
use super::doctor::AdapterSessionRecord;
use super::pin::AdapterId;
use super::primitives::{
    AdmissionId, AnchorId, ApprovalId, AttemptId, AuditSequence, BranchName, CanaryId,
    CertificateId, ClarificationId, CriterionId, DaemonGeneration, DispatchId, DispatchOrdinal,
    EvidenceId, Fence, FingerprintDigest, GateArtefactId, GitSha, GoalId, JobGeneration, LeaseId,
    ManifestId, OutboxId, OutboxKey, ProcessRecordId, Revision, SafeCode, SafeId, SessionId,
    Sha256Digest, StateRequestId, TaskId, UtcMillis, WindowsAbsolutePath,
};
use super::process::{ProcessIdentity, RecoveryReason, TerminationProofEvidence};
use super::schema::SchemaVersion;
use super::status::{
    AttemptState, DaemonGenerationState, DispatchIntentState, DispatchState, EvidenceRecord,
    ProcessObservedState, TaskState,
};

// ---------------------------------------------------------------------------
// Traits (C4 §5.1)
// ---------------------------------------------------------------------------

pub trait StateWriter: Send + Sync {
    fn submit(
        &self,
        txn: StateTxn,
    ) -> super::primitives::BoxFuture<'_, Result<CommitReceipt, StateError>>;
}

pub trait StateReader: Send + Sync {
    fn read(
        &self,
        query: StateQuery,
    ) -> super::primitives::BoxFuture<'_, Result<StateReply, StateError>>;
}

/// A validated all-or-nothing transaction envelope. Construct with
/// [`StateTxn::new`]; fields are private so audit/outbox cannot be committed
/// separately by mistake.
///
/// `Eq` is intentionally absent: the Track 1 additive `InsertUsageStep` op
/// carries the adapter's typed `UsageStep`, whose D44 cost is an `f64`
/// (`Some(0.0)` is a reported zero, `None` is unknown). Equality remains
/// available through `PartialEq`.
#[derive(Debug, Clone, PartialEq)]
pub struct StateTxn {
    request_id: StateRequestId,
    generation: DaemonGeneration,
    submitted_at_ms: UtcMillis,
    mutations: Vec<StateMutation>,
    audit: Vec<AuditEventDraft>,
    outbox: Vec<OutboxIntent>,
}

impl StateTxn {
    pub fn new(
        request_id: StateRequestId,
        generation: DaemonGeneration,
        submitted_at_ms: UtcMillis,
        mutations: Vec<StateMutation>,
        audit: Vec<AuditEventDraft>,
        outbox: Vec<OutboxIntent>,
    ) -> Result<Self, StateError> {
        if mutations.is_empty() && audit.is_empty() && outbox.is_empty() {
            return Err(StateError::EmptyTransaction);
        }
        let mut targets = HashSet::new();
        for mutation in &mutations {
            if !targets.insert(mutation.target.clone()) {
                return Err(StateError::DuplicateTarget(mutation.target.clone()));
            }
        }
        let txn = Self {
            request_id,
            generation,
            submitted_at_ms,
            mutations,
            audit,
            outbox,
        };
        if txn.estimated_bytes() > super::channel::MAX_STATE_TXN_BYTES {
            return Err(StateError::TransactionTooLarge {
                limit: super::channel::MAX_STATE_TXN_BYTES,
            });
        }
        Ok(txn)
    }

    pub fn request_id(&self) -> &StateRequestId {
        &self.request_id
    }

    pub fn generation(&self) -> DaemonGeneration {
        self.generation
    }

    pub fn submitted_at_ms(&self) -> UtcMillis {
        self.submitted_at_ms
    }

    pub fn mutations(&self) -> &[StateMutation] {
        &self.mutations
    }

    pub fn audit(&self) -> &[AuditEventDraft] {
        &self.audit
    }

    pub fn outbox(&self) -> &[OutboxIntent] {
        &self.outbox
    }

    /// Conservative upper bound before encoding. Evidence content stays on
    /// disk; only digests/paths/sizes enter the transaction. Exact accounting
    /// is Track 1's (PM decision D4).
    pub fn estimated_bytes(&self) -> usize {
        self.mutations.len() * 1024 + self.audit.len() * 2048 + self.outbox.len() * 1024
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateMutation {
    pub target: StateTarget,
    pub expected_revision: Option<Revision>,
    pub op: StateOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StateTarget {
    DaemonGeneration,
    Attempt(AttemptId),
    Dispatch(DispatchId),
    Task(TaskId),
    Lease(LeaseId),
    OwnedProcess(ProcessRecordId),
    Evidence(EvidenceId),
    Outbox(OutboxId),
    Approval(ApprovalId),
    AuditChain,
    Session(SessionId),
    // -- Track 1 additive surface (PM ruling R1). New targets only; every
    // pre-existing target keeps its meaning and encoding.
    Goal(GoalId),
    Anchor(AnchorId),
    GateArtefact(GateArtefactId),
    Clarification(ClarificationId),
    /// `issue_budgets` is keyed by the stable `(project_id, issue_id)` pair.
    IssueBudget {
        project_id: SafeId,
        issue_id: SafeId,
    },
    /// `repair_cycles` is keyed by `(project_id, issue_id, ordinal)`.
    RepairCycle {
        project_id: SafeId,
        issue_id: SafeId,
        ordinal: u8,
    },
    WatchdogEpisode(SafeId),
    /// `invocation_admissions` producer for the v2 dispatch/manifest/canary FKs.
    Admission(AdmissionId),
    Manifest(ManifestId),
    Canary(CanaryId),
    UsageStep(SafeId),
    ReadinessCertificate(CertificateId),
    AdapterStore(SafeId),
    Attention(super::primitives::AttentionId),
    Criterion(CriterionId),
    AnchorCriterion {
        anchor_id: AnchorId,
        criterion_id: CriterionId,
    },
    TaskCriterion {
        task_id: TaskId,
        criterion_id: CriterionId,
    },
    ObjectCriterion {
        object_kind: SafeCode,
        object_id: SafeId,
        criterion_id: CriterionId,
    },
    CheckResult(super::primitives::CheckResultId),
}

/// No `AppendOutbox` op: outbox intents travel only in `StateTxn.outbox`
/// (PM decision P1-13) so one intent cannot commit twice.
///
/// `Eq` is intentionally absent: `InsertUsageStep` carries the typed adapter
/// `UsageStep` whose D44 cost is an `f64`.
#[derive(Debug, Clone, PartialEq)]
pub enum StateOp {
    BeginDaemonGeneration {
        started_at_ms: UtcMillis,
    },
    MarkCleanShutdown {
        at: UtcMillis,
    },
    RecordLaunchIntent {
        dispatch_id: DispatchId,
        attempt_id: AttemptId,
        admission_id: AdmissionId,
        manifest_id: ManifestId,
        canary_id: CanaryId,
        lease_id: Option<LeaseId>,
        fence: Fence,
        intent_state: DispatchIntentState,
    },
    RecordProcessIdentity {
        dispatch_id: DispatchId,
        identity: ProcessIdentity,
        executable_digest: Sha256Digest,
        job_generation: JobGeneration,
        observed_state: ProcessObservedState,
    },
    UpdateOwnedProcessState {
        observed_state: ProcessObservedState,
    },
    TransitionAttempt {
        from: AttemptState,
        to: AttemptState,
    },
    TransitionDispatch {
        from: DispatchState,
        to: DispatchState,
    },
    TransitionTask {
        from: TaskState,
        to: TaskState,
    },
    ParkRecoveryRequired {
        reason: RecoveryReason,
        finding: super::primitives::RecoveryFindingId,
    },
    InsertEvidence {
        evidence: EvidenceRecord,
    },
    RecordTerminationProof {
        proof: TerminationProofEvidence,
    },
    ConsumeGrant {
        approval_id: ApprovalId,
        action_id: super::primitives::ActionId,
        consumed_at_ms: UtcMillis,
    },
    RecordInbox {
        source: super::adapter::InboxSource,
        key: super::adapter::InboxKey,
        digest: Sha256Digest,
        aggregate_sequence: u64,
    },
    // -- Track 1 additive surface (PM ruling R1). No existing variant changes
    // meaning, encoding or validation; these are new operations on the same
    // single writer thread with the same transaction rules.
    //
    // `issue_budgets.repair_count < 2`, the next ordinal 1..2 in
    // `repair_cycles`, and the linked repair attempt commit atomically. The
    // same trigger key with the identical failed-candidate digest returns the
    // existing reservation; different content conflicts.
    ReserveRepair {
        repair_cycle_id: SafeId,
        project_id: SafeId,
        issue_id: SafeId,
        ordinal: u8,
        trigger_key: SafeCode,
        failed_candidate_digest: Sha256Digest,
        attempt_id: AttemptId,
        budget_expected_revision: Option<Revision>,
        created_at_ms: UtcMillis,
    },
    /// `goals.clarification_count < 3`, the next ordinal 1..3 in
    /// `clarification_requests`, and the count increment commit atomically.
    /// Same `ask_key` + same question digest resumes without incrementing;
    /// the same key with a different question is a conflict.
    ReserveClarification {
        clarification_id: ClarificationId,
        goal_id: GoalId,
        ordinal: u8,
        ask_key: SafeCode,
        question_digest: Sha256Digest,
        question: super::primitives::SafeText,
        outbox_ref: Option<OutboxId>,
        goal_expected_revision: Option<Revision>,
        created_at_ms: UtcMillis,
    },
    /// One diagnosis retry per attempt, reserved with the attempt retry-count
    /// increment, only while `retry_count < 2`.
    ReserveDiagnosisRetry {
        episode_key: SafeId,
        attempt_id: AttemptId,
        stalled_progress_sequence: u64,
        diagnosis_retry_effect: SafeId,
        attempt_expected_revision: Option<Revision>,
        created_at_ms: UtcMillis,
    },
    /// Outbox delivery state machine. `INSERT OR REPLACE`-style resurrection
    /// is impossible here: `Acknowledged` has no outgoing transition and the
    /// insert path never re-pends an acknowledged intent.
    TransitionOutbox {
        from: OutboxState,
        to: OutboxState,
        observed_at_ms: UtcMillis,
    },
    /// Records the machine-observed session id once; a different id cannot
    /// overwrite the observed one.
    AttachSessionId {
        session_id: SessionId,
        observed_at_ms: UtcMillis,
    },
    /// Lease reservation/lifecycle. A lease is retained (`RecoveryHeld`) when
    /// its outcome is uncertain; there is no delete operation.
    InsertLease {
        lease: LeaseRecord,
    },
    TransitionLease {
        from: LeaseState,
        to: LeaseState,
    },
    InsertTask {
        task_id: TaskId,
        goal_id: Option<GoalId>,
        state: TaskState,
    },
    InsertAnchor {
        anchor_id: AnchorId,
        goal_id: GoalId,
        anchor_sha: GitSha,
        state: SafeCode,
    },
    InsertGateArtefact {
        artefact_id: GateArtefactId,
        gate: u8,
        revision: Revision,
        digest: Sha256Digest,
    },
    /// Producer for the v2 `dispatches.admission_id` FK. An admission is
    /// recorded before the launch intent that references it.
    InsertInvocationAdmission {
        admission_id: AdmissionId,
        attempt_id: AttemptId,
        manifest_id: ManifestId,
        canary_id: CanaryId,
        created_at_ms: UtcMillis,
    },
    /// Immutable capability manifest; a fingerprint change issues a new
    /// manifest, never an edit of an existing row.
    InsertCapabilityManifest {
        manifest: CapabilityManifest,
    },
    InsertCanaryResult {
        canary_id: CanaryId,
        adapter_id: AdapterId,
        record: CanaryRecord,
        created_at_ms: UtcMillis,
    },
    InsertUsageStep {
        step: UsageStep,
        usage_step_id: SafeId,
    },
    /// Opaque readiness-certificate reference. The D27 13-check DTO is #32's
    /// scope; this row carries only the handle, fingerprint and verdict.
    InsertReadinessCertificate {
        certificate_id: CertificateId,
        input_fingerprint: FingerprintDigest,
        current: bool,
        reason: Option<CertificateInvalidReason>,
        created_at_ms: UtcMillis,
    },
    InsertAdapterStore {
        store_id: SafeId,
        attempt_id: AttemptId,
        absolute_identity: WindowsAbsolutePath,
        session_id: Option<SessionId>,
        export_state: SafeCode,
        updated_at_ms: UtcMillis,
    },
    /// Attention rows are deduplicated by their stable open key; a duplicate
    /// insert returns the existing row instead of creating a second finding.
    InsertAttention {
        attention_id: super::primitives::AttentionId,
        object_kind: SafeCode,
        object_id: SafeId,
        reason: SafeCode,
        dedupe_key: SafeCode,
        created_at_ms: UtcMillis,
    },
    ResolveAttention {
        resolved_at_ms: UtcMillis,
    },
    /// Criterion definitions and their coverage edges. Drift reports (A.1.4)
    /// are computed from these durable rows; a finding never rewrites them.
    InsertCriterion {
        criterion_id: CriterionId,
        text: super::primitives::SafeText,
    },
    /// Current-anchor membership: the anchor's criterion set.
    BindAnchorCriterion {
        anchor_id: AnchorId,
        criterion_id: CriterionId,
    },
    /// Task-to-criterion edge. This is the direct coverage edge; enabling
    /// paths are planned work and never count as coverage here.
    BindTaskCriterion {
        task_id: TaskId,
        criterion_id: CriterionId,
    },
    /// Scope-tagged criterion edge for every other active object type.
    BindObjectCriterion {
        object_kind: SafeCode,
        object_id: SafeId,
        criterion_id: CriterionId,
        goal_id: GoalId,
        anchor_id: AnchorId,
    },
    /// Check result with its exact scope. `valid` is the invalidation-audited
    /// flag: NOT RUN is never recorded as a PASS.
    InsertCheckResult {
        check_result_id: super::primitives::CheckResultId,
        check_manifest_id: Option<super::primitives::CheckManifestId>,
        goal_id: GoalId,
        anchor_id: AnchorId,
        criterion_id: CriterionId,
        candidate_sha: GitSha,
        status: super::status::EvidenceState,
        valid: bool,
        created_at_ms: UtcMillis,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    pub request_id: StateRequestId,
    pub generation: DaemonGeneration,
    pub committed_at_ms: UtcMillis,
    /// Present iff at least one audit draft was appended.
    pub audit_sequence: Option<AuditSequence>,
    pub audit_head: AuditHead,
    pub revisions: Vec<ObjectRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRevision {
    pub target: StateTarget,
    pub revision: Revision,
}

// ---------------------------------------------------------------------------
// Queries (C4 §5.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateQuery {
    CurrentOwnership,
    RecoveryView {
        generation: DaemonGeneration,
    },
    DispatchView {
        dispatch_id: DispatchId,
    },
    AttemptView {
        attempt_id: AttemptId,
    },
    AuditHead,
    ReadinessCertificate {
        certificate_id: CertificateId,
        input_fingerprint: FingerprintDigest,
    },
    OutboxView {
        outbox_id: OutboxId,
    },
    // -- Track 1 additive reads (R1/R6). `RecoveryView` stays frozen.
    OrphanReport {
        task_id: Option<TaskId>,
    },
    BlindSpotReport {
        anchor_id: Option<AnchorId>,
    },
    AttentionView,
    LeaseView {
        lease_id: LeaseId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateReply {
    CurrentOwnership(DaemonOwnership),
    RecoveryView(RecoveryView),
    DispatchView(DispatchView),
    AttemptView(AttemptView),
    AuditHead(AuditHead),
    ReadinessCertificate(super::certificate::CertificateVerdict),
    OutboxView(OutboxView),
    OrphanReport(OrphanReport),
    BlindSpotReport(BlindSpotReport),
    AttentionView(AttentionView),
    LeaseView(LeaseView),
}

/// One typed drift finding. `attention_key` is stable for the same finding so
/// it can be used as an attention dedupe key without rewriting the anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftFinding {
    pub kind: DriftKind,
    pub object_kind: DriftObjectKind,
    pub object_id: SafeId,
    pub criterion_id: Option<CriterionId>,
    pub attention_key: SafeCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriftKind {
    /// A row points at a missing parent/link (`orphan` SQL).
    Orphan,
    /// An active object has no `object_criteria` row for a required criterion.
    MissingObjectCriterion,
    /// An `object_criteria` row links a criterion the object does not declare.
    MismatchedObjectCriterion,
    /// A current anchor criterion has no valid PASS and no open covering work.
    BlindSpot,
    /// A lease whose outcome is uncertain is retained, never dropped.
    UncertainLease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriftObjectKind {
    Goal,
    Anchor,
    Task,
    Attempt,
    Dispatch,
    Lease,
    Evidence,
    CheckResult,
    Review,
    AdapterStore,
    Attention,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanReport {
    pub findings: Vec<DriftFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindSpotReport {
    pub findings: Vec<DriftFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionRecord {
    pub attention_id: super::primitives::AttentionId,
    pub object_kind: SafeCode,
    pub object_id: SafeId,
    pub reason: SafeCode,
    pub dedupe_key: SafeCode,
    pub state: AttentionState,
    pub created_at_ms: UtcMillis,
    pub resolved_at_ms: Option<UtcMillis>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttentionState {
    Open,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionView {
    pub rows: Vec<AttentionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseView {
    pub lease_id: LeaseId,
    pub attempt_id: AttemptId,
    pub kind: LeaseKind,
    pub scope: LeaseScope,
    pub generation: DaemonGeneration,
    pub fence: Fence,
    pub state: LeaseState,
}

/// Typed records mirroring the designed tables — never free-form rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryView {
    pub generation: DaemonGeneration,
    pub daemon: DaemonGenerationRecord,
    pub launch_intents: Vec<LaunchIntentRecord>,
    pub owned_processes: Vec<OwnedProcessRecord>,
    pub leases: Vec<LeaseRecord>,
    pub attempts: Vec<AttemptRecord>,
    pub dispatches: Vec<DispatchRecord>,
    /// Added by PM decision P1-4 so Doctor can reconcile adapter sessions.
    pub adapter_sessions: Vec<AdapterSessionRecord>,
    pub audit_head: AuditHead,
    pub pending_outbox: Vec<OutboxRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonGenerationRecord {
    pub generation: DaemonGeneration,
    pub started_at_ms: UtcMillis,
    pub clean_shutdown: bool,
    pub state: DaemonGenerationState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchIntentRecord {
    pub dispatch_id: DispatchId,
    pub attempt_id: AttemptId,
    pub admission_id: AdmissionId,
    pub fence: Fence,
    pub intent_state: DispatchIntentState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedProcessRecord {
    pub process_record_id: ProcessRecordId,
    pub dispatch_id: DispatchId,
    pub identity: Option<ProcessIdentity>,
    pub executable_digest: Sha256Digest,
    pub job_generation: JobGeneration,
    pub observed_state: ProcessObservedState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub lease_id: LeaseId,
    pub attempt_id: AttemptId,
    pub kind: LeaseKind,
    pub scope: LeaseScope,
    pub generation: DaemonGeneration,
    pub fence: Fence,
    pub state: LeaseState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseKind {
    Scratch,
    Implementation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseScope {
    ScratchDirectory(WindowsAbsolutePath),
    Repository {
        worktree: WindowsAbsolutePath,
        branch: BranchName,
        base_sha: GitSha,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Reserved,
    Active,
    RecoveryHeld,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    pub attempt_id: AttemptId,
    pub state: AttemptState,
    pub retry_count: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRecord {
    pub dispatch_id: DispatchId,
    pub attempt_id: AttemptId,
    pub ordinal: DispatchOrdinal,
    pub binding_kind: super::dispatch::BindingKind,
    pub state: DispatchState,
    pub session_id: Option<SessionId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    pub outbox_id: OutboxId,
    pub destination: OutboxDestination,
    pub key: OutboxKey,
    pub aggregate_sequence: u64,
    pub state: OutboxState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxView {
    pub intent: OutboxIntent,
    pub last_observed_at: Option<UtcMillis>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchView {
    pub record: DispatchRecord,
    pub intent: Option<DispatchIntentState>,
    pub session: Option<SessionId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptView {
    pub record: AttemptRecord,
    pub active_dispatch: Option<DispatchId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxIntent {
    pub outbox_id: OutboxId,
    pub destination: OutboxDestination,
    pub key: OutboxKey,
    pub aggregate_sequence: u64,
    pub payload_digest: Sha256Digest,
    pub state: OutboxState,
}

/// `Fake` is test-only (PM decision §G.1) and never a production value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxDestination {
    Trello,
    #[cfg(any(test, feature = "test-support"))]
    Fake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Pending,
    InFlight,
    Acknowledged,
    Failed,
    Unknown,
}

// ---------------------------------------------------------------------------
// Ownership and certificate verdict (C6 §7.7)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonOwnership {
    pub generation: DaemonGeneration,
    pub previous_generation: Option<DaemonGeneration>,
    pub previous_clean_shutdown: Option<bool>,
    pub schema: SchemaVersion,
}

// ---------------------------------------------------------------------------
// Errors (C4 §5.4)
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("state writer is unavailable")]
    WriterUnavailable,
    #[error("state channel is full; capacity {capacity}")]
    Backpressure { capacity: usize },
    #[error("state transaction exceeds {limit} bytes")]
    TransactionTooLarge { limit: usize },
    #[error("state transaction has no mutations, audit or outbox intents")]
    EmptyTransaction,
    #[error("duplicate state target {0:?} without an explicit order")]
    DuplicateTarget(StateTarget),
    #[error("expected revision {expected:?} for {target:?}, found {actual:?}")]
    Conflict {
        target: StateTarget,
        expected: Revision,
        actual: Revision,
    },
    #[error("daemon generation {found:?} is not current (expected {expected:?})")]
    NotCurrentGeneration {
        expected: DaemonGeneration,
        found: DaemonGeneration,
    },
    #[error("schema {found:?} is newer than supported {supported:?}")]
    SchemaNewer {
        found: SchemaVersion,
        supported: SchemaVersion,
    },
    #[error("migration {migration:?} checksum does not match")]
    MigrationChecksumMismatch {
        migration: super::schema::MigrationId,
    },
    #[error("foreign key constraint {constraint} failed")]
    ForeignKeyViolation { constraint: &'static str },
    #[error("constraint {constraint} failed")]
    ConstraintViolation { constraint: &'static str },
    #[error("object {target:?} was not found")]
    NotFound { target: StateTarget },
    #[error("invalid transition {from} -> {to}")]
    InvalidTransition {
        from: &'static str,
        to: &'static str,
    },
    #[error("state is in recovery_required: {reason:?}")]
    RecoveryRequired { reason: RecoveryReason },
    #[error("audit chain is unavailable")]
    AuditChainUnavailable,
    #[error("encoding failed for {field}")]
    Encode { field: &'static str },
    #[error("internal state error {code:?}")]
    Internal {
        code: super::schema::InternalErrorCode,
    },
}

impl StateError {
    /// A pin failure is recorded as NOT RUN with its reason, never a state
    /// error; this conversion exists so callers cannot lose the reason.
    pub fn not_run_reason(failure: PinFailure) -> super::status::NotRunReason {
        failure.not_run_reason()
    }
}

/// State request ids are opaque; this helper keeps test code from inventing
/// display-name identities.
pub fn request_id(value: &str) -> Result<StateRequestId, super::primitives::IdError> {
    StateRequestId::new(value.to_owned())
}

/// Safe id alias used by the daemon composition root for store identity.
pub type StoreId = SafeId;
