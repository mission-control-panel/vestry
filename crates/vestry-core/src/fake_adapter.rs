//! Test-only fake adapter (A.2.7; LLD §1; T41 §7.2).
//!
//! Compiled with `cfg(test)` or the `test-support` feature and never shipped
//! as a runtime path (the release guard proves the feature and `vestry-testkit`
//! are absent from the `vestryd` release tree). The fake exercises the
//! synthetic end-to-end flow of §A.4: admission → manifest/canary refs →
//! dispatch intent → fake spawn → observed NDJSON → usage/audit/outbox.
//!
//! A fake PASS is **integration evidence, not qualification**: no model,
//! provider or child process is involved, and the canary capability stays
//! `unverified` for production purposes.

use crate::adapter::{self, build_environment, Admission, EnvironmentPlan, PreflightRequest};
use crate::contracts::adapter::{
    AdapterError, Architecture, CanaryEvidence, CanaryRecord, CanaryValidity, CapabilityEntry,
    CapabilityId, CapabilityManifest, CapabilityState, DispatchPath, ManifestValidity,
    NormalizedEvent, OperatingSystem, Platform, Role, SessionObservation, StepFinishEvent,
    ToolName, UsageSource, UsageStep,
};
use crate::contracts::audit::{
    AuditAction, AuditActor, AuditEventDraft, AuditOutcome, AuditScope, PolicyRef, StateCode,
};
use crate::contracts::dispatch::{
    DispatchBinding, DispatchCommon, PathSnapshot, PluginSnapshot, PreAnchorDiscovery,
};
use crate::contracts::pin::{
    AdapterId, AdapterVersion, ApiAliasOrTag, CredentialRef, DataCollection, Endpoint,
    IdentityChannel, InstallationVersion, LogicalModelId, ModelPin, PinField, ProviderId,
    RoutePolicy, TargetKind,
};
use crate::contracts::primitives::{
    AdmissionId, AttemptId, CanaryId, CreationFiletime, DaemonGeneration, DispatchId,
    DispatchOrdinal, EvidenceId, EvidenceRevision, Fence, GoalId, JobGeneration, ManifestId,
    PartId, PinRevision, PolicyRevision, ProcessRecordId, RedactionVersion, Revision,
    RouteFingerprint, SafeCode, SafeId, SafeRelativePath, ScratchScope, SessionId, Sha256Digest,
    UtcMillis, WindowsAbsolutePath,
};
use crate::contracts::state::{
    request_id, OutboxDestination, OutboxIntent, OutboxState, OutboxView, StateMutation, StateOp,
    StateQuery, StateReply, StateTarget, StateTxn,
};
use crate::contracts::status::{
    AttemptState, DispatchIntentState, DispatchState, EvidenceIntegrity, EvidenceRecord,
    EvidenceType, ProcessObservedState,
};
use crate::ndjson::{self, LineFramer, UsageAcceptance, UsageDeduplicator};
use crate::state::SqliteStateStore;

pub const FAKE_SESSION: &str = "sess_fake";
pub const FAKE_EXIT_CODE: u32 = 0;

/// A deterministic, model-free adapter fixture.
pub struct FakeAdapter {
    pub adapter_id: AdapterId,
    pub manifest: CapabilityManifest,
    pub canary: CanaryRecord,
    pub environment: EnvironmentPlan,
    pub policy_digest: Sha256Digest,
    pub route_fingerprint: RouteFingerprint,
    pub required: Vec<CapabilityId>,
    /// Synthetic NDJSON, including one `Bearer` token that must never be
    /// persisted verbatim.
    pub script: Vec<String>,
}

impl FakeAdapter {
    pub fn qualified() -> Self {
        let permission_json =
            br#"{"rules":[{"pattern":"*","action":"deny"},{"pattern":"bash","action":"deny"}]}"#;
        let database = WindowsAbsolutePath::new(r"C:\work\opencode\attempt.db").expect("db path");
        let environment = build_environment(
            &crate::contracts::adapter::EnvironmentAllowlist::empty(),
            permission_json,
            database,
            None,
        )
        .expect("environment");
        let manifest_id = ManifestId::new("manifest_fake").expect("manifest");
        let canary_id = CanaryId::new("canary_fake").expect("canary");
        let pin = fake_pin();
        let policy_digest = environment.permission.fingerprint();
        let route_fingerprint = RouteFingerprint(Sha256Digest::digest(b"fake-route"));
        let manifest = CapabilityManifest {
            manifest_id: manifest_id.clone(),
            schema_version: 1,
            adapter_id: AdapterId::new("fake-adapter").expect("adapter"),
            installation_version: InstallationVersion::new("1.0.0").expect("version"),
            executable_digest: Sha256Digest::digest(b"fake-executable"),
            environment_fingerprint: environment.fingerprint,
            policy_profile_digest: policy_digest,
            requested_model_pin: pin.clone(),
            qualified_at: UtcMillis(1_763_100_000_000),
            platform: Platform {
                os: OperatingSystem::Windows,
                arch: Architecture::X86_64,
            },
            evidence_revision: EvidenceRevision(1),
            capabilities: vec![
                supported(CapabilityId::FinalToolPolicy),
                supported(CapabilityId::StepUsage),
                supported(CapabilityId::SanitizedExport),
            ],
            validity: ManifestValidity::Current,
        };
        let canary = CanaryRecord {
            canary_id,
            manifest_id,
            dispatch_path: DispatchPath::CliDefault,
            role: Role::Worker,
            policy_digest,
            model_pin: pin,
            route_fingerprint,
            result: crate::contracts::status::EvidenceStatus::pass(),
            evidence: CanaryEvidence::FinalToolInventory {
                session_id: SessionId::new(FAKE_SESSION).expect("session"),
                inventory_digest: Sha256Digest::digest(b"fake-inventory"),
                tool_names: vec![ToolName(SafeCode::new("read").expect("tool"))],
            },
            evidence_digest: Sha256Digest::digest(b"fake-canary-evidence"),
            observed_at: UtcMillis(1_763_100_000_000),
            validity: CanaryValidity::Current,
        };
        Self {
            adapter_id: AdapterId::new("fake-adapter").expect("adapter"),
            manifest,
            canary,
            environment,
            policy_digest,
            route_fingerprint,
            required: vec![CapabilityId::FinalToolPolicy, CapabilityId::StepUsage],
            script: fake_script(),
        }
    }

    /// The synthetic NDJSON script (one physical record per element).
    pub fn script_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for line in &self.script {
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
        }
        bytes
    }

    /// Frames and normalizes the script. Usage is deduplicated by
    /// `(attempt, session, part)`; malformed lines become explicit
    /// `NormalizedEvent::Malformed` findings.
    pub fn observe(&self, attempt: &AttemptId) -> Result<FakeObservation, String> {
        let bytes = self.script_bytes();
        let mut framer = LineFramer::new();
        // Deliberately split the stream inside a line and inside UTF-8-safe
        // boundaries: framing must be incremental.
        let mut framed = Vec::new();
        for chunk in bytes.chunks(37) {
            framed.extend(framer.push(chunk));
        }
        if let Some(trailing) = framer.finish() {
            framed.push(trailing);
        }
        let mut events = Vec::new();
        let mut dedup = UsageDeduplicator::new();
        let mut stream_complete = true;
        for line in framed {
            match line {
                ndjson::FramedLine::Malformed { class, .. } => {
                    stream_complete = false;
                    events.push(NormalizedEvent::Malformed { class });
                }
                ndjson::FramedLine::Line(raw) => {
                    let redacted = ndjson::redact_secrets(&raw);
                    let value: serde_json::Value = serde_json::from_str(&redacted.text)
                        .map_err(|_| "fake script line is not JSON".to_owned())?;
                    let outer = value
                        .get("type")
                        .and_then(|kind| kind.as_str())
                        .is_some_and(|kind| kind == "step_finish");
                    let inner = value
                        .get("type")
                        .and_then(|kind| kind.as_str())
                        .is_some_and(|kind| kind == "step-finish");
                    if !outer && !inner {
                        events.push(NormalizedEvent::Unknown {
                            line_digest: Sha256Digest::digest(redacted.text.as_bytes()),
                            length: redacted.text.len() as u64,
                        });
                        continue;
                    }
                    let step = fake_usage(&value, attempt)?;
                    match dedup.accept(step.clone()) {
                        Ok(UsageAcceptance::Recorded) => {}
                        Ok(UsageAcceptance::Duplicate) => continue,
                        Err(error) => return Err(format!("usage dedupe failed: {error}")),
                    }
                    let event = StepFinishEvent {
                        session_id: step.key.session_id.clone(),
                        part_id: step.key.part_id.clone(),
                        message_id: None,
                        usage: step.clone(),
                        snapshot: None,
                    };
                    events.push(if outer {
                        NormalizedEvent::OuterStepFinish(event)
                    } else {
                        NormalizedEvent::InnerStepFinish(event)
                    });
                }
            }
        }
        let usage: Vec<UsageStep> = dedup.steps().cloned().collect();
        Ok(FakeObservation {
            observation: SessionObservation {
                events,
                stream_complete,
                exit_code: Some(FAKE_EXIT_CODE),
                stderr_digest: None,
            },
            usage,
        })
    }
}

pub struct FakeObservation {
    pub observation: SessionObservation,
    pub usage: Vec<UsageStep>,
}

fn supported(id: CapabilityId) -> CapabilityEntry {
    CapabilityEntry {
        id,
        state: CapabilityState::Supported,
        conditions: Vec::new(),
        proof_ids: Vec::new(),
        limitations: Vec::new(),
    }
}

pub fn fake_pin() -> ModelPin {
    ModelPin {
        pin_revision: PinField::Present(PinRevision::FIRST),
        target_kind: PinField::Present(TargetKind::FreeTier),
        provider: PinField::Present(ProviderId::new("openrouter").expect("provider")),
        logical_model: PinField::Present(LogicalModelId::new("model").expect("model")),
        api_alias_or_tag: PinField::Present(ApiAliasOrTag::new("model:free").expect("alias")),
        weight_digest: PinField::Absent,
        runtime_version: PinField::Absent,
        model_details: PinField::Absent,
        endpoint: PinField::Present(Endpoint::new("https://openrouter.ai/api").expect("endpoint")),
        route_policy: PinField::Present(RoutePolicy {
            allow_fallbacks: false,
            order: Vec::new(),
            only: Vec::new(),
            require_parameters: true,
            data_collection: DataCollection::Deny,
            disable_model_fallback: true,
            disable_provider_fallback: true,
        }),
        identity_channel: PinField::Present(IdentityChannel::OpenRouterGeneration),
        adapter_executable_digest: PinField::Present(Sha256Digest::digest(b"fake-executable")),
        adapter_version: PinField::Present(AdapterVersion::new("1").expect("version")),
        config_digest: PinField::Present(Sha256Digest::digest(b"fake-config")),
        credential_ref: PinField::Present(
            CredentialRef::new("credential:fake").expect("credential"),
        ),
        allowed_variants: PinField::Absent,
    }
}

fn fake_script() -> Vec<String> {
    vec![
        r#"{"type":"step_finish","session":"sess_fake","part":"prt_1","input":10,"output":5,"cache_read":2,"cache_write":1,"total":15,"cost":0.0}"#.to_owned(),
        r#"{"type":"step-finish","session":"sess_fake","part":"prt_2","input":7,"output":3,"cache_read":null,"cache_write":null,"total":10,"cost":null}"#.to_owned(),
        // A repeat of the first identity: deduplicated, never summed.
        r#"{"type":"step_finish","session":"sess_fake","part":"prt_1","input":10,"output":5,"cache_read":2,"cache_write":1,"total":15,"cost":0.0}"#.to_owned(),
        // Partial line of a pretty-printed record: explicit Multiline finding.
        r#"  "usage": {"#.to_owned(),
        // Secret-shaped diagnostic that must never be persisted verbatim.
        r#"{"type":"diagnostic","authorization":"Bearer abcdefghijklmnopqrstuvwx"}"#.to_owned(),
    ]
}

fn fake_usage(value: &serde_json::Value, attempt: &AttemptId) -> Result<UsageStep, String> {
    let field = |name: &str| -> Result<&serde_json::Value, String> {
        value.get(name).ok_or_else(|| format!("missing {name}"))
    };
    let text = |name: &str| -> Result<String, String> {
        field(name)?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{name} is not a string"))
    };
    let count = |name: &str| -> Result<Option<u64>, String> {
        match field(name) {
            Ok(serde_json::Value::Null) | Err(_) => Ok(None),
            Ok(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| format!("{name} is not a nonnegative integer")),
        }
    };
    let counters = crate::contracts::adapter::TokenCounters {
        input: count("input")?.ok_or("input is required")?,
        output: count("output")?.ok_or("output is required")?,
        cache_read: count("cache_read")?,
        cache_write: count("cache_write")?,
        reasoning: count("reasoning")?,
        total: count("total")?,
    };
    let cost = value.get("cost").and_then(|cost| cost.as_f64());
    Ok(UsageStep {
        key: crate::contracts::adapter::UsageStepKey {
            attempt_id: attempt.clone(),
            session_id: SessionId::new(text("session")?).map_err(|error| error.to_string())?,
            part_id: PartId::new(text("part")?).map_err(|error| error.to_string())?,
        },
        counters,
        cost,
        model_evidence: crate::contracts::primitives::ModelEvidenceRef::new("evid_fake")
            .map_err(|error| error.to_string())?,
        duration_ms: None,
        source: UsageSource::StepFinishStdout,
    })
}

/// Admission via the shared preflight with the adapter's own bindings.
pub fn preflight(
    adapter: &FakeAdapter,
    binding: &DispatchBinding,
    certificate: Option<&crate::contracts::certificate::CertificateVerdict>,
) -> Result<Admission, AdapterError> {
    adapter::preflight(&PreflightRequest {
        binding,
        manifest: &adapter.manifest,
        canary: &adapter.canary,
        policy_digest: adapter.policy_digest,
        route_fingerprint: adapter.route_fingerprint,
        environment: &adapter.environment.allowlist,
        permission: &adapter.environment.permission,
        required: &adapter.required,
        current_conditions: &[],
        certificate,
    })
}

/// A synthetic pre-anchor discovery binding for the fake role.
pub fn discovery_binding(admission: &str, attempt: &str) -> DispatchBinding {
    DispatchBinding::PreAnchorDiscovery(PreAnchorDiscovery {
        common: DispatchCommon {
            executable_digest: Sha256Digest::digest(b"fake-executable"),
            arguments: vec!["--version".to_owned()],
            config_bytes: crate::contracts::dispatch::CanonicalBytes::new(b"{}".to_vec()),
            policy_bytes: crate::contracts::dispatch::CanonicalBytes::new(b"{}".to_vec()),
            shell_path: None,
            path_snapshot: PathSnapshot {
                entries: Vec::new(),
                resolved_executable: WindowsAbsolutePath::new(r"C:\work\opencode.exe")
                    .expect("exe"),
            },
            plugin_snapshot: PluginSnapshot {
                configured_origins: Vec::new(),
                observed_origins: Vec::new(),
                fingerprint: Sha256Digest::digest(b"plugins"),
            },
            model_pin: fake_pin(),
            credential_refs: vec![CredentialRef::new("credential:fake").expect("credential")],
        },
        goal_id: GoalId::new("goal_fake").expect("goal"),
        intake_digest: Sha256Digest::digest(b"intake"),
        intake_revision: Revision(1),
        target_digest: Sha256Digest::digest(b"target"),
        scratch_scope: ScratchScope::new("scratch/goal_fake").expect("scratch"),
        role: Role::Discovery,
        admission_id: AdmissionId::new(admission).expect("admission"),
        attempt_id: AttemptId::new(attempt).expect("attempt"),
        dispatch_ordinal: DispatchOrdinal::FIRST,
        fence: Fence::INITIAL,
    })
}

/// End-to-end synthetic dispatch on a fresh state store.
///
/// Order: generation → producers + launch intent (+ fake outbox) → identity →
/// observed NDJSON → usage/evidence/audit + running transition. No external
/// effect is performed; the outbox sink is `Fake`.
pub struct SyntheticRun {
    pub admission: Admission,
    pub observation: SessionObservation,
    pub usage: Vec<UsageStep>,
    pub outbox_state: OutboxState,
    pub audit_sequence: u64,
    pub dispatch_state: DispatchState,
    pub attempt_state: AttemptState,
}

pub async fn run_synthetic_dispatch(
    store: &SqliteStateStore,
    adapter: &FakeAdapter,
    dispatch: &str,
    attempt: &str,
) -> Result<SyntheticRun, String> {
    let generation = DaemonGeneration(1);
    let submitted_ms = UtcMillis(1_763_100_000_000);
    let txn = |name: &str,
               mutations: Vec<StateMutation>,
               audit: Vec<AuditEventDraft>,
               outbox: Vec<OutboxIntent>| {
        StateTxn::new(
            request_id(name).expect("request id"),
            generation,
            submitted_ms,
            mutations,
            audit,
            outbox,
        )
        .expect("valid txn")
    };

    store
        .submit(txn(
            "fake-begin",
            vec![StateMutation {
                target: StateTarget::DaemonGeneration,
                expected_revision: None,
                op: StateOp::BeginDaemonGeneration {
                    started_at_ms: submitted_ms,
                },
            }],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .map_err(|error| format!("begin: {error:?}"))?;

    let admission_id = AdmissionId::new(format!("adm_{attempt}")).expect("admission");
    let binding = discovery_binding(admission_id.as_str(), attempt);
    let admission =
        preflight(adapter, &binding, None).map_err(|error| format!("preflight: {error:?}"))?;
    let dispatch_id = DispatchId::new(dispatch).expect("dispatch");
    let attempt_id = AttemptId::new(attempt).expect("attempt");

    let launch_audit = AuditEventDraft {
        schema_version: 1,
        actor: AuditActor::Supervisor { generation },
        action: AuditAction::StateTransition {
            from: StateCode::Reserved,
            to: StateCode::LaunchIntent,
        },
        scope: AuditScope::Daemon { generation },
        policy_refs: vec![PolicyRef::revision(PolicyRevision(1))],
        evidence_refs: Vec::new(),
        outcome: AuditOutcome::Succeeded,
        recorded_at_ms: submitted_ms,
    };
    store
        .submit(txn(
            "fake-launch",
            vec![
                StateMutation {
                    target: StateTarget::Manifest(adapter.manifest.manifest_id.clone()),
                    expected_revision: None,
                    op: StateOp::InsertCapabilityManifest {
                        manifest: adapter.manifest.clone(),
                    },
                },
                StateMutation {
                    target: StateTarget::Canary(adapter.canary.canary_id.clone()),
                    expected_revision: None,
                    op: StateOp::InsertCanaryResult {
                        canary_id: adapter.canary.canary_id.clone(),
                        adapter_id: adapter.adapter_id.clone(),
                        record: adapter.canary.clone(),
                        created_at_ms: submitted_ms,
                    },
                },
                StateMutation {
                    target: StateTarget::Admission(admission_id.clone()),
                    expected_revision: None,
                    op: StateOp::InsertInvocationAdmission {
                        admission_id: admission_id.clone(),
                        attempt_id: attempt_id.clone(),
                        manifest_id: adapter.manifest.manifest_id.clone(),
                        canary_id: adapter.canary.canary_id.clone(),
                        created_at_ms: submitted_ms,
                    },
                },
                StateMutation {
                    target: StateTarget::Dispatch(dispatch_id.clone()),
                    expected_revision: None,
                    op: StateOp::RecordLaunchIntent {
                        dispatch_id: dispatch_id.clone(),
                        attempt_id: attempt_id.clone(),
                        admission_id: admission_id.clone(),
                        manifest_id: adapter.manifest.manifest_id.clone(),
                        canary_id: adapter.canary.canary_id.clone(),
                        lease_id: None,
                        fence: Fence::INITIAL,
                        intent_state: DispatchIntentState::Recorded,
                    },
                },
            ],
            vec![launch_audit],
            vec![OutboxIntent {
                outbox_id: crate::contracts::primitives::OutboxId::new(format!("out_{attempt}"))
                    .expect("outbox"),
                destination: OutboxDestination::Fake,
                key: crate::contracts::primitives::OutboxKey::new(format!("fake:{attempt}"))
                    .expect("key"),
                aggregate_sequence: 1,
                payload_digest: Sha256Digest::digest(b"fake-payload"),
                state: OutboxState::Pending,
            }],
        ))
        .await
        .map_err(|error| format!("launch: {error:?}"))?;

    let process = ProcessRecordId::new(format!("proc_{attempt}")).expect("process");
    store
        .submit(txn(
            "fake-identity",
            vec![StateMutation {
                target: StateTarget::OwnedProcess(process),
                expected_revision: None,
                op: StateOp::RecordProcessIdentity {
                    dispatch_id: dispatch_id.clone(),
                    identity: crate::contracts::process::ProcessIdentity {
                        pid: 4242,
                        creation_filetime: CreationFiletime(1),
                    },
                    executable_digest: Sha256Digest::digest(b"fake-executable"),
                    job_generation: JobGeneration(1),
                    observed_state: ProcessObservedState::Running,
                },
            }],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .map_err(|error| format!("identity: {error:?}"))?;

    let observed = adapter.observe(&attempt_id)?;
    let observation_digest = Sha256Digest::digest(
        serde_json::to_vec(&observed.observation)
            .map_err(|error| error.to_string())?
            .as_slice(),
    );
    let evidence = EvidenceRecord {
        evidence_id: EvidenceId::new(format!("ev_{attempt}")).expect("evidence"),
        artefact: crate::contracts::status::SafeArtifactRef {
            relative_path: SafeRelativePath::new(format!("runs/{attempt}/observation.json"))
                .expect("path"),
            digest: observation_digest,
            bytes: 0,
        },
        evidence_type: EvidenceType::SanitizedExport,
        producer: AuditActor::Supervisor { generation },
        revision: Revision(1),
        redaction_version: RedactionVersion::V1,
        integrity: EvidenceIntegrity::Verified,
        created_at_ms: submitted_ms,
    };
    let running_audit = AuditEventDraft {
        schema_version: 1,
        actor: AuditActor::Supervisor { generation },
        action: AuditAction::StateTransition {
            from: StateCode::LaunchIntent,
            to: StateCode::Running,
        },
        scope: AuditScope::Daemon { generation },
        policy_refs: vec![PolicyRef::revision(PolicyRevision(1))],
        evidence_refs: vec![evidence.evidence_id.clone()],
        outcome: AuditOutcome::Succeeded,
        recorded_at_ms: submitted_ms,
    };
    let mut mutations = vec![
        StateMutation {
            target: StateTarget::Attempt(attempt_id.clone()),
            expected_revision: None,
            op: StateOp::TransitionAttempt {
                from: AttemptState::LaunchIntent,
                to: AttemptState::Running,
            },
        },
        StateMutation {
            target: StateTarget::Dispatch(dispatch_id.clone()),
            expected_revision: None,
            op: StateOp::TransitionDispatch {
                from: DispatchState::LaunchIntent,
                to: DispatchState::Running,
            },
        },
        StateMutation {
            target: StateTarget::Evidence(evidence.evidence_id.clone()),
            expected_revision: None,
            op: StateOp::InsertEvidence {
                evidence: evidence.clone(),
            },
        },
    ];
    for (index, step) in observed.usage.iter().enumerate() {
        let step_id = SafeId::new(format!("usage_{attempt}_{index}")).expect("step id");
        mutations.push(StateMutation {
            target: StateTarget::UsageStep(step_id.clone()),
            expected_revision: None,
            op: StateOp::InsertUsageStep {
                step: step.clone(),
                usage_step_id: step_id,
            },
        });
    }
    let receipt = store
        .submit(txn(
            "fake-observe",
            mutations,
            vec![running_audit],
            Vec::new(),
        ))
        .await
        .map_err(|error| format!("observe: {error:?}"))?;

    let outbox_state = match store
        .query(StateQuery::OutboxView {
            outbox_id: crate::contracts::primitives::OutboxId::new(format!("out_{attempt}"))
                .expect("outbox"),
        })
        .await
        .map_err(|error| format!("outbox: {error:?}"))?
    {
        StateReply::OutboxView(OutboxView { intent, .. }) => intent.state,
        _ => return Err("unexpected outbox reply".to_owned()),
    };
    let (attempt_state, dispatch_state) = match store
        .query(StateQuery::RecoveryView { generation })
        .await
        .map_err(|error| format!("view: {error:?}"))?
    {
        StateReply::RecoveryView(view) => (
            view.attempts
                .first()
                .map(|record| record.state)
                .unwrap_or(AttemptState::Reserved),
            view.dispatches
                .first()
                .map(|record| record.state)
                .unwrap_or(DispatchState::Reserved),
        ),
        _ => return Err("unexpected view reply".to_owned()),
    };
    Ok(SyntheticRun {
        admission,
        observation: observed.observation,
        usage: observed.usage,
        outbox_state,
        audit_sequence: receipt.audit_sequence.map(|seq| seq.get()).unwrap_or(0),
        dispatch_state,
        attempt_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{
        CancelAck, CancelOutcome, CancelRequest, DiscoverRequest, DiscoveredInstallation,
        ExportEvidenceRequest, ObserveRequest, PhaseBFailClosedAdapter, QualifyRequest,
        ReconcileRequest, StartRequest,
    };
    use crate::canary::{
        self, classify_deny_probe, CanaryAttempts, CanaryOutcome, DenyProbeOutcome,
        MAX_CANARY_ATTEMPTS,
    };
    use crate::contracts::adapter::CapabilityManifest;
    use crate::contracts::certificate::CertificateVerdict;
    use crate::contracts::primitives::GitSha;

    #[tokio::test]
    async fn synthetic_dispatch_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStateStore::open(dir.path().join("state.db")).expect("open");
        let adapter = FakeAdapter::qualified();
        let run = run_synthetic_dispatch(&store, &adapter, "dsp_fake", "att_fake")
            .await
            .expect("synthetic run");

        assert_eq!(run.usage.len(), 2, "dedupe removes the repeated identity");
        assert_eq!(run.usage[0].counters.cache_read, Some(2));
        assert_eq!(run.usage[1].counters.cache_write, None);
        assert!(
            !run.observation.is_acceptable_success(),
            "a malformed line is never accepted as success"
        );
        assert_eq!(run.outbox_state, OutboxState::Pending);
        assert_eq!(run.audit_sequence, 2);
        assert_eq!(run.dispatch_state, DispatchState::Running);
        assert_eq!(run.attempt_state, AttemptState::Running);

        // The fake script's Bearer token never survives redaction. (The raw
        // fixture contains it on purpose; only the redacted form may be
        // persisted, and the persisted observation carries no raw text.)
        let redacted = ndjson::redact_secrets(&adapter.script[4]);
        assert!(redacted.redactions > 0);
        assert!(!redacted.text.contains("abcdefghijklmnopqrstuvwx"));
        assert_ne!(redacted.text, adapter.script[4]);

        // A synthetic PASS is integration evidence, not qualification.
        assert_eq!(
            canary::evaluate(
                &adapter.canary,
                &adapter.manifest,
                adapter.policy_digest,
                adapter.route_fingerprint
            )
            .expect("canary"),
            CanaryOutcome::Pass {
                canary_id: adapter.canary.canary_id.clone()
            }
        );
        store.close().expect("close");
    }

    #[tokio::test]
    async fn denial_matrix_is_fail_closed() {
        let adapter = FakeAdapter::qualified();
        let binding = discovery_binding("adm_x", "att_x");
        assert!(
            preflight(&adapter, &binding, None).is_ok(),
            "the fixture itself is admissible"
        );

        // A missing required capability is a denial, never best-effort.
        let mut without = FakeAdapter::qualified();
        without
            .manifest
            .capabilities
            .retain(|entry| entry.id != CapabilityId::StepUsage);
        assert!(matches!(
            preflight(&without, &binding, None),
            Err(AdapterError::DispatchDenied(
                crate::contracts::adapter::DispatchDenial::CapabilityUnavailable
            ))
        ));

        // `unverified` is never available.
        let mut unverified = FakeAdapter::qualified();
        unverified.manifest.capabilities[0].state = CapabilityState::Unverified;
        assert!(matches!(
            preflight(&unverified, &binding, None),
            Err(AdapterError::DispatchDenied(
                crate::contracts::adapter::DispatchDenial::CapabilityUnavailable
            ))
        ));

        // A non-current MANIFEST denies before capabilities.
        let mut stale = FakeAdapter::qualified();
        stale.manifest.validity = ManifestValidity::Invalidated {
            reason: crate::contracts::adapter::ManifestInvalidation::FingerprintChanged,
            at: UtcMillis(1),
        };
        assert!(matches!(
            preflight(&stale, &binding, None),
            Err(AdapterError::ManifestNotCurrent(_))
        ));

        // A canary that is not a current PASS denies the dispatch.
        let mut no_canary = FakeAdapter::qualified();
        no_canary.canary.result = crate::contracts::status::EvidenceStatus::not_run(
            crate::contracts::status::NotRunReason::CanaryEvidenceIncomplete,
        );
        no_canary.canary.evidence = CanaryEvidence::Insufficient {
            reason: crate::contracts::adapter::CanaryEvidenceGap::NoToolUseObserved,
        };
        assert!(matches!(
            preflight(&no_canary, &binding, None),
            Err(AdapterError::DispatchDenied(
                crate::contracts::adapter::DispatchDenial::CanaryNotPass
            ))
        ));

        // Worker without a D27 certificate denies last.
        let mut worker = FakeAdapter::qualified();
        worker.manifest.capabilities = vec![
            supported(CapabilityId::FinalToolPolicy),
            supported(CapabilityId::StepUsage),
        ];
        let worker_binding = crate::contracts::dispatch::DispatchBinding::AnchoredInvocation(
            crate::contracts::dispatch::AnchoredInvocation {
                common: match binding {
                    DispatchBinding::PreAnchorDiscovery(discovery) => discovery.common,
                    _ => unreachable!(),
                },
                goal_id: GoalId::new("goal_fake").expect("goal"),
                anchor_id: crate::contracts::primitives::AnchorId::new("anc_fake").expect("anchor"),
                criterion_ids: vec![
                    crate::contracts::primitives::CriterionId::new("crit_1").expect("criterion")
                ],
                role_binding: crate::contracts::dispatch::RoleBinding::Worker {
                    gate1: crate::contracts::dispatch::GateRef {
                        gate: crate::contracts::dispatch::Gate::Gate1,
                        artefact_digest: Sha256Digest::digest(b"g1"),
                        revision: Revision(1),
                    },
                    gate2: crate::contracts::dispatch::GateRef {
                        gate: crate::contracts::dispatch::Gate::Gate2,
                        artefact_digest: Sha256Digest::digest(b"g2"),
                        revision: Revision(1),
                    },
                    gate3: crate::contracts::dispatch::GateRef {
                        gate: crate::contracts::dispatch::Gate::Gate3,
                        artefact_digest: Sha256Digest::digest(b"g3"),
                        revision: Revision(1),
                    },
                    task: crate::contracts::dispatch::TaskBinding {
                        task_id: crate::contracts::primitives::TaskId::new("task_fake")
                            .expect("task"),
                        task_revision: Revision(1),
                        lease_id: crate::contracts::primitives::LeaseId::new("lease_fake")
                            .expect("lease"),
                        base_sha: GitSha::from_hex(&"ab".repeat(20)).expect("sha"),
                    },
                    certificate_id: crate::contracts::primitives::CertificateId::new("cert_fake")
                        .expect("cert"),
                },
                admission_id: AdmissionId::new("adm_x").expect("admission"),
                attempt_id: AttemptId::new("att_x").expect("attempt"),
                dispatch_ordinal: DispatchOrdinal::FIRST,
                fence: Fence::INITIAL,
            },
        );
        assert!(matches!(
            preflight(&worker, &worker_binding, None),
            Err(AdapterError::DispatchDenied(
                crate::contracts::adapter::DispatchDenial::D27CertificateAbsent
            ))
        ));
        let wrong_certificate = CertificateVerdict::Current {
            certificate_id: crate::contracts::primitives::CertificateId::new("cert_other")
                .expect("cert"),
            input_fingerprint: crate::contracts::primitives::FingerprintDigest(
                Sha256Digest::digest(b"fp"),
            ),
        };
        assert!(matches!(
            preflight(&worker, &worker_binding, Some(&wrong_certificate)),
            Err(AdapterError::DispatchDenied(
                crate::contracts::adapter::DispatchDenial::D27FingerprintMismatch
            ))
        ));

        // Phase B live paths are refused, never inferred.
        let mut live = PhaseBFailClosedAdapter;
        assert!(matches!(
            crate::adapter::AdapterOperations::reconcile(
                &mut live,
                &ReconcileRequest {
                    intent: SafeId::new("intent_fake").expect("intent"),
                }
            ),
            Err(AdapterError::PhaseBNotImplemented)
        ));
    }

    #[test]
    fn ask_rejection_is_not_absence_and_retry_is_bounded() {
        let denied = ToolName(SafeCode::new("bash").expect("tool"));
        let inventory = CanaryEvidence::FinalToolInventory {
            session_id: SessionId::new("s").expect("session"),
            inventory_digest: Sha256Digest::digest(b"i"),
            tool_names: vec![ToolName(SafeCode::new("read").expect("tool"))],
        };
        assert_eq!(
            classify_deny_probe(&inventory, &denied, false),
            DenyProbeOutcome::ToolAbsent
        );
        assert_eq!(
            classify_deny_probe(&inventory, &denied, true),
            DenyProbeOutcome::AskRejected
        );
        let proof = CanaryEvidence::UnavailableToolProof {
            session_id: SessionId::new("s").expect("session"),
            absent_tool: denied.clone(),
            complete_tool_list: vec![ToolName(SafeCode::new("read").expect("tool"))],
        };
        assert_eq!(
            classify_deny_probe(&proof, &denied, false),
            DenyProbeOutcome::ToolAbsent
        );

        let mut attempts = CanaryAttempts::new();
        assert_eq!(attempts.begin_attempt(), Ok(1));
        assert_eq!(attempts.begin_attempt(), Ok(MAX_CANARY_ATTEMPTS));
        assert!(attempts.begin_attempt().is_err());
    }

    #[test]
    fn fake_manifest_is_valid_contract_data() {
        let adapter = FakeAdapter::qualified();
        assert!(adapter.manifest.validate().is_ok());
        assert!(adapter.canary.validate().is_ok());
        let _: CapabilityManifest = adapter.manifest.clone();
    }

    #[test]
    fn start_and_cancel_keep_ack_and_proof_separate() {
        let cancel = CancelOutcome {
            ack: CancelAck::Acknowledged,
            proof: None,
        };
        assert_eq!(cancel.ack, CancelAck::Acknowledged);
        assert!(!cancel.has_independent_proof());
    }

    #[test]
    fn all_eight_typed_operations_are_fail_closed() {
        use crate::adapter::AdapterOperations;

        let adapter = FakeAdapter::qualified();
        let binding = discovery_binding("adm_ops", "att_ops");
        let mut live = PhaseBFailClosedAdapter;
        fn refused<T>(result: Result<T, AdapterError>) -> bool {
            matches!(result, Err(AdapterError::PhaseBNotImplemented))
        }

        let preflight_request = PreflightRequest {
            binding: &binding,
            manifest: &adapter.manifest,
            canary: &adapter.canary,
            policy_digest: adapter.policy_digest,
            route_fingerprint: adapter.route_fingerprint,
            environment: &adapter.environment.allowlist,
            permission: &adapter.environment.permission,
            required: &adapter.required,
            current_conditions: &[],
            certificate: None,
        };
        assert!(refused(AdapterOperations::preflight(
            &mut live,
            &preflight_request
        )));
        assert!(refused(live.discover(&DiscoverRequest {
            adapter_id: adapter.adapter_id.clone(),
            configured_executable: WindowsAbsolutePath::new(r"C:\work\opencode.exe").expect("exe"),
            expected_digest: Sha256Digest::digest(b"exe"),
        })));
        assert!(refused(live.qualify(&QualifyRequest {
            manifest: adapter.manifest.clone(),
            evidence_digests: vec![Sha256Digest::digest(b"q")],
        })));
        assert!(refused(live.start(&StartRequest {
            admission_id: AdmissionId::new("adm_ops").expect("admission"),
            binding: binding.clone(),
            session_scope: SafeId::new("scope").expect("scope"),
        })));
        assert!(refused(live.observe(&ObserveRequest {
            admission_id: AdmissionId::new("adm_ops").expect("admission"),
            session_id: SessionId::new(FAKE_SESSION).expect("session"),
        })));
        assert!(refused(live.cancel(&CancelRequest {
            dispatch_id: DispatchId::new("dsp_ops").expect("dispatch"),
            fence: Fence::INITIAL,
        })));
        assert!(refused(live.reconcile(&ReconcileRequest {
            intent: SafeId::new("intent").expect("intent"),
        })));
        assert!(refused(
            live.export_evidence(&ExportEvidenceRequest {
                observation: adapter
                    .observe(&AttemptId::new("att_ops").expect("attempt"))
                    .expect("observation")
                    .observation,
                store: SafeId::new("store").expect("store"),
            })
        ));
    }

    #[test]
    fn discovery_never_substitutes_an_installation() {
        let adapter = FakeAdapter::qualified();
        let request = DiscoverRequest {
            adapter_id: adapter.adapter_id.clone(),
            configured_executable: WindowsAbsolutePath::new(r"C:\work\opencode.exe").expect("exe"),
            expected_digest: Sha256Digest::digest(b"exe"),
        };
        let matching = DiscoveredInstallation {
            adapter_id: adapter.adapter_id.clone(),
            installation: request.configured_executable.clone(),
            executable_digest: request.expected_digest,
            version: AdapterVersion::new("1.0.0").expect("version"),
            shell_requirements: Vec::new(),
        };
        assert!(matching.matches(&request));
        let other = DiscoveredInstallation {
            installation: WindowsAbsolutePath::new(r"C:\other\opencode.exe").expect("exe"),
            ..matching.clone()
        };
        assert!(!other.matches(&request), "a different path is not a match");
        let moved = DiscoveredInstallation {
            executable_digest: Sha256Digest::digest(b"other"),
            ..matching
        };
        assert!(
            !moved.matches(&request),
            "a different digest is not a match"
        );
    }
}
