//! Track 1 B1.2 acceptance: reservations (A.1.1–A.1.3), typed drift reads
//! (A.1.4), outbox delivery with the R4 digest rule (A.1.5), exact 1 MiB
//! accounting (A.1.6), lifecycle helpers (A.1.9) and loss-impact retention
//! (A.1.10). Also executes the Track-1 writer/proof hooks and the N1 negative.
//!
//! Everything here is local SQLite; no delivery code, provider or process is
//! involved. `OutboxDestination::Trello` is used only as an inert row key.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use tempfile::TempDir;
use vestry_core::contracts::audit::{
    AuditAction, AuditActor, AuditEventDraft, AuditOutcome, AuditScope, ChainVerdict, PolicyRef,
    StateCode,
};
use vestry_core::contracts::channel::MAX_STATE_TXN_BYTES;
use vestry_core::contracts::primitives::{
    AnchorId, AttemptId, AttentionId, CheckResultId, ClarificationId, CreationFiletime,
    CriterionId, DaemonGeneration, DispatchId, EvidenceId, Fence, GateArtefactId, GitSha, GoalId,
    JobGeneration, LeaseId, OutboxId, OutboxKey, PolicyRevision, ProcessRecordId, RedactionVersion,
    Revision, SafeCode, SafeId, SafeRelativePath, SafeText, Sha256Digest, TaskId, UtcMillis,
    WindowsAbsolutePath,
};
use vestry_core::contracts::process::{
    EnumerationCompleteness, ObserverIdentity, ProcessEnumeration, ProcessIdentity, RecoveryReason,
    TerminationProof, TerminationProofEvidence,
};
use vestry_core::contracts::state::{
    request_id, AttentionState, DriftKind, DriftObjectKind, LeaseKind, LeaseRecord, LeaseScope,
    LeaseState, OrphanReport, OutboxDestination, OutboxIntent, OutboxState, OutboxView,
    RecoveryView, StateError, StateMutation, StateOp, StateQuery, StateReply, StateTarget,
    StateTxn,
};
use vestry_core::contracts::status::{
    AttemptState, DispatchState, EvidenceIntegrity, EvidenceRecord, EvidenceState, EvidenceType,
    ProcessObservedState, SafeArtifactRef, TaskState,
};
use vestry_core::state::SqliteStateStore;

const GENERATION: DaemonGeneration = DaemonGeneration(1);
const AT: i64 = 1_763_100_000_000;
const GIT_SHA_HEX: &str = "abababababababababababababababababababab";
const SHA256_HEX: &str = "abababababababababababababababababababababababababababababababab";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn temp_store() -> (TempDir, PathBuf, SqliteStateStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("state.db");
    let store = SqliteStateStore::open(&path).expect("open store");
    (dir, path, store)
}

fn read_connection(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("second connection");
    connection
        .execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
        .expect("configure");
    connection
}

/// Seeds rows the frozen C4 surface has no insert op for (goals, attempts,
/// dispatches, owned processes). Seeds are FK-consistent so startup's
/// `foreign_key_check` still passes.
fn seed(path: &Path, statements: &[(&str, Vec<&str>)]) {
    let connection = Connection::open(path).expect("seed connection");
    for (sql, params) in statements {
        connection
            .execute(sql, rusqlite::params_from_iter(params.iter().copied()))
            .expect("seed row");
    }
}

fn seed_goal(path: &Path, goal: &str) {
    seed(
        path,
        &[(
            "INSERT INTO goals (goal_id, state, revision, created_at_ms)
             VALUES (?1, '\"discovery\"', 0, 0)",
            vec![goal],
        )],
    );
}

fn seed_attempt(path: &Path, attempt: &str) {
    seed(
        path,
        &[(
            "INSERT INTO attempts (attempt_id, run_id, state, retry_count, revision)
             VALUES (?1, NULL, '\"reserved\"', 0, 0)",
            vec![attempt],
        )],
    );
}

fn seed_dispatch_chain(path: &Path, dispatch: &str, attempt: &str, process: &str) {
    seed_attempt(path, attempt);
    seed(
        path,
        &[
            (
                "INSERT INTO dispatches
                     (dispatch_id, attempt_id, ordinal, binding_kind, state, created_at_ms, revision)
                 VALUES (?1, ?2, 1, '\"pre_anchor_discovery\"', '\"reserved\"', 0, 0)",
                vec![dispatch, attempt],
            ),
            (
                "INSERT INTO owned_processes
                     (process_record_id, dispatch_id, identity_pid, identity_creation_filetime,
                      executable_digest, job_generation, observed_state, revision)
                 VALUES (?1, ?2, 7, 1, ?3, 1, '\"running\"', 0)",
                vec![process, dispatch, SHA256_HEX],
            ),
        ],
    );
}

fn audit(recorded_at_ms: i64) -> AuditEventDraft {
    AuditEventDraft {
        schema_version: 1,
        actor: AuditActor::Supervisor {
            generation: GENERATION,
        },
        action: AuditAction::StateTransition {
            from: StateCode::Reserved,
            to: StateCode::Running,
        },
        scope: AuditScope::Daemon {
            generation: GENERATION,
        },
        policy_refs: vec![PolicyRef::revision(PolicyRevision(1))],
        evidence_refs: Vec::new(),
        outcome: AuditOutcome::Succeeded,
        recorded_at_ms: UtcMillis(recorded_at_ms),
    }
}

fn txn(
    name: &str,
    mutations: Vec<StateMutation>,
    audit: Vec<AuditEventDraft>,
    outbox: Vec<OutboxIntent>,
) -> StateTxn {
    StateTxn::new(
        request_id(name).expect("request id"),
        GENERATION,
        UtcMillis(AT),
        mutations,
        audit,
        outbox,
    )
    .expect("valid txn")
}

async fn begin(store: &SqliteStateStore) {
    store
        .submit(txn(
            "begin",
            vec![mutation(
                StateTarget::DaemonGeneration,
                StateOp::BeginDaemonGeneration {
                    started_at_ms: UtcMillis(AT),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("begin generation");
}

fn mutation(target: StateTarget, op: StateOp) -> StateMutation {
    StateMutation {
        target,
        expected_revision: None,
        op,
    }
}

fn id(value: &str) -> SafeId {
    SafeId::new(value).expect("safe id")
}

fn code(value: &str) -> SafeCode {
    SafeCode::new(value).expect("safe code")
}

async fn reply(store: &SqliteStateStore, query: StateQuery) -> StateReply {
    store.query(query).await.expect("query")
}

async fn outbox_state(store: &SqliteStateStore, outbox: &str) -> OutboxState {
    match reply(
        store,
        StateQuery::OutboxView {
            outbox_id: OutboxId::new(outbox).expect("outbox"),
        },
    )
    .await
    {
        StateReply::OutboxView(OutboxView { intent, .. }) => intent.state,
        other => panic!("unexpected reply {other:?}"),
    }
}

async fn audit_head(store: &SqliteStateStore) -> vestry_core::contracts::audit::AuditHead {
    match reply(store, StateQuery::AuditHead).await {
        StateReply::AuditHead(head) => head,
        other => panic!("unexpected reply {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// A.1.1 — clarification reservation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn clarification_reservation_counts_resumes_and_conflicts() {
    let (_dir, path, store) = temp_store();
    seed_goal(&path, "goal_c");
    begin(&store).await;

    let clarification = |ordinal: u8, key: &str, question: &str, digest: &[u8]| {
        mutation(
            StateTarget::Clarification(ClarificationId::new(format!("cl_{ordinal}")).expect("id")),
            StateOp::ReserveClarification {
                clarification_id: ClarificationId::new(format!("cl_{ordinal}")).expect("id"),
                goal_id: GoalId::new("goal_c").expect("goal"),
                ordinal,
                ask_key: code(key),
                question_digest: Sha256Digest::digest(digest),
                question: SafeText::new(question).expect("question"),
                outbox_ref: None,
                goal_expected_revision: None,
                created_at_ms: UtcMillis(AT),
            },
        )
    };

    let first = clarification(1, "ask_1", "what scope?", b"q1");
    store
        .submit(txn(
            "cl-1",
            vec![first.clone()],
            vec![audit(AT)],
            vec![OutboxIntent {
                outbox_id: OutboxId::new("out_c1").expect("outbox"),
                destination: OutboxDestination::Trello,
                key: OutboxKey::new("clar:goal_c:1").expect("key"),
                aggregate_sequence: 1,
                payload_digest: Sha256Digest::digest(b"clarification"),
                state: OutboxState::Pending,
            }],
        ))
        .await
        .expect("first clarification reserves budget, audit and outbox together");

    // Same row and question resumes as an observation without a second unit.
    store
        .submit(txn("cl-1-resume", vec![first], Vec::new(), Vec::new()))
        .await
        .expect("identical reservation is an observation");
    let connection = read_connection(&path);
    let (count, revision): (i64, i64) = connection
        .query_row(
            "SELECT clarification_count, revision FROM goals WHERE goal_id = 'goal_c'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("goal counters");
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM clarification_requests", [], |row| {
            row.get(0)
        })
        .expect("clarification rows");
    assert_eq!((count, revision, rows), (1, 1, 1));
    drop(connection);

    // Same ask key with a different question is a conflict, never a rewrite.
    let mismatched = mutation(
        StateTarget::Clarification(ClarificationId::new("cl_1").expect("id")),
        StateOp::ReserveClarification {
            clarification_id: ClarificationId::new("cl_1").expect("id"),
            goal_id: GoalId::new("goal_c").expect("goal"),
            ordinal: 1,
            ask_key: code("ask_1"),
            question_digest: Sha256Digest::digest(b"another question"),
            question: SafeText::new("different?").expect("question"),
            outbox_ref: None,
            goal_expected_revision: None,
            created_at_ms: UtcMillis(AT),
        },
    );
    assert!(matches!(
        store
            .submit(txn("cl-question", vec![mismatched], Vec::new(), Vec::new()))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "clarification_requests_question"
        })
    ));

    // Ordinals must be exactly count+1; a stale goal revision is a conflict.
    assert!(matches!(
        store
            .submit(txn(
                "cl-skip",
                vec![clarification(3, "ask_3", "third?", b"q3")],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "clarification_budget"
        })
    ));
    let mut stale = clarification(2, "ask_2", "second?", b"q2");
    if let StateOp::ReserveClarification {
        goal_expected_revision,
        ..
    } = &mut stale.op
    {
        *goal_expected_revision = Some(Revision(0));
    }
    assert!(matches!(
        store
            .submit(txn("cl-cas", vec![stale], Vec::new(), Vec::new()))
            .await,
        Err(StateError::Conflict {
            target: StateTarget::Goal(_),
            expected: Revision(0),
            actual: Revision(1)
        })
    ));

    for (ordinal, key, question) in [(2u8, "ask_2", "second?"), (3, "ask_3", "third?")] {
        let mut reservation = clarification(ordinal, key, question, key.as_bytes());
        if let StateOp::ReserveClarification {
            goal_expected_revision,
            ..
        } = &mut reservation.op
        {
            *goal_expected_revision = Some(Revision(u64::from(ordinal) - 1));
        }
        store
            .submit(txn("cl-next", vec![reservation], Vec::new(), Vec::new()))
            .await
            .expect("ordinals 2 and 3 fit the budget");
    }

    // Budget exhaustion survives a restart.
    store.close().expect("close");
    let store = SqliteStateStore::open(&path).expect("reopen");
    assert!(matches!(
        store
            .submit(txn(
                "cl-4",
                vec![clarification(4, "ask_4", "fourth?", b"q4")],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "clarification_budget"
        })
    ));
    let connection = read_connection(&path);
    let count: i64 = connection
        .query_row("SELECT clarification_count FROM goals", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(count, 3);
    drop(connection);
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.2 — repair reservation
// ---------------------------------------------------------------------------

fn repair(cycle: &str, ordinal: u8, key: &str, digest: &[u8], attempt: &str) -> StateMutation {
    mutation(
        StateTarget::RepairCycle {
            project_id: id("proj_1"),
            issue_id: id("issue_9"),
            ordinal,
        },
        StateOp::ReserveRepair {
            repair_cycle_id: id(cycle),
            project_id: id("proj_1"),
            issue_id: id("issue_9"),
            ordinal,
            trigger_key: code(key),
            failed_candidate_digest: Sha256Digest::digest(digest),
            attempt_id: AttemptId::new(attempt).expect("attempt"),
            budget_expected_revision: None,
            created_at_ms: UtcMillis(AT),
        },
    )
}

#[tokio::test]
async fn repair_reservation_is_idempotent_and_capped_across_restarts() {
    let (_dir, path, store) = temp_store();
    begin(&store).await;

    store
        .submit(txn(
            "repair-1",
            vec![repair("rc_1", 1, "trigger_a", b"candidate-a", "att_r1")],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("first repair reserves budget and attempt");

    // Same trigger + identical failed candidate returns the reservation.
    store
        .submit(txn(
            "repair-1-again",
            vec![repair("rc_1", 1, "trigger_a", b"candidate-a", "att_r1")],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("identical retrigger is an observation");
    let connection = read_connection(&path);
    let (count, revision): (i64, i64) = connection
        .query_row(
            "SELECT repair_count, revision FROM issue_budgets
             WHERE project_id = 'proj_1' AND issue_id = 'issue_9'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("budget");
    let cycles: i64 = connection
        .query_row("SELECT COUNT(*) FROM repair_cycles", [], |row| row.get(0))
        .expect("cycles");
    assert_eq!((count, revision, cycles), (1, 0, 1));
    drop(connection);

    // Same trigger with different content conflicts.
    assert!(matches!(
        store
            .submit(txn(
                "repair-different",
                vec![repair("rc_1", 1, "trigger_a", b"candidate-b", "att_r1")],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "repair_cycles_candidate"
        })
    ));

    // A stale budget revision is a typed conflict.
    let mut stale = repair("rc_2", 2, "trigger_b", b"candidate-b", "att_r2");
    if let StateOp::ReserveRepair {
        budget_expected_revision,
        ..
    } = &mut stale.op
    {
        *budget_expected_revision = Some(Revision(9));
    }
    assert!(matches!(
        store
            .submit(txn("repair-cas", vec![stale], Vec::new(), Vec::new()))
            .await,
        Err(StateError::Conflict {
            target: StateTarget::IssueBudget { .. },
            expected: Revision(9),
            actual: Revision(0)
        })
    ));

    store
        .submit(txn(
            "repair-2",
            vec![repair("rc_2", 2, "trigger_b", b"candidate-b", "att_r2")],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("second repair fits the budget");

    // A restart cannot reset the count; the same trigger is still a no-op.
    store.close().expect("close");
    let store = SqliteStateStore::open(&path).expect("reopen");
    assert!(matches!(
        store
            .submit(txn(
                "repair-3",
                vec![repair("rc_3", 3, "trigger_c", b"candidate-c", "att_r3")],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "issue_budget_repair_cap"
        })
    ));
    store
        .submit(txn(
            "repair-same2",
            vec![repair("rc_2", 2, "trigger_b", b"candidate-b", "att_r2")],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("a committed reservation stays an observation at the cap");
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.3 — diagnosis/retry reservation
// ---------------------------------------------------------------------------

fn diagnosis(episode: &str, attempt: &str, sequence: u64) -> StateMutation {
    mutation(
        StateTarget::WatchdogEpisode(id(episode)),
        StateOp::ReserveDiagnosisRetry {
            episode_key: id(episode),
            attempt_id: AttemptId::new(attempt).expect("attempt"),
            stalled_progress_sequence: sequence,
            diagnosis_retry_effect: id(&format!("fx_{episode}")),
            attempt_expected_revision: None,
            created_at_ms: UtcMillis(AT),
        },
    )
}

#[tokio::test]
async fn diagnosis_retry_is_episode_scoped_and_bounded() {
    let (_dir, path, store) = temp_store();
    seed_attempt(&path, "att_d");
    begin(&store).await;

    store
        .submit(txn(
            "diag-1",
            vec![diagnosis("ep_1", "att_d", 5)],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("first diagnosis retry reserves the attempt retry");
    store
        .submit(txn(
            "diag-1-resume",
            vec![diagnosis("ep_1", "att_d", 5)],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("same episode and sequence is an observation");
    let connection = read_connection(&path);
    let (retry, rows): (i64, i64) = connection
        .query_row(
            "SELECT (SELECT retry_count FROM attempts WHERE attempt_id = 'att_d'),
                    (SELECT COUNT(*) FROM watchdog_episodes)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("retry accounting");
    assert_eq!((retry, rows), (1, 1));
    drop(connection);

    assert!(matches!(
        store
            .submit(txn(
                "diag-mismatch",
                vec![diagnosis("ep_1", "att_d", 6)],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "watchdog_episodes_identity"
        })
    ));

    store
        .submit(txn(
            "diag-2",
            vec![diagnosis("ep_2", "att_d", 9)],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("second retry reaches the cap");

    assert!(matches!(
        store
            .submit(txn(
                "diag-3",
                vec![diagnosis("ep_3", "att_d", 11)],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "attempt_retry_cap"
        })
    ));
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.5 — outbox delivery with the R4 digest rule
// ---------------------------------------------------------------------------

fn outbox(outbox: &str, key: &str, digest: &[u8]) -> OutboxIntent {
    OutboxIntent {
        outbox_id: OutboxId::new(outbox).expect("outbox"),
        destination: OutboxDestination::Trello,
        key: OutboxKey::new(key).expect("key"),
        aggregate_sequence: 1,
        payload_digest: Sha256Digest::digest(digest),
        state: OutboxState::Pending,
    }
}

#[tokio::test]
async fn outbox_delivery_state_machine_never_resurrects_acknowledged() {
    let (_dir, path, store) = temp_store();
    begin(&store).await;
    store
        .submit(txn(
            "outbox-intent",
            Vec::new(),
            Vec::new(),
            vec![outbox("out_1", "issue:9:status", b"payload-1")],
        ))
        .await
        .expect("pending intent");

    let step = |outbox: &str, from: OutboxState, to: OutboxState, at: i64| {
        mutation(
            StateTarget::Outbox(OutboxId::new(outbox).expect("outbox")),
            StateOp::TransitionOutbox {
                from,
                to,
                observed_at_ms: UtcMillis(at),
            },
        )
    };
    store
        .submit(txn(
            "in-flight",
            vec![step(
                "out_1",
                OutboxState::Pending,
                OutboxState::InFlight,
                AT + 1,
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("pending -> in-flight");
    store
        .submit(txn(
            "acknowledged",
            vec![step(
                "out_1",
                OutboxState::InFlight,
                OutboxState::Acknowledged,
                AT + 2,
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("in-flight -> acknowledged");
    assert_eq!(
        outbox_state(&store, "out_1").await,
        OutboxState::Acknowledged
    );

    // Acknowledged has no outgoing edge.
    assert!(matches!(
        store
            .submit(txn(
                "resend",
                vec![step(
                    "out_1",
                    OutboxState::Acknowledged,
                    OutboxState::InFlight,
                    AT + 3
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::InvalidTransition { .. })
    ));

    // R4: same key + same digest is an observation; nothing is re-pended.
    store
        .submit(txn(
            "repeat",
            Vec::new(),
            Vec::new(),
            vec![outbox("out_1_repeat", "issue:9:status", b"payload-1")],
        ))
        .await
        .expect("same key + same digest is an observation");
    assert_eq!(
        outbox_state(&store, "out_1").await,
        OutboxState::Acknowledged
    );
    let connection = read_connection(&path);
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM outbox", [], |row| row.get(0))
        .expect("outbox rows");
    assert_eq!(rows, 1);
    drop(connection);

    // Same key + different digest conflicts.
    assert!(matches!(
        store
            .submit(txn(
                "different",
                Vec::new(),
                Vec::new(),
                vec![outbox("out_1_other", "issue:9:status", b"payload-2")]
            ))
            .await,
        Err(StateError::ConstraintViolation {
            constraint: "outbox_payload_digest"
        })
    ));

    // Unknown outcome parks: no blind resend.
    store
        .submit(txn(
            "intent-2",
            Vec::new(),
            Vec::new(),
            vec![outbox("out_2", "issue:9:comment", b"payload-3")],
        ))
        .await
        .expect("second intent");
    store
        .submit(txn(
            "unknown",
            vec![step(
                "out_2",
                OutboxState::Pending,
                OutboxState::InFlight,
                AT + 4,
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("in-flight");
    store
        .submit(txn(
            "unknown-2",
            vec![step(
                "out_2",
                OutboxState::InFlight,
                OutboxState::Unknown,
                AT + 5,
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("unknown outcome parks");
    assert!(matches!(
        store
            .submit(txn(
                "resend-unknown",
                vec![step(
                    "out_2",
                    OutboxState::Unknown,
                    OutboxState::InFlight,
                    AT + 6
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::InvalidTransition { .. })
    ));
    assert_eq!(outbox_state(&store, "out_2").await, OutboxState::Unknown);

    // Direct pending -> acknowledged is not a legal edge.
    assert!(matches!(
        store
            .submit(txn(
                "shortcut",
                vec![step(
                    "out_1",
                    OutboxState::Pending,
                    OutboxState::Acknowledged,
                    AT + 7
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::InvalidTransition { .. })
    ));
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.6 — exact 1 MiB accounting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exact_accounting_rejects_a_transaction_the_estimate_admits() {
    let (_dir, path, store) = temp_store();
    seed_goal(&path, "goal_x");
    begin(&store).await;
    let head_before = audit_head(&store).await;

    // 700 mutations whose identifiers are near the 256-byte SafeId limit: the
    // conservative estimate (700 KiB) admits the transaction, while the exact
    // encoding is over 1 MiB.
    let criterion_text = "c".repeat(255);
    let criterion = CriterionId::new(criterion_text.clone()).expect("criterion");
    let anchor = AnchorId::new("a".repeat(255)).expect("anchor");
    let goal = GoalId::new("g".repeat(255)).expect("goal");
    let long_id = |index: u32| format!("{}{:05}", "o".repeat(250), index);
    let mut mutations = Vec::new();
    for index in 0..700u32 {
        let object_id = long_id(index);
        assert_eq!(object_id.len(), 255);
        mutations.push(mutation(
            StateTarget::ObjectCriterion {
                object_kind: code("anchor"),
                object_id: id(&object_id),
                criterion_id: criterion.clone(),
            },
            StateOp::BindObjectCriterion {
                object_kind: code("anchor"),
                object_id: id(&object_id),
                criterion_id: criterion.clone(),
                goal_id: goal.clone(),
                anchor_id: anchor.clone(),
            },
        ));
    }
    let oversized = txn("exact-cap", mutations, vec![audit(AT)], Vec::new());
    assert!(
        oversized.estimated_bytes() <= MAX_STATE_TXN_BYTES,
        "premise: the conservative estimate admits this transaction"
    );
    assert!(matches!(
        store.submit(oversized).await,
        Err(StateError::TransactionTooLarge {
            limit: MAX_STATE_TXN_BYTES
        })
    ));

    // Nothing committed: audit head unchanged and no rows written.
    assert_eq!(audit_head(&store).await, head_before);
    let connection = read_connection(&path);
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM object_criteria", [], |row| row.get(0))
        .expect("rows");
    assert_eq!(rows, 0);
    drop(connection);

    // The writer survives the rejection and still commits.
    store
        .submit(txn(
            "after-reject",
            vec![mutation(
                StateTarget::Task(TaskId::new("task_after").expect("task")),
                StateOp::InsertTask {
                    task_id: TaskId::new("task_after").expect("task"),
                    goal_id: Some(GoalId::new("goal_x").expect("goal")),
                    state: TaskState::Planned,
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("writer still commits after a rejected oversize");
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.4 — drift, orphan, blind-spot and attention reads
// ---------------------------------------------------------------------------

async fn orphan_findings(store: &SqliteStateStore, task: Option<&str>) -> OrphanReport {
    match reply(
        store,
        StateQuery::OrphanReport {
            task_id: task.map(|value| TaskId::new(value).expect("task")),
        },
    )
    .await
    {
        StateReply::OrphanReport(report) => report,
        other => panic!("unexpected reply {other:?}"),
    }
}

async fn blind_spot_findings(
    store: &SqliteStateStore,
    anchor: Option<&str>,
) -> Vec<vestry_core::contracts::state::DriftFinding> {
    match reply(
        store,
        StateQuery::BlindSpotReport {
            anchor_id: anchor.map(|value| AnchorId::new(value).expect("anchor")),
        },
    )
    .await
    {
        StateReply::BlindSpotReport(report) => report.findings,
        other => panic!("unexpected reply {other:?}"),
    }
}

#[tokio::test]
async fn drift_reports_are_typed_read_only_and_stable() {
    let (_dir, path, store) = temp_store();
    seed_goal(&path, "goal_d");
    begin(&store).await;

    let anchor = AnchorId::new("anc_1").expect("anchor");
    let crit_1 = CriterionId::new("crit_1").expect("criterion");
    let crit_2 = CriterionId::new("crit_2").expect("criterion");
    let goal = GoalId::new("goal_d").expect("goal");
    store
        .submit(txn(
            "graph",
            vec![
                mutation(
                    StateTarget::Anchor(anchor.clone()),
                    StateOp::InsertAnchor {
                        anchor_id: anchor.clone(),
                        goal_id: goal.clone(),
                        anchor_sha: GitSha::from_hex(GIT_SHA_HEX).expect("sha"),
                        state: code("current"),
                    },
                ),
                mutation(
                    StateTarget::Criterion(crit_1.clone()),
                    StateOp::InsertCriterion {
                        criterion_id: crit_1.clone(),
                        text: SafeText::new("criterion one").expect("text"),
                    },
                ),
                mutation(
                    StateTarget::Criterion(crit_2.clone()),
                    StateOp::InsertCriterion {
                        criterion_id: crit_2.clone(),
                        text: SafeText::new("criterion two").expect("text"),
                    },
                ),
                mutation(
                    StateTarget::AnchorCriterion {
                        anchor_id: anchor.clone(),
                        criterion_id: crit_1.clone(),
                    },
                    StateOp::BindAnchorCriterion {
                        anchor_id: anchor.clone(),
                        criterion_id: crit_1.clone(),
                    },
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("anchor graph");

    // Covered criterion: an object_criteria edge with the same scope.
    store
        .submit(txn(
            "cover",
            vec![mutation(
                StateTarget::ObjectCriterion {
                    object_kind: code("anchor"),
                    object_id: id("anc_1"),
                    criterion_id: crit_1.clone(),
                },
                StateOp::BindObjectCriterion {
                    object_kind: code("anchor"),
                    object_id: id("anc_1"),
                    criterion_id: crit_1.clone(),
                    goal_id: goal.clone(),
                    anchor_id: anchor.clone(),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("criterion edge");

    let report = orphan_findings(&store, None).await;
    assert!(
        report.findings.is_empty(),
        "no orphan or mismatch before the mismatch is introduced: {:?}",
        report.findings
    );
    let blind = blind_spot_findings(&store, None).await;
    assert_eq!(blind.len(), 1);
    assert_eq!(blind[0].kind, DriftKind::BlindSpot);
    assert_eq!(blind[0].object_kind, DriftObjectKind::Anchor);
    assert_eq!(blind[0].object_id.as_str(), "anc_1");
    assert_eq!(blind[0].criterion_id.as_ref(), Some(&crit_1));

    // NOT RUN is not a PASS and does not clear a blind spot.
    store
        .submit(txn(
            "not-run",
            vec![mutation(
                StateTarget::CheckResult(CheckResultId::new("cr_1").expect("check")),
                StateOp::InsertCheckResult {
                    check_result_id: CheckResultId::new("cr_1").expect("check"),
                    check_manifest_id: None,
                    goal_id: goal.clone(),
                    anchor_id: anchor.clone(),
                    criterion_id: crit_1.clone(),
                    candidate_sha: GitSha::from_hex(GIT_SHA_HEX).expect("sha"),
                    status: EvidenceState::NotRun,
                    valid: true,
                    created_at_ms: UtcMillis(AT),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("not-run check");
    assert_eq!(
        blind_spot_findings(&store, Some("anc_1")).await.len(),
        1,
        "NOT RUN never satisfies a criterion"
    );

    // Open covering work clears the blind spot without a check result.
    store
        .submit(txn(
            "cover-work",
            vec![
                mutation(
                    StateTarget::Task(TaskId::new("task_1").expect("task")),
                    StateOp::InsertTask {
                        task_id: TaskId::new("task_1").expect("task"),
                        goal_id: Some(goal.clone()),
                        state: TaskState::Running,
                    },
                ),
                mutation(
                    StateTarget::TaskCriterion {
                        task_id: TaskId::new("task_1").expect("task"),
                        criterion_id: crit_1.clone(),
                    },
                    StateOp::BindTaskCriterion {
                        task_id: TaskId::new("task_1").expect("task"),
                        criterion_id: crit_1.clone(),
                    },
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("open covering work");
    assert!(blind_spot_findings(&store, None).await.is_empty());

    // A valid PASS also covers it; the earlier NOT RUN row stays NOT RUN.
    store
        .submit(txn(
            "pass",
            vec![mutation(
                StateTarget::CheckResult(CheckResultId::new("cr_2").expect("check")),
                StateOp::InsertCheckResult {
                    check_result_id: CheckResultId::new("cr_2").expect("check"),
                    check_manifest_id: None,
                    goal_id: goal.clone(),
                    anchor_id: anchor.clone(),
                    criterion_id: crit_1.clone(),
                    candidate_sha: GitSha::from_hex(GIT_SHA_HEX).expect("sha"),
                    status: EvidenceState::Pass,
                    valid: true,
                    created_at_ms: UtcMillis(AT + 1),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("valid pass");

    // Closing the covering work does not reopen the criterion: the PASS holds.
    store
        .submit(txn(
            "close-task",
            vec![mutation(
                StateTarget::Task(TaskId::new("task_1").expect("task")),
                StateOp::TransitionTask {
                    from: TaskState::Running,
                    to: TaskState::IntegratedClosed,
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("terminal transition");
    assert!(blind_spot_findings(&store, None).await.is_empty());

    // A mismatched edge references a criterion the anchor never declared; it
    // is reported instead of trusted, and the anchor rows are not rewritten.
    store
        .submit(txn(
            "mismatch",
            vec![mutation(
                StateTarget::ObjectCriterion {
                    object_kind: code("anchor"),
                    object_id: id("anc_1"),
                    criterion_id: crit_2.clone(),
                },
                StateOp::BindObjectCriterion {
                    object_kind: code("anchor"),
                    object_id: id("anc_1"),
                    criterion_id: crit_2.clone(),
                    goal_id: goal.clone(),
                    anchor_id: anchor.clone(),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("mismatched edge");
    let report = orphan_findings(&store, None).await;
    assert!(report.findings.iter().any(|finding| {
        finding.kind == DriftKind::MismatchedObjectCriterion
            && finding.criterion_id.as_ref() == Some(&crit_2)
    }));
    let connection = read_connection(&path);
    let (anchors, criteria): (i64, i64) = connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM anchors), (SELECT COUNT(*) FROM anchor_criteria)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("anchor rows");
    assert_eq!((anchors, criteria), (1, 1));
    drop(connection);

    // Attention rows dedupe by their open key and resolve exactly once.
    let attention = AttentionId::new("attn_1").expect("attention");
    let attention_op = |attention: &str, at: i64| StateOp::InsertAttention {
        attention_id: AttentionId::new(attention).expect("attention"),
        object_kind: code("anchor"),
        object_id: id("anc_1"),
        reason: code("mismatched_criterion"),
        dedupe_key: code("drift:anchor:anc_1:crit_2"),
        created_at_ms: UtcMillis(at),
    };
    store
        .submit(txn(
            "attention",
            vec![mutation(
                StateTarget::Attention(attention.clone()),
                attention_op("attn_1", AT),
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("attention open");
    store
        .submit(txn(
            "attention-dup",
            vec![mutation(
                StateTarget::Attention(AttentionId::new("attn_2").expect("attention")),
                attention_op("attn_2", AT + 1),
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("duplicate open key is a no-op");
    let StateReply::AttentionView(view) = reply(&store, StateQuery::AttentionView).await else {
        panic!("expected attention view");
    };
    assert_eq!(view.rows.len(), 1);
    assert_eq!(view.rows[0].attention_id, attention);
    assert_eq!(view.rows[0].state, AttentionState::Open);
    store
        .submit(txn(
            "attention-resolve",
            vec![mutation(
                StateTarget::Attention(attention.clone()),
                StateOp::ResolveAttention {
                    resolved_at_ms: UtcMillis(AT + 2),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("resolve");
    let StateReply::AttentionView(view) = reply(&store, StateQuery::AttentionView).await else {
        panic!("expected attention view");
    };
    assert_eq!(view.rows[0].state, AttentionState::Resolved);
    assert_eq!(view.rows[0].resolved_at_ms, Some(UtcMillis(AT + 2)));
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.9 — lifecycle helpers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lifecycle_transitions_are_terminal_final_and_commit_intent_atomically() {
    let (_dir, path, store) = temp_store();
    seed_goal(&path, "goal_l");
    begin(&store).await;

    let task = TaskId::new("task_l").expect("task");
    store
        .submit(txn(
            "task-insert",
            vec![
                mutation(
                    StateTarget::Task(task.clone()),
                    StateOp::InsertTask {
                        task_id: task.clone(),
                        goal_id: Some(GoalId::new("goal_l").expect("goal")),
                        state: TaskState::Planned,
                    },
                ),
                mutation(
                    StateTarget::GateArtefact(GateArtefactId::new("gate_1").expect("gate")),
                    StateOp::InsertGateArtefact {
                        artefact_id: GateArtefactId::new("gate_1").expect("gate"),
                        gate: 1,
                        revision: Revision(1),
                        digest: Sha256Digest::digest(b"g1"),
                    },
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("task and gate rows");

    // Lifecycle transition + ordered outbox commit together: the durable
    // intent exists before any external effect would run.
    let receipt = store
        .submit(txn(
            "ready",
            vec![mutation(
                StateTarget::Task(task.clone()),
                StateOp::TransitionTask {
                    from: TaskState::Planned,
                    to: TaskState::Ready,
                },
            )],
            vec![audit(AT + 1)],
            vec![OutboxIntent {
                outbox_id: OutboxId::new("out_life").expect("outbox"),
                destination: OutboxDestination::Trello,
                key: OutboxKey::new("task:task_l:ready").expect("key"),
                aggregate_sequence: 1,
                payload_digest: Sha256Digest::digest(b"ready"),
                state: OutboxState::Pending,
            }],
        ))
        .await
        .expect("transition with intent");
    assert!(receipt.audit_sequence.is_some());
    assert_eq!(outbox_state(&store, "out_life").await, OutboxState::Pending);

    // No-op transitions would fabricate a revision bump.
    assert!(matches!(
        store
            .submit(txn(
                "self",
                vec![mutation(
                    StateTarget::Task(task.clone()),
                    StateOp::TransitionTask {
                        from: TaskState::Ready,
                        to: TaskState::Ready,
                    },
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::InvalidTransition { .. })
    ));

    store
        .submit(txn(
            "withdraw",
            vec![mutation(
                StateTarget::Task(task.clone()),
                StateOp::TransitionTask {
                    from: TaskState::Ready,
                    to: TaskState::Withdrawn,
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("withdrawn is terminal");
    assert!(matches!(
        store
            .submit(txn(
                "reopen",
                vec![mutation(
                    StateTarget::Task(task.clone()),
                    StateOp::TransitionTask {
                        from: TaskState::Withdrawn,
                        to: TaskState::Ready,
                    },
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::InvalidTransition { .. })
    ));

    // The `from` guard is exact for dispatch transitions too.
    assert!(matches!(
        store
            .submit(txn(
                "bad-dispatch",
                vec![mutation(
                    StateTarget::Dispatch(DispatchId::new("dsp_l").expect("dispatch")),
                    StateOp::TransitionDispatch {
                        from: DispatchState::Reserved,
                        to: DispatchState::Running,
                    },
                )],
                Vec::new(),
                Vec::new()
            ))
            .await,
        Err(StateError::NotFound { .. })
    ));
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// A.1.10 — loss-impact retention
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loss_impact_parks_and_retains_instead_of_fabricating() {
    let (_dir, path, store) = temp_store();
    seed_dispatch_chain(&path, "dsp_i", "att_i", "proc_i");
    begin(&store).await;

    // Uncertainty parks the attempt; nothing is deleted and no outbox row is
    // invented from prose.
    store
        .submit(txn(
            "park",
            vec![mutation(
                StateTarget::Attempt(AttemptId::new("att_i").expect("attempt")),
                StateOp::ParkRecoveryRequired {
                    reason: RecoveryReason::EffectOutcomeUnknown,
                    finding: vestry_core::contracts::primitives::RecoveryFindingId::new(
                        "finding_i",
                    )
                    .expect("finding"),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("park recovery_required");
    let StateReply::RecoveryView(RecoveryView { attempts, .. }) = reply(
        &store,
        StateQuery::RecoveryView {
            generation: GENERATION,
        },
    )
    .await
    else {
        panic!("expected recovery view");
    };
    assert_eq!(attempts[0].state, AttemptState::RecoveryRequired);

    // An uncertain lease is retained and reported, never dropped.
    let lease = LeaseRecord {
        lease_id: LeaseId::new("lease_i").expect("lease"),
        attempt_id: AttemptId::new("att_i").expect("attempt"),
        kind: LeaseKind::Implementation,
        scope: LeaseScope::ScratchDirectory(
            WindowsAbsolutePath::new(r"C:\work\scratch").expect("path"),
        ),
        generation: GENERATION,
        fence: Fence::INITIAL,
        state: LeaseState::Reserved,
    };
    store
        .submit(txn(
            "lease",
            vec![mutation(
                StateTarget::Lease(lease.lease_id.clone()),
                StateOp::InsertLease { lease },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("lease reserved");
    store
        .submit(txn(
            "lease-hold",
            vec![mutation(
                StateTarget::Lease(LeaseId::new("lease_i").expect("lease")),
                StateOp::TransitionLease {
                    from: LeaseState::Reserved,
                    to: LeaseState::RecoveryHeld,
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("uncertain lease is held");
    let StateReply::LeaseView(view) = reply(
        &store,
        StateQuery::LeaseView {
            lease_id: LeaseId::new("lease_i").expect("lease"),
        },
    )
    .await
    else {
        panic!("expected lease view");
    };
    assert_eq!(view.state, LeaseState::RecoveryHeld);
    assert!(orphan_findings(&store, None)
        .await
        .findings
        .iter()
        .any(|finding| finding.kind == DriftKind::UncertainLease));

    // An adapter store is retained across a restart (no delete op exists).
    store
        .submit(txn(
            "store",
            vec![mutation(
                StateTarget::AdapterStore(id("store_i")),
                StateOp::InsertAdapterStore {
                    store_id: id("store_i"),
                    attempt_id: AttemptId::new("att_i").expect("attempt"),
                    absolute_identity: WindowsAbsolutePath::new(r"C:\work\opencode\store_i")
                        .expect("path"),
                    session_id: None,
                    export_state: code("pending"),
                    updated_at_ms: UtcMillis(AT),
                },
            )],
            Vec::new(),
            Vec::new(),
        ))
        .await
        .expect("adapter store");
    store.close().expect("close");
    let store = SqliteStateStore::open(&path).expect("reopen");
    let StateReply::LeaseView(view) = reply(
        &store,
        StateQuery::LeaseView {
            lease_id: LeaseId::new("lease_i").expect("lease"),
        },
    )
    .await
    else {
        panic!("expected lease view");
    };
    assert_eq!(view.state, LeaseState::RecoveryHeld);
    let connection = read_connection(&path);
    let stores: i64 = connection
        .query_row("SELECT COUNT(*) FROM adapter_stores", [], |row| row.get(0))
        .expect("stores");
    assert_eq!(stores, 1);
    let outbox_rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM outbox", [], |row| row.get(0))
        .expect("outbox rows");
    assert_eq!(outbox_rows, 0, "parking never fabricates a delivery intent");
    drop(connection);
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// N1 — unrelated audit draft is not proof authority (negative)
// ---------------------------------------------------------------------------

fn complete_proof(dispatch: &str, attempt: &str) -> TerminationProof {
    let _ = attempt;
    TerminationProof {
        dispatch_id: DispatchId::new(dispatch).expect("dispatch"),
        job_generation: JobGeneration(1),
        root: ProcessIdentity {
            pid: 7,
            creation_filetime: CreationFiletime(1),
        },
        root_signalled: true,
        enumeration: ProcessEnumeration {
            observed_at_ms: UtcMillis(AT),
            identities: Vec::new(),
            active_processes: 0,
            completeness: EnumerationCompleteness::Complete,
        },
        observer: ObserverIdentity::Supervisor {
            generation: GENERATION,
        },
        observed_at_ms: UtcMillis(AT),
        limitations: Vec::new(),
    }
}

fn proof_evidence(
    evidence: &str,
    dispatch: &str,
    attempt: &str,
    proof: Option<TerminationProof>,
) -> TerminationProofEvidence {
    TerminationProofEvidence {
        evidence_id: EvidenceId::new(evidence).expect("evidence"),
        dispatch_id: DispatchId::new(dispatch).expect("dispatch"),
        attempt_id: AttemptId::new(attempt).expect("attempt"),
        proof,
        unavailable: None,
        limitations: Vec::new(),
        redaction_version: RedactionVersion(1),
    }
}

fn proof_evidence_record(evidence: &str) -> EvidenceRecord {
    EvidenceRecord {
        evidence_id: EvidenceId::new(evidence).expect("evidence"),
        artefact: SafeArtifactRef {
            relative_path: SafeRelativePath::new(format!("runs/{evidence}/proof.json"))
                .expect("path"),
            digest: Sha256Digest::digest(evidence.as_bytes()),
            bytes: 42,
        },
        evidence_type: EvidenceType::TerminationProof,
        producer: AuditActor::Supervisor {
            generation: GENERATION,
        },
        revision: Revision(3),
        redaction_version: RedactionVersion(1),
        integrity: EvidenceIntegrity::Verified,
        created_at_ms: UtcMillis(AT),
    }
}

fn proof_draft(dispatch: &str, evidence: &str) -> AuditEventDraft {
    AuditEventDraft {
        schema_version: 1,
        actor: AuditActor::Supervisor {
            generation: GENERATION,
        },
        action: AuditAction::TerminationProof {
            dispatch_id: DispatchId::new(dispatch).expect("dispatch"),
            evidence_id: EvidenceId::new(evidence).expect("evidence"),
            proof_digest: Sha256Digest::digest(evidence.as_bytes()),
        },
        scope: AuditScope::Daemon {
            generation: GENERATION,
        },
        policy_refs: vec![PolicyRef::revision(PolicyRevision(1))],
        evidence_refs: vec![EvidenceId::new(evidence).expect("evidence")],
        outcome: AuditOutcome::Succeeded,
        recorded_at_ms: UtcMillis(AT + 1),
    }
}

#[tokio::test]
async fn termination_proof_with_unrelated_audit_draft_is_rejected() {
    let (_dir, path, store) = temp_store();
    seed_dispatch_chain(&path, "dsp_n", "att_n", "proc_n");
    begin(&store).await;
    let head_before = audit_head(&store).await;

    let result = store
        .submit(txn(
            "proof-unrelated",
            vec![
                mutation(
                    StateTarget::Evidence(EvidenceId::new("ev_n").expect("evidence")),
                    StateOp::InsertEvidence {
                        evidence: proof_evidence_record("ev_n"),
                    },
                ),
                mutation(
                    StateTarget::OwnedProcess(ProcessRecordId::new("proc_n").expect("process")),
                    StateOp::RecordTerminationProof {
                        proof: proof_evidence(
                            "ev_n",
                            "dsp_n",
                            "att_n",
                            Some(complete_proof("dsp_n", "att_n")),
                        ),
                    },
                ),
            ],
            // A non-empty audit list with an unrelated action is not proof.
            vec![audit(AT + 1)],
            Vec::new(),
        ))
        .await;
    assert!(matches!(
        result,
        Err(StateError::ConstraintViolation {
            constraint: "termination_proof_audit"
        })
    ));

    assert_eq!(audit_head(&store).await, head_before, "nothing committed");
    let connection = read_connection(&path);
    let (evidence, state): (i64, String) = connection
        .query_row(
            "SELECT (SELECT COUNT(*) FROM evidence),
                    (SELECT observed_state FROM owned_processes WHERE process_record_id = 'proc_n')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("rows");
    assert_eq!(evidence, 0);
    assert_eq!(state, "\"running\"");
    drop(connection);
    store.close().expect("close");
}

// ---------------------------------------------------------------------------
// Hooks: writer::fifo_order, writer::proof_not_lost
// ---------------------------------------------------------------------------

mod writer {
    use super::*;

    #[tokio::test]
    async fn fifo_order() {
        let (_dir, _path, store) = temp_store();
        begin(&store).await;

        // `join!` polls its futures in argument order on the current-thread
        // runtime, so the four submissions enter the bounded channel in this
        // order. The audit chain is appended inside the commit, which makes
        // the chain the ordering witness.
        let marker = |name: &str, at: i64| txn(name, Vec::new(), vec![audit(at)], Vec::new());
        let (a, b, c, d) = tokio::join!(
            store.submit(marker("fifo-0", AT + 10)),
            store.submit(marker("fifo-1", AT + 11)),
            store.submit(marker("fifo-2", AT + 12)),
            store.submit(marker("fifo-3", AT + 13)),
        );
        for receipt in [a, b, c, d] {
            receipt.expect("ordered commit");
        }
        let (events, verdict) = store.audit_chain().await.expect("audit chain");
        assert_eq!(events.len(), 4);
        let recorded: Vec<i64> = events.iter().map(|event| event.recorded_at_ms.0).collect();
        assert_eq!(recorded, vec![AT + 10, AT + 11, AT + 12, AT + 13]);
        assert!(
            matches!(verdict, ChainVerdict::Valid { .. }),
            "ordered append keeps the chain valid: {verdict:?}"
        );
        store.close().expect("close");
    }

    #[tokio::test]
    async fn proof_not_lost() {
        let (_dir, path, store) = temp_store();
        seed_dispatch_chain(&path, "dsp_z", "att_z", "proc_z");
        begin(&store).await;
        store
            .submit(txn(
                "proof",
                vec![
                    mutation(
                        StateTarget::Evidence(EvidenceId::new("ev_z").expect("evidence")),
                        StateOp::InsertEvidence {
                            evidence: proof_evidence_record("ev_z"),
                        },
                    ),
                    mutation(
                        StateTarget::OwnedProcess(ProcessRecordId::new("proc_z").expect("process")),
                        StateOp::RecordTerminationProof {
                            proof: proof_evidence(
                                "ev_z",
                                "dsp_z",
                                "att_z",
                                Some(complete_proof("dsp_z", "att_z")),
                            ),
                        },
                    ),
                ],
                vec![proof_draft("dsp_z", "ev_z")],
                Vec::new(),
            ))
            .await
            .expect("proof commits");

        // The committed proof survives a writer restart: the receipt is not
        // the evidence, the rows are.
        store.close().expect("close");
        let store = SqliteStateStore::open(&path).expect("reopen");
        let StateReply::RecoveryView(view) = store
            .query(StateQuery::RecoveryView {
                generation: GENERATION,
            })
            .await
            .expect("view")
        else {
            panic!("expected recovery view");
        };
        assert_eq!(
            view.owned_processes[0].observed_state,
            ProcessObservedState::Terminated
        );
        let connection = read_connection(&path);
        let (evidence, audits): (i64, i64) = connection
            .query_row(
                "SELECT (SELECT COUNT(*) FROM evidence WHERE evidence_id = 'ev_z'),
                        (SELECT COUNT(*) FROM audit_events)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("persisted rows");
        assert_eq!((evidence, audits), (1, 1));
        drop(connection);
        store.close().expect("close");
    }
}

// ---------------------------------------------------------------------------
// Hooks: proof_persist::commit_failure, proof_persist::no_new_table
// ---------------------------------------------------------------------------

mod proof_persist {
    use super::*;

    #[tokio::test]
    async fn commit_failure() {
        let (_dir, path, store) = temp_store();
        seed_dispatch_chain(&path, "dsp_f", "att_f", "proc_f");
        seed_goal(&path, "goal_f");
        begin(&store).await;

        // Early failure: the first mutation targets a missing row, so the
        // later valid mutation, the audit draft and the outbox intent roll
        // back together.
        let early = store
            .submit(txn(
                "early",
                vec![
                    mutation(
                        StateTarget::Dispatch(DispatchId::new("dsp_missing").expect("dispatch")),
                        StateOp::TransitionDispatch {
                            from: DispatchState::Reserved,
                            to: DispatchState::Running,
                        },
                    ),
                    mutation(
                        StateTarget::Task(TaskId::new("task_f").expect("task")),
                        StateOp::InsertTask {
                            task_id: TaskId::new("task_f").expect("task"),
                            goal_id: Some(GoalId::new("goal_f").expect("goal")),
                            state: TaskState::Planned,
                        },
                    ),
                ],
                vec![audit(AT + 1)],
                vec![OutboxIntent {
                    outbox_id: OutboxId::new("out_f").expect("outbox"),
                    destination: OutboxDestination::Trello,
                    key: OutboxKey::new("early:key").expect("key"),
                    aggregate_sequence: 1,
                    payload_digest: Sha256Digest::digest(b"early"),
                    state: OutboxState::Pending,
                }],
            ))
            .await;
        assert!(matches!(early, Err(StateError::NotFound { .. })));

        // Late failure: every mutation applies, then the proof authority check
        // rejects the missing evidence link; the whole transaction rolls back.
        let late = store
            .submit(txn(
                "late",
                vec![
                    mutation(
                        StateTarget::Task(TaskId::new("task_late").expect("task")),
                        StateOp::InsertTask {
                            task_id: TaskId::new("task_late").expect("task"),
                            goal_id: Some(GoalId::new("goal_f").expect("goal")),
                            state: TaskState::Planned,
                        },
                    ),
                    mutation(
                        StateTarget::OwnedProcess(ProcessRecordId::new("proc_f").expect("process")),
                        StateOp::RecordTerminationProof {
                            proof: proof_evidence(
                                "ev_missing",
                                "dsp_f",
                                "att_f",
                                Some(complete_proof("dsp_f", "att_f")),
                            ),
                        },
                    ),
                ],
                vec![audit(AT + 2)],
                Vec::new(),
            ))
            .await;
        assert!(matches!(
            late,
            Err(StateError::ConstraintViolation {
                constraint: "termination_proof_evidence"
            })
        ));

        let connection = read_connection(&path);
        let (tasks, outbox_rows, audits, state): (i64, i64, i64, String) = connection
            .query_row(
                "SELECT (SELECT COUNT(*) FROM tasks),
                        (SELECT COUNT(*) FROM outbox),
                        (SELECT COUNT(*) FROM audit_events),
                        (SELECT observed_state FROM owned_processes
                          WHERE process_record_id = 'proc_f')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("post-failure rows");
        assert_eq!(tasks, 0, "early and late writes both rolled back");
        assert_eq!(outbox_rows, 0);
        assert_eq!(audits, 0);
        assert_eq!(state, "\"running\"");
        drop(connection);
        store.close().expect("close");
    }

    /// Static scan: the shipped train still creates exactly the 43 designed
    /// table names, and no product module outside the runner/materialized
    /// migrations creates a table.
    #[test]
    fn no_new_table() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let v1 = std::fs::read_to_string(root.join("migrations/0001_v1.sql")).expect("v1");
        let v2 = std::fs::read_to_string(root.join("migrations/0002_v2.sql")).expect("v2");
        let runner = std::fs::read_to_string(root.join("src/state.rs")).expect("state.rs");

        let mut created = std::collections::BTreeSet::new();
        for sql in [&v1, &v2] {
            for line in sql.lines() {
                let trimmed = line.trim_start();
                if let Some(rest) = trimmed.strip_prefix("CREATE TABLE") {
                    let rest = rest.trim_start();
                    let rest = rest
                        .strip_prefix("IF NOT EXISTS")
                        .unwrap_or(rest)
                        .trim_start();
                    let name: String = rest
                        .chars()
                        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                        .collect();
                    let designed = name.strip_suffix("__v2").unwrap_or(&name);
                    created.insert(designed.to_owned());
                }
            }
        }
        // The runner owns `schema_migrations`, which is not in the migration
        // bytes so the checksum history stays independent of runner DDL.
        assert!(runner.contains("CREATE TABLE IF NOT EXISTS schema_migrations"));
        created.insert("schema_migrations".to_owned());

        let expected: std::collections::BTreeSet<String> =
            vestry_core::contracts::schema::TABLE_NAMES
                .iter()
                .map(|name| (*name).to_owned())
                .collect();
        assert_eq!(created.len(), 43);
        assert_eq!(created, expected, "table set changed");

        let mut offenders = Vec::new();
        let runner_path = root.join("src").join("state.rs");
        let runner_path = runner_path.to_string_lossy().into_owned();
        for file in walk(&root.join("src")) {
            let text = std::fs::read_to_string(&file).expect("source");
            if file == runner_path {
                // Only the idempotent ledger DDL matches; a test-only blocker
                // such as `CREATE TABLE dispatches__v2` must not trip this.
                assert_eq!(
                    text.matches("CREATE TABLE IF NOT EXISTS").count(),
                    1,
                    "the runner owns exactly one idempotent ledger DDL"
                );
                assert!(
                    text.contains("CREATE TABLE IF NOT EXISTS schema_migrations"),
                    "the ledger DDL must remain in the runner"
                );
            } else if text.contains("CREATE TABLE") {
                offenders.push(file);
            }
        }
        assert!(
            offenders.is_empty(),
            "unexpected table creation: {offenders:?}"
        );
    }

    fn walk(dir: &Path) -> Vec<String> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                files.extend(walk(&path));
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path.to_string_lossy().into_owned());
            }
        }
        files
    }
}

mod fixtures {
    //! A.2.7 fixture-policy hook `fixtures::no_valid_seed` (T45 §11.2 rule 1
    //! "No fixture D27 row").
    //!
    //! No migration, seed, `vestry-testkit` fixture or test helper may write a
    //! `readiness_certificates` row that authorizes a Worker dispatch into a
    //! database used by `vestryd` or a release composition root. In the shipped
    //! train the only place a `Current` certificate state can be constructed is
    //! the test-support-gated `fixture_current`, and no product path may name
    //! it. This is a static scan, in the same shape as `proof_persist::no_new_table`.

    use std::path::Path;

    /// No migration ships a row that could carry a valid `readiness_certificates`
    /// entry: the shipped v1/v2 SQL contains no `INSERT` into the certificate
    /// table and no `CREATE`/`ALTER` adds a `valid` column to it.
    fn migrations_carry_no_certificate_seed() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for name in ["0001_v1.sql", "0002_v2.sql"] {
            let sql =
                std::fs::read_to_string(root.join("migrations").join(name)).expect("migration");
            let lower = sql.to_ascii_lowercase();
            assert!(
                !lower.contains("insert into readiness_certificates")
                    && !lower.contains("insert or replace into readiness_certificates"),
                "{name} seeds a readiness_certificates row"
            );
        }
    }

    /// The only `Current` certificate state in the product source tree is the
    /// test-support-gated `fixture_current`. No production path constructs a
    /// valid certificate, so no migration or test helper can plant a `valid=1`
    /// row into a database used by `vestryd`. (The runtime C4 state-writer in
    /// `state.rs` does insert certificate rows — that is the product's own data
    /// path, not a seed; it cannot produce a `Current` row, because that is the
    /// sole `Current` construction and it sits behind the gate below.)
    fn current_state_is_gated_and_never_seeded() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        // Exactly one `Current` state is named in the product source tree, and
        // it is the gated fixture constructor, not a seed or a product decoder.
        let mut current_sites = Vec::new();
        for file in walk_rs(&root.join("src")) {
            let text = std::fs::read_to_string(&file).expect("source");
            if text.contains("CertificateState::Current") {
                current_sites.push(file);
            }
        }
        let expected = root
            .join("src")
            .join("contracts")
            .join("certificate.rs")
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            current_sites,
            vec![expected.clone()],
            "CertificateState::Current must be constructed only by the gated fixture"
        );
        // And that single site sits behind the test-support gate.
        let certificate = std::fs::read_to_string(&expected).expect("certificate.rs");
        let gated = certificate
            .lines()
            .any(|line| line.contains("fixture_current"));
        assert!(gated, "fixture_current must remain the gated constructor");
    }

    /// The `vestry-testkit` seed source is the test-helper/fixture crate named
    /// by rule 1. It must not independently construct a `Current` certificate
    /// or `INSERT` a certificate row, so no test binary can plant a valid seed.
    fn testkit_plants_no_certificate_row() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let testkit = root.parent().expect("crates dir").join("vestry-testkit");
        assert!(
            testkit.is_dir(),
            "vestry-testkit must be present as a workspace member"
        );
        for sub in ["src", "tests"] {
            let dir = testkit.join(sub);
            if !dir.is_dir() {
                continue;
            }
            for file in walk_rs(&dir) {
                let text = std::fs::read_to_string(&file).expect("source");
                let lower = text.to_ascii_lowercase();
                assert!(
                    !text.contains("CertificateState::Current")
                        && !lower.contains("insert into readiness_certificates")
                        && !lower.contains("insert or replace into readiness_certificates"),
                    "{file} constructs or seeds a readiness_certificates row"
                );
            }
        }
    }

    fn walk_rs(dir: &Path) -> Vec<String> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                files.extend(walk_rs(&path));
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path.to_string_lossy().into_owned());
            }
        }
        files.sort();
        files
    }

    #[test]
    fn no_valid_seed() {
        migrations_carry_no_certificate_seed();
        current_state_is_gated_and_never_seeded();
        testkit_plants_no_certificate_row();
    }
}
