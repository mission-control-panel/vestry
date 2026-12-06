-- Vestry schema v2 (Track 1, PM ruling R2). Additive scope only:
--   * real FKs for dispatches / invocation_admissions (manifest, canary,
--     admission, certificate) and the missing dispatches.certificate_id;
--   * reservation columns required by B1.2 (clarification/repair/diagnosis);
--   * drift/attention columns and the object_criteria scope columns;
--   * LLD-named indexes (tasks(state), check_results(goal,anchor,criterion,valid)).
-- The table set stays exactly 43 (D5). 0001_v1.sql is never amended; its
-- recorded checksum history is immutable. Canonical LF bytes (C7 rule 2).
--
-- Rebuilds follow the SQLite documented procedure inside the migration
-- transaction: the new table is created, rows are copied, the old table is
-- dropped and the new one renamed. The runner sets `defer_foreign_keys` for
-- the duration of this train so the transient drop of a referenced table is
-- checked at commit, when the replacement exists under the same name.
--
-- The v1 `issue_budgets` / `repair_cycles` shapes carry no (project, issue)
-- identity; those two pre-release tables are rebuilt to the LLD identity and
-- v1 rows are not carried forward. No deployed database exists at v1.

-- 1. Goal counters (clarification budget 0..3).
ALTER TABLE goals ADD COLUMN clarification_count INTEGER NOT NULL DEFAULT 0;

-- 2. Clarification reservations: ordinal 1..3, stable ask key + digest.
ALTER TABLE clarification_requests ADD COLUMN ask_key TEXT;
ALTER TABLE clarification_requests ADD COLUMN ordinal INTEGER;
ALTER TABLE clarification_requests ADD COLUMN question TEXT;
ALTER TABLE clarification_requests ADD COLUMN question_digest TEXT;
ALTER TABLE clarification_requests ADD COLUMN outbox_ref TEXT;
CREATE UNIQUE INDEX clarification_requests_goal_ordinal
    ON clarification_requests (goal_id, ordinal)
    WHERE ordinal IS NOT NULL;
CREATE UNIQUE INDEX clarification_requests_goal_ask
    ON clarification_requests (goal_id, ask_key)
    WHERE ask_key IS NOT NULL;

-- 3. Issue budgets keyed by the stable (project_id, issue_id) identity.
CREATE TABLE issue_budgets__v2 (
    project_id TEXT NOT NULL,
    issue_id TEXT NOT NULL,
    repair_count INTEGER NOT NULL DEFAULT 0 CHECK (repair_count BETWEEN 0 AND 2),
    revision INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, issue_id)
);
DROP TABLE issue_budgets;
ALTER TABLE issue_budgets__v2 RENAME TO issue_budgets;

-- 4. Repair cycles: ordinal 1..2 per stable (project_id, issue_id), with the
-- scoped trigger key that makes a repeated reservation an observation.
CREATE TABLE repair_cycles__v2 (
    project_id TEXT NOT NULL,
    issue_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 2),
    repair_cycle_id TEXT NOT NULL UNIQUE,
    failed_candidate_digest TEXT NOT NULL,
    trigger_key TEXT NOT NULL,
    attempt_id TEXT REFERENCES attempts(attempt_id),
    state TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (project_id, issue_id, ordinal),
    UNIQUE (project_id, issue_id, trigger_key)
);
DROP TABLE repair_cycles;
ALTER TABLE repair_cycles__v2 RENAME TO repair_cycles;

-- 5. Watchdog episodes bind the attempt and its durable-progress sequence.
ALTER TABLE watchdog_episodes ADD COLUMN attempt_id TEXT REFERENCES attempts(attempt_id);
ALTER TABLE watchdog_episodes ADD COLUMN stalled_progress_sequence INTEGER;
ALTER TABLE watchdog_episodes ADD COLUMN diagnosis_retry_effect TEXT;
ALTER TABLE watchdog_episodes ADD COLUMN state TEXT NOT NULL DEFAULT 'reserved';
ALTER TABLE watchdog_episodes ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0;

-- 6. LLD-named task index.
CREATE INDEX tasks_state ON tasks (state);
CREATE INDEX tasks_goal_state ON tasks (goal_id, state);

-- 7. Check results carry their goal/anchor/criterion scope and validity.
ALTER TABLE check_results ADD COLUMN goal_id TEXT REFERENCES goals(goal_id);
ALTER TABLE check_results ADD COLUMN anchor_id TEXT REFERENCES anchors(anchor_id);
ALTER TABLE check_results ADD COLUMN criterion_id TEXT REFERENCES criterion_defs(criterion_id);
ALTER TABLE check_results ADD COLUMN candidate_sha TEXT;
ALTER TABLE check_results ADD COLUMN valid INTEGER NOT NULL DEFAULT 0;
CREATE INDEX check_results_scope
    ON check_results (goal_id, anchor_id, criterion_id, valid);

-- 8. Attention: stable open dedupe key and resolve state.
ALTER TABLE attention ADD COLUMN dedupe_key TEXT;
ALTER TABLE attention ADD COLUMN state TEXT NOT NULL DEFAULT 'open';
ALTER TABLE attention ADD COLUMN resolved_at_ms INTEGER;
CREATE UNIQUE INDEX attention_open_dedupe
    ON attention (dedupe_key)
    WHERE state = 'open';
CREATE INDEX attention_object ON attention (object_kind, object_id, state);

-- 9. Invocation admissions: capability/canary refs are real FKs.
CREATE TABLE invocation_admissions__v2 (
    admission_id TEXT PRIMARY KEY,
    attempt_id TEXT REFERENCES attempts(attempt_id),
    manifest_id TEXT REFERENCES capability_manifests(manifest_id),
    canary_id TEXT REFERENCES canary_results(canary_id),
    created_at_ms INTEGER NOT NULL
);
INSERT INTO invocation_admissions__v2
    (admission_id, attempt_id, manifest_id, canary_id, created_at_ms)
SELECT admission_id, attempt_id, manifest_id, canary_id, created_at_ms
FROM invocation_admissions;
DROP TABLE invocation_admissions;
ALTER TABLE invocation_admissions__v2 RENAME TO invocation_admissions;

-- 10. Dispatches: admission/manifest/canary/certificate are real FKs and the
-- missing certificate reference is added. The certificate parent key is the
-- composite (certificate_id, input_fingerprint) primary key, so the child
-- carries the fingerprint column as well; a certificate handle alone is not
-- a unique parent key and SQLite requires a unique parent key for a real FK.
CREATE TABLE dispatches__v2 (
    dispatch_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    ordinal INTEGER NOT NULL,
    binding_kind TEXT NOT NULL,
    state TEXT NOT NULL,
    session_id TEXT,
    admission_id TEXT REFERENCES invocation_admissions(admission_id),
    manifest_id TEXT REFERENCES capability_manifests(manifest_id),
    canary_id TEXT REFERENCES canary_results(canary_id),
    certificate_id TEXT,
    certificate_fingerprint TEXT,
    lease_id TEXT,
    fence INTEGER,
    intent_state TEXT,
    created_at_ms INTEGER NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    UNIQUE (attempt_id, ordinal),
    FOREIGN KEY (certificate_id, certificate_fingerprint)
        REFERENCES readiness_certificates (certificate_id, input_fingerprint)
);
INSERT INTO dispatches__v2
    (dispatch_id, attempt_id, ordinal, binding_kind, state, session_id,
     admission_id, manifest_id, canary_id, certificate_id, certificate_fingerprint,
     lease_id, fence, intent_state, created_at_ms, revision)
SELECT dispatch_id, attempt_id, ordinal, binding_kind, state, session_id,
       admission_id, manifest_id, canary_id, NULL, NULL,
       lease_id, fence, intent_state, created_at_ms, revision
FROM dispatches;
DROP TABLE dispatches;
ALTER TABLE dispatches__v2 RENAME TO dispatches;
CREATE INDEX dispatches_attempt_state ON dispatches (attempt_id, state);

-- 11. Adapter persistence columns the additive C4 producer ops need. The
-- full record is retained as JSON; the indexed columns stay queryable.
ALTER TABLE canary_results ADD COLUMN record_json TEXT;
ALTER TABLE usage_steps ADD COLUMN step_json TEXT;
CREATE UNIQUE INDEX usage_steps_attempt_key ON usage_steps (attempt_id, step_key);

-- 12. object_criteria carries the goal/anchor scope it was bound under, so
-- mismatched edges are detectable without trusting the writer's prose.
ALTER TABLE object_criteria ADD COLUMN goal_id TEXT REFERENCES goals(goal_id);
ALTER TABLE object_criteria ADD COLUMN anchor_id TEXT REFERENCES anchors(anchor_id);
CREATE INDEX object_criteria_anchor ON object_criteria (anchor_id, criterion_id);

-- 13. Supporting join/delivery indexes.
CREATE INDEX outbox_state ON outbox (destination, state, aggregate_sequence);
CREATE INDEX leases_attempt_state ON leases (attempt_id, state);
CREATE INDEX usage_steps_attempt ON usage_steps (attempt_id);
CREATE INDEX evidence_type ON evidence (evidence_type, created_at_ms);
CREATE INDEX object_criteria_object ON object_criteria (object_kind, object_id);
CREATE INDEX canary_results_adapter ON canary_results (adapter_id, result);
CREATE INDEX adapter_stores_attempt ON adapter_stores (attempt_id, export_state);
