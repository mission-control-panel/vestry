//! A.2.4 acceptance: NDJSON framing, classification, dedupe and redaction.
//!
//! Hooks executed here: `ndjson::oversize`, `ndjson::ansi_multiline`,
//! `ndjson::dedupe_key`.

use vestry_core::contracts::adapter::{
    MalformedClass, NdjsonError, TokenCounters, UsageSource, UsageStep, UsageStepKey,
};
use vestry_core::contracts::primitives::{
    AttemptId, ModelEvidenceRef, PartId, SessionId, Sha256Digest,
};
use vestry_core::ndjson::{
    classify, redact_secrets, FramedLine, LineFramer, UsageAcceptance, UsageDeduplicator,
    MAX_LINE_BYTES,
};

fn step(part: &str, input: u64, cost: Option<f64>) -> UsageStep {
    UsageStep {
        key: UsageStepKey {
            attempt_id: AttemptId::new("att_nd").expect("attempt"),
            session_id: SessionId::new("sess_nd").expect("session"),
            part_id: PartId::new(part).expect("part"),
        },
        counters: TokenCounters {
            input,
            output: 5,
            cache_read: Some(2),
            cache_write: None,
            reasoning: None,
            total: Some(input + 5),
        },
        cost,
        model_evidence: ModelEvidenceRef::new("model_evidence:free").expect("evidence"),
        duration_ms: Some(12),
        source: UsageSource::StepFinishStdout,
    }
}

#[test]
fn oversized_line_is_one_integrity_finding_and_stream_continues() {
    let mut framer = LineFramer::new();
    let payload = vec![b'x'; MAX_LINE_BYTES + 100];

    // Nothing is emitted until the terminator; the framer never holds more
    // than the cap.
    assert!(framer.push(&payload).is_empty());

    let framed = framer.push(b"\n{\"ok\":true}\n");
    assert_eq!(framed.len(), 2, "one finding, then the next whole line");
    match &framed[0] {
        FramedLine::Malformed {
            class,
            digest,
            length,
        } => {
            assert_eq!(*class, MalformedClass::Oversize);
            // The true length is retained, so a truncation is visible rather
            // than silent; the digest covers exactly the retained prefix.
            assert_eq!(*length, (MAX_LINE_BYTES + 100) as u64);
            assert_eq!(*digest, Sha256Digest::digest(&payload[..MAX_LINE_BYTES]));
        }
        other => panic!("expected one oversize finding, got {other:?}"),
    }
    assert_eq!(framed[1], FramedLine::Line("{\"ok\":true}".to_owned()));
    assert!(framer.finish().is_none(), "no trailing partial record");

    // A chunk split inside the discarded tail still counts toward the length.
    let mut split = LineFramer::new();
    assert!(split.push(&[b'y'; MAX_LINE_BYTES]).is_empty());
    assert!(split.push(&[b'y'; 40]).is_empty());
    let framed = split.push(b"\n");
    match framed.as_slice() {
        [FramedLine::Malformed {
            class: MalformedClass::Oversize,
            length,
            ..
        }] => assert_eq!(*length, (MAX_LINE_BYTES + 40) as u64),
        other => panic!("expected one oversize finding, got {other:?}"),
    }
}

#[test]
fn ansi_and_multiline_lines_are_classified_never_coerced() {
    assert_eq!(
        classify(b"\x1b[31mred").expect_err("ANSI"),
        MalformedClass::Ansi
    );
    assert_eq!(
        classify(b"  \"pretty\": 1").expect_err("indented fragment"),
        MalformedClass::Multiline
    );
    assert_eq!(
        classify(b"}").expect_err("lone brace"),
        MalformedClass::Multiline
    );
    assert_eq!(
        classify(b"{\"a\":1},").expect_err("trailing comma"),
        MalformedClass::Multiline
    );
    assert_eq!(
        classify(b"{\"a\":}").expect_err("malformed JSON"),
        MalformedClass::InvalidJson
    );
    assert_eq!(
        classify(b"{\"a\":1} trailing").expect_err("no heuristic repair"),
        MalformedClass::InvalidJson
    );

    let mut framer = LineFramer::new();
    let framed = framer.push(b"\x1b[31mred\n  \"pretty\": 1,\n{\"ok\":1}\n");
    assert_eq!(framed.len(), 3);
    assert_eq!(
        framed[0].class(),
        Some(MalformedClass::Ansi),
        "control sequences are findings, not records"
    );
    assert_eq!(framed[1].class(), Some(MalformedClass::Multiline));
    assert_eq!(framed[2], FramedLine::Line("{\"ok\":1}".to_owned()));

    // Every malformed frame still carries an integrity record.
    for frame in &framed[..2] {
        match frame {
            FramedLine::Malformed {
                digest,
                length,
                class,
            } => {
                assert!(*length > 0, "{class:?} keeps its length");
                assert_ne!(*digest, Sha256Digest::digest(b""));
            }
            FramedLine::Line(_) => panic!("class() said malformed"),
        }
    }
}

#[test]
fn dedupe_key_repeats_are_idempotent_and_conflicts_fail() {
    let mut dedupe = UsageDeduplicator::new();
    assert_eq!(
        dedupe
            .accept(step("prt_1", 10, Some(0.0)))
            .expect("first observation"),
        UsageAcceptance::Recorded
    );
    // Identical repeat: an observation, never a re-total.
    assert_eq!(
        dedupe
            .accept(step("prt_1", 10, Some(0.0)))
            .expect("identical repeat"),
        UsageAcceptance::Duplicate
    );
    // Same (attempt, session, part) with different content is an integrity
    // failure, not an overwrite.
    assert!(matches!(
        dedupe.accept(step("prt_1", 10, Some(0.5))),
        Err(NdjsonError::DuplicateUsage)
    ));
    assert!(matches!(
        dedupe.accept(step("prt_1", 11, Some(0.0))),
        Err(NdjsonError::DuplicateUsage)
    ));
    // A different part is a distinct key.
    assert_eq!(
        dedupe
            .accept(step("prt_2", 10, Some(0.0)))
            .expect("second part"),
        UsageAcceptance::Recorded
    );
    assert_eq!(dedupe.len(), 2);
    assert_eq!(
        dedupe
            .steps()
            .map(|step| step.key.part_id.as_str())
            .collect::<Vec<_>>(),
        vec!["prt_1", "prt_2"]
    );

    // Unknown cost stays unknown; a negative or non-finite cost is rejected.
    assert!(matches!(
        dedupe.accept(step("prt_3", 1, Some(-1.0))),
        Err(NdjsonError::InvalidNumber)
    ));
    assert!(matches!(
        dedupe.accept(step("prt_4", 1, Some(f64::INFINITY))),
        Err(NdjsonError::InvalidNumber)
    ));
    assert_eq!(
        dedupe
            .accept(step("prt_5", 1, None))
            .expect("unknown cost is not zero"),
        UsageAcceptance::Recorded
    );
}

#[test]
fn secret_shaped_payloads_are_redacted_with_a_count() {
    let bearer = "{\"authorization\":\"Bearer abcdefghijklmnopqrstuvwx\"}";
    let redacted = redact_secrets(bearer);
    assert_eq!(redacted.redactions, 1);
    assert!(!redacted.text.contains("abcdefghijklmnopqrstuvwx"));
    assert!(redacted.text.contains("[REDACTED:1]"));

    let prefixed = redact_secrets("key=sk-abcdefghijkl and gsk_abcdefgh");
    assert_eq!(prefixed.redactions, 2);
    assert!(!prefixed.text.contains("sk-abcdefghijkl"));
    assert!(!prefixed.text.contains("gsk_abcdefgh"));

    // Too short is not a credential shape; nothing is invented.
    let short = redact_secrets("sk-abc Bearer short");
    assert_eq!(short.redactions, 0);
    assert_eq!(short.text, "sk-abc Bearer short");
}
