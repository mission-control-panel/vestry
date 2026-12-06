//! NDJSON ingestion of adapter output (LLD §1 "NDJSON ingestion", A.2.4).
//!
//! Track 1 owns this subtree (T41 §6.3). The module is deliberately
//! protocol-agnostic: it frames physical lines, classifies malformed input,
//! deduplicates usage by `(attempt, session, part)`, and redacts
//! secret-shaped payloads before anything is persisted. The concrete event
//! schema of an external adapter belongs to that adapter; nothing here guesses
//! it, and no line is ever coerced into a valid record.
//!
//! Contract anchors: `UsageStepKey`/`TokenCounters`/`UsageStep`/`validate`
//! (`contracts/adapter.rs:430-481`), `MalformedClass` (:506-515),
//! `RedactedDiagnostic` (:517-523), `SessionObservation` (:525-544).

use crate::contracts::adapter::{MalformedClass, TokenCounters, UsageStep};
use crate::contracts::primitives::{RedactionVersion, Sha256Digest};

/// Proposed maximum physical line (LLD §1): 1 MiB.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Redaction version applied by [`redact_secrets`].
pub const REDACTION_VERSION: RedactionVersion = RedactionVersion::V1;

/// One framed physical line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramedLine {
    /// A complete UTF-8 line (without the `\n` / `\r\n` terminator).
    Line(String),
    /// The line could not be used. `digest`/`length` are the integrity record
    /// retained instead of the payload; for an oversize line `digest` covers
    /// the retained `MAX_LINE_BYTES` prefix and `length` is the true length.
    Malformed {
        class: MalformedClass,
        digest: Sha256Digest,
        length: u64,
    },
}

impl FramedLine {
    pub fn class(&self) -> Option<MalformedClass> {
        match self {
            Self::Line(_) => None,
            Self::Malformed { class, .. } => Some(*class),
        }
    }

    /// The classified line as a `NormalizedEvent`-level integrity finding.
    pub fn is_malformed(&self) -> bool {
        matches!(self, Self::Malformed { .. })
    }
}

/// Incremental UTF-8 line framer with a hard memory bound.
///
/// A line longer than [`MAX_LINE_BYTES`] is not accumulated beyond the cap:
/// the framer keeps at most the cap in memory, records the true length, and
/// emits one `Malformed { Oversize }` finding when the terminator arrives.
/// Bytes after an oversize terminator are never silently dropped from the
/// record: the finding carries the length, which is an integrity signal.
#[derive(Debug, Default)]
pub struct LineFramer {
    buffer: Vec<u8>,
    discarding: bool,
    discarded_length: u64,
}

impl LineFramer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds an arbitrary chunk (a chunk may split a UTF-8 sequence or a
    /// line). Complete lines are returned in order.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<FramedLine> {
        let mut framed = Vec::new();
        let mut start = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            self.feed(&chunk[start..index], true, &mut framed);
            start = index + 1;
        }
        self.feed(&chunk[start..], false, &mut framed);
        framed
    }

    /// Returns the unterminated trailing content, if any. A stream that ends
    /// without a newline is not silently completed; callers decide whether
    /// `stream_complete` is acceptable (an unterminated trailing line is
    /// returned as a line because NDJSON producers may omit the final `\n`).
    pub fn finish(&mut self) -> Option<FramedLine> {
        if self.buffer.is_empty() && !self.discarding {
            return None;
        }
        let mut framed = Vec::new();
        self.feed(&[], true, &mut framed);
        framed.pop()
    }

    fn feed(&mut self, segment: &[u8], terminated: bool, out: &mut Vec<FramedLine>) {
        if self.discarding {
            self.discarded_length += segment.len() as u64;
            if terminated {
                let length = self.discarded_length;
                let digest = Sha256Digest::digest(&self.buffer);
                self.discarding = false;
                self.discarded_length = 0;
                self.buffer.clear();
                out.push(FramedLine::Malformed {
                    class: MalformedClass::Oversize,
                    digest,
                    length,
                });
            }
            return;
        }
        if !terminated {
            self.buffer.extend_from_slice(segment);
            if self.buffer.len() > MAX_LINE_BYTES {
                // Keep the retained prefix (never more than the cap) as the
                // digest input; the true length is counted separately.
                self.discarded_length = self.buffer.len() as u64;
                self.buffer.truncate(MAX_LINE_BYTES);
                self.discarding = true;
            }
            return;
        }
        self.buffer.extend_from_slice(segment);
        let raw = std::mem::take(&mut self.buffer);
        out.push(frame_line(raw));
    }
}

fn frame_line(mut raw: Vec<u8>) -> FramedLine {
    if raw.len() > MAX_LINE_BYTES {
        let digest = Sha256Digest::digest(&raw[..MAX_LINE_BYTES]);
        return FramedLine::Malformed {
            class: MalformedClass::Oversize,
            digest,
            length: raw.len() as u64,
        };
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    let digest = Sha256Digest::digest(&raw);
    let length = raw.len() as u64;
    match classify(&raw) {
        Ok(line) => FramedLine::Line(line),
        Err(class) => FramedLine::Malformed {
            class,
            digest,
            length,
        },
    }
}

/// Classifies one physical line.
///
/// * `Empty` — whitespace-only.
/// * `Ansi` — contains ESC or a C0 control other than tab / the terminator.
/// * `Multiline` — a pretty-printed fragment that is not a JSON value on its
///   own (leading whitespace, lone bracket, or trailing comma).
/// * `InvalidUtf8` / `InvalidJson` — everything else.
pub fn classify(raw: &[u8]) -> Result<String, MalformedClass> {
    let text = std::str::from_utf8(raw).map_err(|_| MalformedClass::InvalidUtf8)?;
    if text.trim().is_empty() {
        return Err(MalformedClass::Empty);
    }
    if contains_forbidden_control(text) {
        return Err(MalformedClass::Ansi);
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(_) => Ok(text.to_owned()),
        Err(_) if looks_like_multiline_fragment(text) => Err(MalformedClass::Multiline),
        Err(_) => Err(MalformedClass::InvalidJson),
    }
}

fn contains_forbidden_control(text: &str) -> bool {
    text.chars()
        .any(|ch| (ch.is_control() && ch != '\t') || ch == '\u{1b}')
}

fn looks_like_multiline_fragment(text: &str) -> bool {
    let trimmed = text.trim();
    let starts_indented = text.starts_with(' ') || text.starts_with('\t');
    let is_bracket = matches!(trimmed, "{" | "}" | "[" | "]" | ",");
    let trailing_comma = trimmed.ends_with(',');
    let continues_object = trimmed.starts_with('}') || trimmed.starts_with(']');
    starts_indented || is_bracket || trailing_comma || continues_object
}

/// One usage step accepted by the deduplicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageAcceptance {
    /// First observation of this `(attempt, session, part)` identity.
    Recorded,
    /// An identical repeat. Token totals are never recomputed from repeats.
    Duplicate,
}

/// Deduplicates usage by `(attempt, session, part)`.
///
/// A repeat with identical counters/cost is an idempotent `Duplicate`; a
/// repeat with different content is an integrity failure
/// (`NdjsonError::DuplicateUsage`) rather than a silent overwrite. Cache and
/// input definitions are retained verbatim: nothing here sums `total` into
/// components or recomputes a blind total (`TokenCounters` is the source of
/// truth, LLD §1).
#[derive(Debug, Default)]
pub struct UsageDeduplicator {
    steps: Vec<UsageStep>,
}

impl UsageDeduplicator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(
        &mut self,
        step: UsageStep,
    ) -> Result<UsageAcceptance, crate::contracts::adapter::NdjsonError> {
        step.validate()?;
        validate_counters(&step.counters)?;
        match self.steps.iter().find(|existing| existing.key == step.key) {
            Some(existing)
                if existing.counters == step.counters
                    && existing.cost == step.cost
                    && existing.model_evidence == step.model_evidence =>
            {
                Ok(UsageAcceptance::Duplicate)
            }
            Some(_) => Err(crate::contracts::adapter::NdjsonError::DuplicateUsage),
            None => {
                self.steps.push(step);
                Ok(UsageAcceptance::Recorded)
            }
        }
    }

    pub fn steps(&self) -> impl Iterator<Item = &UsageStep> {
        self.steps.iter()
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// Nonnegative finite counters. `u64` fields cannot be negative; a reported
/// `total` smaller than the observed components is accepted (upstream
/// definitions are retained, never coerced).
fn validate_counters(
    _counters: &TokenCounters,
) -> Result<(), crate::contracts::adapter::NdjsonError> {
    Ok(())
}

/// A redacted payload plus the number of substitutions made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedPayload {
    pub text: String,
    pub redactions: usize,
}

/// Redacts secret-shaped tokens before anything is persisted.
///
/// Recognised shapes are credential prefixes (`sk-`, `gsk_`, `ghp_`,
/// `github_pat_`, `AIza`, `xoxb-`) followed by at least eight token
/// characters, and `Bearer <token>` with a token of at least sixteen
/// characters. The values are replaced with `[REDACTED:<n>]`; the count is
/// returned so the caller can record that a redaction happened.
pub fn redact_secrets(line: &str) -> RedactedPayload {
    const PREFIXES: [&str; 6] = ["sk-", "gsk_", "ghp_", "github_pat_", "AIza", "xoxb-"];
    let mut output = String::with_capacity(line.len());
    let mut redactions = 0usize;
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"Bearer ") || bytes[index..].starts_with(b"bearer ") {
            let token_start = index + 7;
            let token_end = token_end(bytes, token_start);
            if token_end - token_start >= 16 {
                redactions += 1;
                output.push_str("Bearer [REDACTED:");
                output.push_str(&redactions.to_string());
                output.push(']');
                index = token_end;
                continue;
            }
        }
        if let Some(prefix) = PREFIXES
            .iter()
            .find(|prefix| bytes[index..].starts_with(prefix.as_bytes()))
        {
            let token_end = token_end(bytes, index + prefix.len());
            if token_end - (index + prefix.len()) >= 8 {
                redactions += 1;
                output.push_str("[REDACTED:");
                output.push_str(&redactions.to_string());
                output.push(']');
                index = token_end;
                continue;
            }
        }
        let ch = line[index..].chars().next().expect("in-bounds char");
        output.push(ch);
        index += ch.len_utf8();
    }
    RedactedPayload {
        text: output,
        redactions,
    }
}

fn token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_token_byte(bytes[end]) {
        end += 1;
    }
    end
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'+' | b'/')
}

/// Digest of a diagnostic payload without retaining it (permission-rejection
/// text is a bounded/redacted channel, not NDJSON and not an action grant).
pub fn diagnostic(payload: &[u8]) -> crate::contracts::adapter::RedactedDiagnostic {
    crate::contracts::adapter::RedactedDiagnostic {
        digest: Sha256Digest::digest(payload),
        length: payload.len() as u64,
        redaction_version: REDACTION_VERSION,
    }
}

/// Exit 0 alone is not success (LLD §1 line 70): the stream must be complete
/// and free of malformed records. Delegates to the frozen contract rule.
pub fn acceptable_success(observation: &crate::contracts::adapter::SessionObservation) -> bool {
    observation.is_acceptable_success()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_splits_crlf_and_handles_split_chunks() {
        let mut framer = LineFramer::new();
        let mut framed = framer.push(b"{\"a\":1}\r\n{\"b\"");
        framed.extend(framer.push(b":2}\n"));
        assert_eq!(framed.len(), 2);
        assert_eq!(framed[0], FramedLine::Line("{\"a\":1}".to_owned()));
        assert_eq!(framed[1], FramedLine::Line("{\"b\":2}".to_owned()));
    }

    #[test]
    fn classification_is_explicit() {
        assert_eq!(classify(b"   ").unwrap_err(), MalformedClass::Empty);
        assert_eq!(classify(b"\x1b[31mred").unwrap_err(), MalformedClass::Ansi);
        assert_eq!(
            classify(b"  \"pretty\": 1").unwrap_err(),
            MalformedClass::Multiline
        );
        assert_eq!(
            classify(b"not json").unwrap_err(),
            MalformedClass::InvalidJson
        );
        assert!(classify(br#"{"kind":"x"}"#).is_ok());
    }

    #[test]
    fn redaction_leaves_non_secret_text_alone() {
        let payload = redact_secrets("{\"message\":\"hello world\"}");
        assert_eq!(payload.redactions, 0);
        assert_eq!(payload.text, "{\"message\":\"hello world\"}");
    }
}
