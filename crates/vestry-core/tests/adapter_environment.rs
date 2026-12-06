//! A.2.3 acceptance: the per-dispatch child environment is explicit,
//! order-preserving and closed.
//!
//! The environment is the allowlist plus managed values; nothing is inherited.
//! Cleared credential/auto-approval/OTLP names can never be re-introduced, a
//! secret value can only enter as a reference, and a malformed permission
//! policy is rejected before any spawn.

use vestry_core::adapter::{
    build_environment, DATABASE_VARIABLE, DISABLE_AUTOUPDATE, DISABLE_PROJECT_CONFIG,
    GIT_BASH_PATH, PERMISSION_VARIABLE,
};
use vestry_core::contracts::adapter::{EnvironmentAllowlist, EnvironmentError, EnvironmentValue};
use vestry_core::contracts::pin::{CredentialRef, EnvironmentName};
use vestry_core::contracts::primitives::WindowsAbsolutePath;

const PERMISSION_DENY_ALL: &[u8] = br#"{"rules":[{"pattern":"*","action":"deny"}]}"#;

fn allowlist(entries: &[(&str, EnvironmentValue)]) -> EnvironmentAllowlist {
    let mut list = EnvironmentAllowlist::empty();
    for (name, value) in entries {
        list.entries.insert(
            EnvironmentName::new(*name).expect("env name"),
            value.clone(),
        );
    }
    list
}

fn literal(value: &str) -> EnvironmentValue {
    EnvironmentValue::Literal(value.to_owned())
}

fn database() -> WindowsAbsolutePath {
    WindowsAbsolutePath::new(r"C:\work\opencode\attempt.db").expect("database")
}

fn build(
    entries: &[(&str, EnvironmentValue)],
) -> Result<vestry_core::adapter::EnvironmentPlan, EnvironmentError> {
    build_environment(&allowlist(entries), PERMISSION_DENY_ALL, database(), None)
}

fn value<'a>(plan: &'a vestry_core::adapter::EnvironmentPlan, name: &str) -> Option<&'a str> {
    plan.allowlist
        .entries
        .get(&EnvironmentName::new(name).expect("name"))
        .map(|value| match value {
            EnvironmentValue::Literal(text) => text.as_str(),
            EnvironmentValue::SecretRef(reference) => reference.0.as_str(),
        })
}

#[test]
fn managed_values_are_injected_and_nothing_is_inherited() {
    let plan = build(&[]).expect("empty allowlist builds");
    assert_eq!(
        value(&plan, PERMISSION_VARIABLE),
        Some(r#"{"rules":[{"pattern":"*","action":"deny"}]}"#)
    );
    assert_eq!(value(&plan, DISABLE_PROJECT_CONFIG), Some("1"));
    assert_eq!(value(&plan, DISABLE_AUTOUPDATE), Some("1"));
    assert_eq!(
        value(&plan, DATABASE_VARIABLE),
        Some(r"C:\work\opencode\attempt.db")
    );
    assert_eq!(value(&plan, GIT_BASH_PATH), None);
    assert_eq!(plan.allowlist.entries.len(), 4);

    // No credential, auto-approval or telemetry name is ever present.
    for cleared in [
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
    ] {
        assert_eq!(value(&plan, cleared), None, "{cleared} must be cleared");
    }

    // The fingerprint is a pure function of the entries.
    let again = build(&[]).expect("stable");
    assert_eq!(plan.fingerprint, again.fingerprint);
}

#[test]
fn caller_values_pass_but_cleared_and_managed_names_are_refused() {
    let plan = build(&[
        ("PATH", literal(r"C:\Windows\System32")),
        ("HTTPS_PROXY", literal("http://proxy.local:8080")),
    ])
    .expect("ordinary names pass");
    assert_eq!(value(&plan, "PATH"), Some(r"C:\Windows\System32"));
    assert_eq!(value(&plan, "HTTPS_PROXY"), Some("http://proxy.local:8080"));

    for blocked in [
        "OPENROUTER_API_KEY",
        "OPENCODE_AUTO_APPROVE",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        PERMISSION_VARIABLE,
        DATABASE_VARIABLE,
        DISABLE_PROJECT_CONFIG,
    ] {
        assert!(
            matches!(
                build(&[(blocked, literal("x"))]),
                Err(EnvironmentError::InvalidName)
            ),
            "{blocked} must not be caller-supplied"
        );
    }

    // A secret-shaped literal is a value, never an accepted stand-in for a
    // reference.
    assert!(matches!(
        build(&[("API_TOKEN", literal("Bearer abcdefghijklmnopqrstuvwx"))]),
        Err(EnvironmentError::SecretValue)
    ));
    assert!(matches!(
        build(&[("API_TOKEN", literal("sk-abcdefghijkl"))]),
        Err(EnvironmentError::SecretValue)
    ));

    // The reference is what is hashed: the value never enters the plan.
    let reference =
        EnvironmentValue::SecretRef(CredentialRef::new("credential:provider").expect("credential"));
    let with_reference = build(&[("API_TOKEN", reference.clone())]).expect("reference passes");
    assert_eq!(
        value(&with_reference, "API_TOKEN"),
        Some("credential:provider")
    );
    assert!(!format!("{:?}", with_reference.fingerprint).contains("secret-value"));

    let other_reference =
        EnvironmentValue::SecretRef(CredentialRef::new("credential:other").expect("credential"));
    let with_other = build(&[("API_TOKEN", other_reference)]).expect("reference passes");
    assert_ne!(
        with_reference.fingerprint, with_other.fingerprint,
        "a changed reference changes the fingerprint"
    );
    let with_literal = build(&[("API_TOKEN", literal("credential:provider"))])
        .expect("a literal is not secret-shaped");
    assert_ne!(
        with_reference.fingerprint, with_literal.fingerprint,
        "literal: and secret-ref: are distinct inputs"
    );
}

#[test]
fn malformed_or_reordered_permissions_fail_closed() {
    let build_with = |bytes: &[u8]| {
        build_environment(
            &EnvironmentAllowlist::empty(),
            bytes,
            database(),
            Some(WindowsAbsolutePath::new(r"C:\Program Files\Git\bin\bash.exe").expect("bash")),
        )
    };

    for malformed in [
        &b"not json"[..],
        &br#"{"rules":[]}"#[..],
        &br#"{"rules":[{"pattern":"bash","action":"deny"},{"pattern":"*","action":"ask"}]}"#[..],
        &br#"{"rules":[{"pattern":"*","action":"deny"},{"pattern":"*","action":"ask"}]}"#[..],
        &br#"{"rules":[{"pattern":"*","action":"maybe"}]}"#[..],
    ] {
        assert!(
            matches!(
                build_with(malformed),
                Err(EnvironmentError::MalformedPermissionPolicy)
            ),
            "{} must be rejected",
            String::from_utf8_lossy(malformed)
        );
    }

    let ordered = build_with(
        br#"{"rules":[{"pattern":"*","action":"deny"},{"pattern":"bash","action":"ask"}]}"#,
    )
    .expect("wildcard-first policy");
    let reversed = build_with(
        br#"{"rules":[{"pattern":"bash","action":"ask"},{"pattern":"*","action":"deny"}]}"#,
    );
    // Reversed order is structurally invalid (wildcard must be first).
    assert!(matches!(
        reversed,
        Err(EnvironmentError::MalformedPermissionPolicy)
    ));
    assert_eq!(
        value(&ordered, GIT_BASH_PATH),
        Some(r"C:\Program Files\Git\bin\bash.exe")
    );
    let fingerprint = ordered.permission.fingerprint();
    let same = build_with(
        br#"{"rules":[{"pattern":"*","action":"deny"},{"pattern":"bash","action":"ask"}]}"#,
    )
    .expect("same policy");
    assert_eq!(fingerprint, same.permission.fingerprint());

    // Changing one action changes the ordered-policy digest.
    let changed = build_with(
        br#"{"rules":[{"pattern":"*","action":"deny"},{"pattern":"bash","action":"deny"}]}"#,
    )
    .expect("changed action");
    assert_ne!(fingerprint, changed.permission.fingerprint());

    // A control character in a caller literal is rejected by contract
    // validation before the fingerprint is computed.
    assert!(matches!(
        build(&[("BAD", literal("line\nbreak"))]),
        Err(EnvironmentError::InvalidLiteral)
    ));
}
