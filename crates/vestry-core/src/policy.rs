//! Policy envelope at the adapter boundary (LLD §1 "Per-dispatch
//! environment", A.2.3) and its relation to the model pin (LLD §8.5).
//!
//! Track 1 owns this subtree (T41 §6.3). The contract (`PermissionPolicy`)
//! already freezes the shape; this module adds the order-preserving handling
//! the adapter must apply: parse the exact `OPENCODE_PERMISSION` JSON before
//! spawn, keep the declared rule order, and fingerprint the ordered bytes so
//! any reordering or rule change invalidates a previously qualified profile.

use crate::contracts::adapter::{EnvironmentError, PermissionPolicy, PermissionRule};
use crate::contracts::primitives::Sha256Digest;

/// A validated permission policy that preserves declared rule order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedPermission {
    policy: PermissionPolicy,
    serialized: String,
}

impl OrderedPermission {
    /// Parses the literal `OPENCODE_PERMISSION` value. Malformed JSON is
    /// rejected locally; no heuristic repair (LLD §1).
    pub fn parse(bytes: &[u8]) -> Result<Self, EnvironmentError> {
        let policy = PermissionPolicy::from_json(bytes)?;
        Self::from_policy(policy)
    }

    /// Accepts an already-typed policy, re-validating the wildcard-first rule.
    pub fn from_policy(policy: PermissionPolicy) -> Result<Self, EnvironmentError> {
        policy.validate()?;
        let serialized = serde_json::to_string(&policy)
            .map_err(|_| EnvironmentError::MalformedPermissionPolicy)?;
        Ok(Self { policy, serialized })
    }

    pub fn policy(&self) -> &PermissionPolicy {
        &self.policy
    }

    pub fn rules(&self) -> &[PermissionRule] {
        &self.policy.rules
    }

    /// The value injected as `OPENCODE_PERMISSION`: the parsed policy
    /// re-serialized, which keeps array order stable.
    pub fn serialized(&self) -> &str {
        &self.serialized
    }

    /// Digest of the ordered policy bytes; a reordering changes it.
    pub fn fingerprint(&self) -> Sha256Digest {
        Sha256Digest::digest(self.serialized.as_bytes())
    }
}
