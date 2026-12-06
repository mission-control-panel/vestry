//! Provider/model pin surface (LLD §8.1–§8.9, A.2.5).
//!
//! Track 1 owns this subtree (T41 §6.3). Phase B provides **validation only**:
//! the 16-field tuple, the presence matrix, the four separate identity fields
//! and the invalidation rule are contracts (`contracts/pin.rs`,
//! `contracts/adapter.rs`). Nothing here selects a pin, probes a provider or
//! chooses a fallback — pin selection is Owner-reserved and the §8.9
//! questions stay unanswered, so selection fails closed.
//!
//! The one runtime mechanism added here is the **immutable revision
//! fingerprint**: any change to any of the 16 fields invalidates a prior
//! binding instead of silently reusing it.

use crate::contracts::adapter::{IdentityRecord, PinFailure};
use crate::contracts::pin::{ModelPin, PinError};
use crate::contracts::primitives::Sha256Digest;

/// A validated pin plus the digest that makes its revision immutable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinBinding {
    pin: ModelPin,
    fingerprint: Sha256Digest,
}

impl PinBinding {
    /// Validates the exact LLD §8.1 matrix, then binds the digest.
    pub fn new(pin: ModelPin) -> Result<Self, PinError> {
        let fingerprint = pin_fingerprint(&pin)?;
        Ok(Self { pin, fingerprint })
    }

    pub fn pin(&self) -> &ModelPin {
        &self.pin
    }

    pub fn fingerprint(&self) -> Sha256Digest {
        self.fingerprint
    }

    /// A revision survives only while every field is byte-identical; a
    /// changed pin is a new revision, never an in-place update.
    pub fn is_same_revision(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }

    /// Any field change invalidates the binding (LLD §8.5, §8.1).
    pub fn invalidated_by(&self, other: &Self) -> bool {
        !self.is_same_revision(other)
    }
}

/// Validates a pin and returns the digest over its exact field encoding.
///
/// `ModelPin` serializes every field deterministically (declaration order,
/// absent members skipped), so the digest changes when any present/absent
/// state changes. A pin that fails the matrix has no binding at all.
pub fn pin_fingerprint(pin: &ModelPin) -> Result<Sha256Digest, PinError> {
    pin.validate()?;
    let bytes = serde_json::to_vec(pin).map_err(|_| PinError::ServedIdentityChannelMismatch)?;
    Ok(Sha256Digest::digest(&bytes))
}

/// Phase B refuses to select a pin. The design's §8.9 questions are unresolved
/// and selection is Owner-reserved, so this is a closed door, not a heuristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinSelection {
    #[error("pin selection is Owner-reserved and not implemented in Phase B")]
    OwnerReserved,
}

/// The only pin-selection behaviour Phase B has: refuse.
pub fn select_pin() -> Result<ModelPin, PinSelection> {
    Err(PinSelection::OwnerReserved)
}

/// Full four-identity record check at an adapter boundary: requested pin,
/// resolved selection, outbound alias and served identity stay separate and
/// a missing served identity is `ServedIdentityMissing`, never a match.
pub fn validate_identity_record(record: &IdentityRecord) -> Result<(), PinFailure> {
    record.validate()?;
    if !record.fields_are_separate() {
        return Err(PinFailure::ServedIdentityMissing);
    }
    Ok(())
}
