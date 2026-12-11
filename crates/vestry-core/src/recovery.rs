//! Durable repair and restart reconciliation (LLD §3; T41 §6.2, risk R7).
//! Track 2 owns this subtree. Stub only at S0.

use crate::contracts::process::{
    OwnedProcess, ProcessError, ProofUnavailableReason, TerminationStatus,
};
use crate::contracts::{AttemptId, DaemonGeneration, DispatchId, JobGeneration};

/// Reconciles the state after a supervised kill/restart operation.
///
/// This function establishes whether the previously owned processes
/// have been properly terminated and are no longer running.
///
/// The new-generation `owned_process` cannot observe the old job's
/// root signal or enumerate its processes (the old Job handle is
/// unavailable post-restart). The caller should have invoked
/// `terminate_owned()` on the old process before spawning the new
/// one to obtain a valid `TerminationProof`.
///
/// # Arguments
/// * `dispatch_id`: The dispatch identifier for the process
/// * `attempt_id`: The attempt identifier for the process
/// * `owned_process`: The new-generation owned process handle
/// * `daemon_generation`: The current daemon generation
/// * `job_generation`: The job generation after restart
///
/// # Returns
/// * `TerminationStatus::Unavailable` with `ProofUnavailableReason::PostRestart`
///   because the old job's termination cannot be observed from the new handle.
///
/// # Errors
/// Returns a `ProcessError` if the reconciliation fails
pub async fn reconcile_after_kill(
    _dispatch_id: DispatchId,
    _attempt_id: AttemptId,
    _owned_process: &mut Box<dyn OwnedProcess>,
    _daemon_generation: DaemonGeneration,
    _job_generation: JobGeneration,
) -> Result<TerminationStatus, ProcessError> {
    // The new-generation owned_process cannot observe the old job's
    // root signal (no wait_root/terminate_owned was called on it),
    // cannot use the old executable's digest, and the old Job handle
    // is unavailable post-restart. Per LLD §3 and HLD §5 line 94,
    // a Qualification observer must never retain the Job handle.
    //
    // Return Unavailable with the PostRestart reason and the
    // corresponding limitation so the proof reflects the real
    // observation channel (or lack thereof).
    Ok(TerminationStatus::Unavailable {
        reason: ProofUnavailableReason::PostRestart,
    })
}
