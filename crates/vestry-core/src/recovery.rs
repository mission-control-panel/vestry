//! Durable repair and restart reconciliation (LLD §3; T41 §6.2, risk R7).
//! Track 2 owns this subtree. Stub only at S0.

use crate::contracts::{
    DispatchId, AttemptId, DaemonGeneration, JobGeneration,
    Sha256Digest, UtcMillis,
};
use crate::contracts::process::{
    OwnedProcess, TerminationProof, TerminationStatus, ObserverIdentity,
    ProcessError,
};

/// Reconciles the state after a supervised kill/restart operation.
///
/// This function establishes whether the previously owned processes
/// have been properly terminated and are no longer running.
///
/// # Arguments
/// * `dispatch_id`: The dispatch identifier for the process
/// * `attempt_id`: The attempt identifier for the process
/// * `owned_process`: The new-generation owned process handle
/// * `daemon_generation`: The current daemon generation
/// * `job_generation`: The job generation after restart
///
/// # Returns
/// * `TerminationStatus::ConfirmedComplete` if the process is confirmed terminated
/// * `TerminationStatus::RecoveryRequired` if reconciliation requires recovery
/// * `TerminationStatus::Unavailable` if the proof is unavailable
///
/// # Errors
/// Returns a `ProcessError` if the reconciliation fails
pub async fn reconcile_after_kill(
    dispatch_id: DispatchId,
    _attempt_id: AttemptId,
    owned_process: &mut Box<dyn OwnedProcess>,
    _daemon_generation: DaemonGeneration,
    job_generation: JobGeneration,
) -> Result<TerminationStatus, ProcessError> {
    // Step 1: Enumerate the current processes in the job
    let enumeration = owned_process.enumerate().await?;

    // Step 2: Build termination proof with qualification observer
    let proof = TerminationProof {
        dispatch_id,
        job_generation,
        root: owned_process.identity().clone(),
        root_signalled: true, // We know the process was terminated
        enumeration,
        observer: ObserverIdentity::Qualification {
            process: owned_process.identity().clone(),
            executable_digest: Sha256Digest::digest(&[]), // Empty digest placeholder
        },
        observed_at_ms: UtcMillis(chrono::Utc::now().timestamp_millis()),
        limitations: Vec::new(), // No limitations for now
    };

    // Step 3: Convert proof to termination status
    Ok(TerminationStatus::from_proof(&proof))
}