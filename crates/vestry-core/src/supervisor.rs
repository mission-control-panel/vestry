//! Process supervisor: owned spawn, cancellation and the bounded
//! supervisor→single-writer channel (LLD §3 lifecycle; T41 §6.2). Track 2 owns
//! this subtree. B2.1 GREEN lands the real `WindowsOwnedProcessSpawner` in
//! `platform::windows`; the ownership/contract fakes below pin the shape.

#[cfg(test)]
use crate::contracts::adapter::EnvironmentAllowlist;
#[cfg(test)]
use crate::contracts::pin::AdapterVersion;
#[cfg(test)]
use crate::contracts::primitives::{
    AttemptId, CreationFiletime, DaemonGeneration, DispatchId, EvidenceId, Hash32, JobGeneration,
    RedactionVersion, Sha256Digest, UtcMillis, WindowsAbsolutePath,
};
#[cfg(test)]
use crate::contracts::process::{
    OwnedProcess, OwnedProcessSpawner, OwnedSpawnSpec, ProcessError, ProcessIdentity,
    ProofLimitation, RecoveryReason, RootExit, TerminationProof, TerminationProofEvidence,
    TerminationStatus, Win32Operation,
};

#[cfg(test)]
fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("test runtime")
}

#[cfg(test)]
fn spec_fixture() -> OwnedSpawnSpec {
    OwnedSpawnSpec {
        dispatch_id: DispatchId::new("dsp-b21-test").expect("fixture"),
        attempt_id: AttemptId::new("att-b21-test").expect("fixture"),
        daemon_generation: DaemonGeneration(1),
        job_generation: JobGeneration(1),
        executable: crate::contracts::process::ExecutableRef {
            path: WindowsAbsolutePath::new("C:\\Windows\\System32\\cmd.exe").expect("fixture"),
            digest: Sha256Digest {
                bytes: Hash32::ZERO,
            },
            version: Some(AdapterVersion::new("v0.0.0-test").expect("fixture")),
        },
        // `cmd /c powershell -NoProfile -Command "Start-Sleep -Seconds 2"`: a
        // short-lived, network-free, console-free command that still spawns a
        // child tree — `powershell.exe` runs as a child of `cmd.exe` and
        // joins the job for ~2 s, so the enumeration test observes the
        // expected two-member job set (root + child) instead of a single bare
        // process. (The original `ping -n 30` was network-dependent and slow;
        // `timeout /t` is a no-go — it needs a console and collides with the
        // GNU/coreutils `timeout` on dev and CI hosts.)
        arguments: vec![
            "/c".into(),
            "powershell".into(),
            "-NoProfile".into(),
            "-Command".into(),
            "Start-Sleep -Seconds 2".into(),
        ],
        working_directory: WindowsAbsolutePath::new("C:\\Windows\\System32").expect("fixture"),
        environment: EnvironmentAllowlist::empty(),
        stdio: crate::contracts::process::StdioPlan {
            stdin: crate::contracts::process::StdioMode::Null,
            stdout: crate::contracts::process::StdioMode::Null,
            stderr: crate::contracts::process::StdioMode::Null,
        },
    }
}

#[cfg(test)]
fn proof_fixture() -> TerminationProof {
    let id = ProcessIdentity {
        pid: 1234,
        creation_filetime: CreationFiletime(0x01D7F000_00000000),
    };
    TerminationProof {
        dispatch_id: DispatchId::new("dsp-b21-test").expect("fixture"),
        job_generation: JobGeneration(1),
        root: id,
        root_signalled: true,
        enumeration: crate::contracts::process::ProcessEnumeration {
            observed_at_ms: UtcMillis(0),
            identities: Vec::new(),
            active_processes: 0,
            completeness: crate::contracts::process::EnumerationCompleteness::Complete,
        },
        observer: crate::contracts::process::ObserverIdentity::Supervisor {
            generation: DaemonGeneration(1),
        },
        observed_at_ms: UtcMillis(0),
        limitations: Vec::new(),
    }
}

/// Fake spawner/process pair for pinning the `&self` / `&mut self` /
/// `close(Box<Self>)` ownership split and the XOR proof contract. Mirrors the
/// shape production will use.
#[cfg(test)]
struct FakeOwnedProcess {
    identity: ProcessIdentity,
    job_generation: JobGeneration,
    closed: bool,
}

#[cfg(test)]
impl FakeOwnedProcess {
    fn new() -> Self {
        Self {
            identity: ProcessIdentity {
                pid: 1234,
                creation_filetime: CreationFiletime(0x01D7F000_00000000),
            },
            job_generation: JobGeneration(1),
            closed: false,
        }
    }
}

#[cfg(test)]
struct FakeSpawner;

#[cfg(test)]
impl OwnedProcessSpawner for FakeSpawner {
    fn spawn(
        &self,
        _spec: OwnedSpawnSpec,
    ) -> crate::contracts::primitives::BoxFuture<'_, Result<Box<dyn OwnedProcess>, ProcessError>>
    {
        Box::pin(async { Ok(Box::new(FakeOwnedProcess::new()) as Box<dyn OwnedProcess>) })
    }
}

#[cfg(test)]
impl OwnedProcess for FakeOwnedProcess {
    fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    fn job_generation(&self) -> JobGeneration {
        self.job_generation
    }

    fn take_stdout(
        &mut self,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, ProcessError> {
        Ok(Box::new(tokio::io::empty()))
    }

    fn take_stderr(
        &mut self,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, ProcessError> {
        Ok(Box::new(tokio::io::empty()))
    }

    fn wait_root(
        &mut self,
    ) -> crate::contracts::primitives::BoxFuture<'_, Result<RootExit, ProcessError>> {
        Box::pin(async {
            Ok(RootExit {
                identity: self.identity,
                exit_code: Some(0),
                observed_at_ms: UtcMillis(0),
            })
        })
    }

    fn enumerate(
        &self,
    ) -> crate::contracts::primitives::BoxFuture<
        '_,
        Result<crate::contracts::process::ProcessEnumeration, ProcessError>,
    > {
        Box::pin(async {
            Ok(crate::contracts::process::ProcessEnumeration {
                observed_at_ms: UtcMillis(0),
                identities: Vec::new(),
                active_processes: 0,
                completeness: crate::contracts::process::EnumerationCompleteness::Complete,
            })
        })
    }

    fn terminate_owned(
        &mut self,
        _deadline: std::time::Duration,
    ) -> crate::contracts::primitives::BoxFuture<'_, Result<TerminationProof, ProcessError>> {
        Box::pin(async { Ok(proof_fixture()) })
    }

    fn close(self: Box<Self>) -> Result<(), ProcessError> {
        if self.closed {
            return Err(ProcessError::Closed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod fake_owned_process_contract {
    use super::*;
    use crate::contracts::process::ProofUnavailableReason;

    #[test]
    fn spawner_returns_owned_process() {
        let spawner = FakeSpawner;
        let fut = spawner.spawn(spec_fixture());
        let proc = test_runtime().block_on(fut).unwrap();
        assert_eq!(proc.identity().pid, 1234);
    }

    #[test]
    fn identity_returns_pid_plus_creation_filetime() {
        let proc = FakeOwnedProcess::new();
        assert_eq!(proc.identity().pid, 1234);
        assert_eq!(
            proc.identity().creation_filetime,
            CreationFiletime(0x01D7F000_00000000)
        );
        assert_eq!(proc.job_generation(), JobGeneration(1));
    }

    #[test]
    fn terminate_is_mut_self_and_returns_proof() {
        let mut proc = FakeOwnedProcess::new();
        let proof = test_runtime()
            .block_on(proc.terminate_owned(std::time::Duration::from_secs(0)))
            .unwrap();
        assert!(proof.is_complete());
    }

    #[test]
    fn wait_root_is_mut_self_returns_exit() {
        let mut proc = FakeOwnedProcess::new();
        let exit = test_runtime().block_on(proc.wait_root()).unwrap();
        assert_eq!(exit.identity.pid, 1234);
        assert_eq!(exit.exit_code, Some(0));
    }

    #[test]
    fn close_consumes_box_self_and_rejects_second_close() {
        // `close` takes `self: Box<Self>`, so a process can be closed at most
        // once on the move; the second attempt is modelled by a box whose
        // flag is already set and must report `Closed`.
        let fresh = Box::new(FakeOwnedProcess::new());
        assert!(fresh.close().is_ok());

        let mut doubled = Box::new(FakeOwnedProcess::new());
        doubled.closed = true;
        assert!(matches!(doubled.close(), Err(ProcessError::Closed)));
    }

    #[test]
    fn termination_proof_is_complete_matrix() {
        let complete = proof_fixture();
        assert!(complete.is_complete());
        assert_eq!(
            TerminationStatus::from_proof(&complete),
            TerminationStatus::ConfirmedComplete
        );

        // P1-7: a blocking limitation prevents `ConfirmedComplete` even with
        // an empty enumeration.
        let blocked = TerminationProof {
            limitations: vec![ProofLimitation::ProcessAccountingNotReported],
            ..complete.clone()
        };
        assert!(!blocked.is_complete());
        assert_eq!(
            TerminationStatus::from_proof(&blocked),
            TerminationStatus::NotYetComplete {
                root_signalled: true,
                active_processes: 0
            }
        );

        let not_yet = TerminationProof {
            enumeration: crate::contracts::process::ProcessEnumeration {
                active_processes: 2,
                ..complete.enumeration
            },
            ..complete
        };
        assert_eq!(
            TerminationStatus::from_proof(&not_yet),
            TerminationStatus::NotYetComplete {
                root_signalled: true,
                active_processes: 2
            }
        );
    }

    #[test]
    fn termination_proof_evidence_xor() {
        let proof = proof_fixture();
        let dispatch_id = proof.dispatch_id.clone();

        let evidence_proof = TerminationProofEvidence {
            evidence_id: EvidenceId::new("ev-b21-proof").expect("fixture"),
            dispatch_id: dispatch_id.clone(),
            attempt_id: AttemptId::new("att-b21-test").expect("fixture"),
            proof: Some(proof.clone()),
            unavailable: None,
            limitations: Vec::new(),
            redaction_version: RedactionVersion::V1,
        };
        evidence_proof.validate().unwrap();
        assert!(evidence_proof.is_complete());

        let evidence_unavailable = TerminationProofEvidence {
            dispatch_id: dispatch_id.clone(),
            proof: None,
            unavailable: Some(ProofUnavailableReason::PostRestart),
            ..TerminationProofEvidence {
                evidence_id: EvidenceId::new("ev-b21-unavail").expect("fixture"),
                dispatch_id: dispatch_id.clone(),
                attempt_id: AttemptId::new("att-b21-test").expect("fixture"),
                proof: None,
                unavailable: None,
                limitations: Vec::new(),
                redaction_version: RedactionVersion::V1,
            }
        };
        evidence_unavailable.validate().unwrap();
        assert!(!evidence_unavailable.is_complete());

        // XOR violation: both `proof` and `unavailable` set is rejected.
        let bad = TerminationProofEvidence {
            unavailable: Some(ProofUnavailableReason::PostRestart),
            proof: Some(proof_fixture()),
            ..evidence_proof
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn recovery_reason_roundtrip() {
        let reason = RecoveryReason::TerminationUnproven;
        let json = serde_json::to_string(&reason).unwrap();
        let back: RecoveryReason = serde_json::from_str(&json).unwrap();
        assert_eq!(reason, back);
    }

    #[test]
    fn spawner_phase_b_real_implementation_spawns_process() {
        // B2.1 GREEN: the real WindowsOwnedProcessSpawner returns an OwnedProcess
        // that can be used to query identity, wait, enumerate, and terminate.
        let spawner = crate::platform::windows::WindowsOwnedProcessSpawner;
        let fut = spawner.spawn(spec_fixture());
        let mut proc = test_runtime()
            .block_on(fut)
            .expect("real spawner must spawn a process");

        // Verify identity is populated with PID and creation filetime
        let id = *proc.identity();
        assert_ne!(id.pid, 0, "PID must be non-zero");
        assert_ne!(
            id.creation_filetime.0, 0,
            "creation filetime must be non-zero"
        );

        // Job membership registers asynchronously after spawn, and the fixture
        // `cmd /c powershell ... Start-Sleep 2` launches a child: `cmd.exe`
        // (the root) and its `powershell` child BOTH join the job, so the
        // expected member set has TWO active processes, not one. Poll
        // `enumerate` on a bounded budget until that 2-member set is actually
        // observed, then assert against it. The child is network-free,
        // console-free, and self-limiting to ~2 s, leaving ample headroom
        // inside the 10 s cap.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut enum_result = None;
        while std::time::Instant::now() < deadline {
            let observed = test_runtime()
                .block_on(proc.enumerate())
                .expect("enumerate must succeed");
            let root_present = observed.identities.iter().any(|i| i.pid == id.pid);
            if root_present && observed.active_processes >= 2 {
                enum_result = Some(observed);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let enum_result = enum_result.expect(
            "the expected 2-member job set (root + child) must be observed within the bounded wait",
        );
        // The root cmd.exe and its `powershell` child are both job members,
        // so the member set we actually expect is two active processes — 1 was
        // wrong.
        assert_eq!(
            enum_result.active_processes, 2,
            "job must report the expected two active processes (root + child)"
        );

        // wait_root must return RootExit with the identity and exit code
        let exit = test_runtime()
            .block_on(proc.wait_root())
            .expect("wait_root must succeed");
        assert_eq!(exit.identity.pid, id.pid);
        assert!(exit.exit_code.is_some(), "exit code must be present");

        // close must consume the box without error
        proc.close().expect("close must succeed");
    }

    #[test]
    fn win32_error_variants_carry_operation_and_code() {
        let e1 = ProcessError::Win32 {
            operation: Win32Operation::CreateJob,
            code: 5,
        };
        let e2 = ProcessError::KillOnCloseNotSet;
        // `ProcessError` has no `PartialEq`; distinguish by variant shape.
        assert!(matches!(
            e1,
            ProcessError::Win32 {
                operation: Win32Operation::CreateJob,
                code: 5,
            }
        ));
        assert!(matches!(e2, ProcessError::KillOnCloseNotSet));
    }
}
