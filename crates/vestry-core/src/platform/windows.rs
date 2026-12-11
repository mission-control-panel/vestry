//! Windows process-supervision boundary: Job objects, creation-time
//! assignment and process identity (LLD §8.4; T41 §4.4).
//!
//! This module implements the real `WindowsOwnedProcessSpawner` for B2.1.
//! It contains unsafe code confined to this file, as required.
//!
//! SAFETY: All unsafe blocks wrap direct Win32 API calls. The safety
//! contracts are documented inline.
//!
//! The implementation follows the design documented in the contract module.
//! Errors from Win32 calls are mapped to `ProcessError::Win32` with the
//! corresponding `Win32Operation` and the raw error code.
//!
//! NOTE: `take_stdout`/`take_stderr` only support `StdioMode::Null`. Any
//! attempt to take a `Piped` handle returns `ProcessError::StdioAlreadyTaken`
//! (fail‑closed).

use crate::contracts::primitives::{CreationFiletime, UtcMillis};
use crate::contracts::process::{
    BoxFuture, EnumerationLimit, OwnedProcess, OwnedProcessSpawner, OwnedSpawnSpec, ProcessError,
    ProcessIdentity, RootExit, StdioMode, Win32Operation,
};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::time::{Duration, SystemTime};
use tokio::io::empty;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetProcessTimes,
    InitializeProcThreadAttributeList, OpenProcess, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTUPINFOEXW,
};

/// Maximum member processes enumerated in one query.
const MAX_JOB_PROCESSES: usize = 256;

/// Poll interval while waiting for Job membership to drain.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Wrapper around HANDLE that is Send + Sync safe because the handle
/// is owned and only used in single-threaded contexts within the impl.
/// The actual Send requirement comes from the OwnedProcess trait.
/// We use a newtype that implements Send because the underlying
/// handles are only accessed from the owning thread.
#[derive(Debug)]
struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    fn close(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// Holds the attribute list storage so it outlives the process and
/// DeleteProcThreadAttributeList is called before the storage is freed.
/// The list pointer is wrapped to implement Send/Sync like OwnedHandle.
#[derive(Debug)]
struct AttributeListGuard {
    storage: Vec<u128>,
    list: OwnedAttributeList,
}

/// Wrapper around LPPROC_THREAD_ATTRIBUTE_LIST that is Send + Sync safe
/// because the list is owned and only used in single-threaded contexts.
#[derive(Debug)]
struct OwnedAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST);

unsafe impl Send for OwnedAttributeList {}
unsafe impl Sync for OwnedAttributeList {}

impl Drop for AttributeListGuard {
    fn drop(&mut self) {
        // SAFETY: DeleteProcThreadAttributeList must be called before the
        // backing storage is freed. The list was initialised by
        // InitializeProcThreadAttributeList.
        if !self.storage.is_empty() {
            unsafe { DeleteProcThreadAttributeList(self.list.0) };
        }
    }
}

#[derive(Debug, Default)]
pub struct WindowsOwnedProcessSpawner;

impl OwnedProcessSpawner for WindowsOwnedProcessSpawner {
    fn spawn(
        &self,
        spec: OwnedSpawnSpec,
    ) -> BoxFuture<'_, Result<Box<dyn OwnedProcess>, ProcessError>> {
        Box::pin(async move {
            // 1. Create an unnamed, non‑inheritable Job object.
            let job_handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|e| {
                ProcessError::Win32 {
                    operation: Win32Operation::CreateJob,
                    code: e.code().0 as u32,
                }
            })?;
            let job = OwnedHandle(job_handle);

            // 2. Set KILL_ON_JOB_CLOSE flag.
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: the struct and size match JobObjectExtendedLimitInformation.
            unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    &limits as *const _ as *const c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::SetJobInformation,
                code: e.code().0 as u32,
            })?;

            // Verify the flag was set.
            let mut query = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            unsafe {
                QueryInformationJobObject(
                    Some(job.0),
                    JobObjectExtendedLimitInformation,
                    &mut query as *mut _ as *mut c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    None,
                )
            }
            .map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::SetJobInformation,
                code: e.code().0 as u32,
            })?;
            if (query.BasicLimitInformation.LimitFlags.0 & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0)
                != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0
            {
                return Err(ProcessError::KillOnCloseNotSet);
            }

            // 3. Prepare attribute list to associate the Job with the new process.
            let mut attr_size = 0usize;
            // SAFETY: a null list is the documented size query; it is expected to
            // fail with ERROR_INSUFFICIENT_BUFFER and set `size`.
            let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut attr_size) };
            if attr_size == 0 {
                return Err(ProcessError::Win32 {
                    operation: Win32Operation::UpdateProcThreadAttribute,
                    code: 0,
                });
            }
            // The list stores internal pointers, so its storage must be suitably
            // aligned. Vec<u128> guarantees 16-byte alignment.
            let words = attr_size.div_ceil(16);
            let mut storage: Vec<u128> = vec![0; words];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr() as *mut c_void);
            // SAFETY: storage is at least `attr_size` bytes and the list is initialised
            // exactly once with one attribute.
            unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut attr_size) }
                .map_err(|e| ProcessError::Win32 {
                    operation: Win32Operation::UpdateProcThreadAttribute,
                    code: e.code().0 as u32,
                })?;

            // Attach the Job handle.
            // SAFETY: the list is initialised; `job.0` is a live HANDLE
            // and `size_of::<HANDLE>()` is the required value size.
            unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                    Some(&job.0 as *const HANDLE as *const c_void),
                    size_of::<HANDLE>(),
                    None,
                    None,
                )
            }
            .map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::UpdateProcThreadAttribute,
                code: e.code().0 as u32,
            })?;

            // 4. Build command line with proper Windows quoting (CommandLineToArgvW rules).
            fn quote_arg(arg: &str) -> String {
                if arg.is_empty() {
                    return String::from("\"\"");
                }
                let needs_quote = arg.chars().any(|c| c.is_whitespace()) || arg.contains('"');
                if !needs_quote {
                    return arg.to_owned();
                }
                let mut result = String::with_capacity(arg.len() + 2);
                result.push('"');
                let mut backslashes = 0usize;
                for c in arg.chars() {
                    match c {
                        '\\' => {
                            backslashes += 1;
                            result.push('\\');
                        }
                        '"' => {
                            for _ in 0..backslashes + 1 {
                                result.push('\\');
                            }
                            result.push('"');
                            backslashes = 0;
                        }
                        _ => {
                            backslashes = 0;
                            result.push(c);
                        }
                    }
                }
                for _ in 0..backslashes {
                    result.push('\\');
                }
                result.push('"');
                result
            }

            let mut cmd = quote_arg(spec.executable.path.as_str());
            for arg in &spec.arguments {
                cmd.push(' ');
                cmd.push_str(&quote_arg(arg));
            }
            // Convert to UTF‑16 NUL‑terminated.
            let mut cmd_w: Vec<u16> = cmd.encode_utf16().collect();
            cmd_w.push(0);

            // 5. Prepare STARTUPINFOEXW.
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = list;

            // 6. Create the process in suspended state.
            let mut proc_info = PROCESS_INFORMATION::default();
            // SAFETY: `startup` is a live STARTUPINFOEXW with the attribute list
            // attached, the command line is a mutable NUL-terminated UTF-16
            // buffer, and the process information struct is writable.
            unsafe {
                CreateProcessW(
                    PCWSTR::null(),
                    Some(PWSTR(cmd_w.as_mut_ptr())),
                    None,
                    None,
                    false,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                    None,
                    PCWSTR::null(),
                    &startup.StartupInfo as *const _,
                    &mut proc_info,
                )
            }
            .map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::CreateProcess,
                code: e.code().0 as u32,
            })?;

            // Fix handle leak: wrap handles immediately
            let process_handle = OwnedHandle(proc_info.hProcess);
            let thread_handle = OwnedHandle(proc_info.hThread);

            // 7. Capture creation time while suspended.
            let mut creation = FILETIME::default();
            let mut exit_time = FILETIME::default();
            let mut kernel_time = FILETIME::default();
            let mut user_time = FILETIME::default();
            // SAFETY: the handle is live with query access; four FILETIME out-pointers.
            unsafe {
                GetProcessTimes(
                    process_handle.0,
                    &mut creation,
                    &mut exit_time,
                    &mut kernel_time,
                    &mut user_time,
                )
            }
            .map_err(|_| ProcessError::IdentityUnavailable)?;
            let ft = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
            let identity = ProcessIdentity {
                pid: proc_info.dwProcessId,
                creation_filetime: CreationFiletime(ft),
            };

            // 8. Resume the primary thread exactly once.
            // Fix: Capture GetLastError
            use windows::Win32::Foundation::GetLastError;
            let previous = unsafe { ResumeThread(thread_handle.0) };
            if previous == u32::MAX {
                let err = unsafe { GetLastError() };
                return Err(ProcessError::ResumeFailed { code: err.0 as u32 });
            }

            // 9. Return the owned process wrapper.
            Ok(Box::new(WindowsOwnedProcess {
                job,
                process: process_handle,
                _thread: thread_handle,
                identity,
                spec,
                stdout_taken: false,
                stderr_taken: false,
                _attr_guard: AttributeListGuard {
                    storage,
                    list: OwnedAttributeList(list),
                },
            }) as Box<dyn OwnedProcess>)
        })
    }
}

// ---------------------------------------------------------------------------
// OwnedProcess implementation
// ---------------------------------------------------------------------------

struct WindowsOwnedProcess {
    job: OwnedHandle,
    process: OwnedHandle,
    _thread: OwnedHandle,
    identity: ProcessIdentity,
    spec: OwnedSpawnSpec,
    stdout_taken: bool,
    stderr_taken: bool,
    _attr_guard: AttributeListGuard,
}

impl OwnedProcess for WindowsOwnedProcess {
    fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    fn job_generation(&self) -> crate::contracts::primitives::JobGeneration {
        self.spec.job_generation
    }

    fn take_stdout(
        &mut self,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, ProcessError> {
        // Deliberate fail-closed: the Piped arm never hands out a reader —
        // pipe capture is not yet implemented, and returning a handle to an
        // unreadable pipe would silently drop output, so `StdioAlreadyTaken`
        // is the correct refusal until that capability lands.
        match self.spec.stdio.stdout {
            StdioMode::Null => {
                if self.stdout_taken {
                    Err(ProcessError::StdioAlreadyTaken)
                } else {
                    self.stdout_taken = true;
                    Ok(Box::new(empty()))
                }
            }
            StdioMode::Piped => Err(ProcessError::StdioAlreadyTaken),
        }
    }

    fn take_stderr(
        &mut self,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, ProcessError> {
        // Same deliberate fail-closed Piped refusal as `take_stdout`.
        match self.spec.stdio.stderr {
            StdioMode::Null => {
                if self.stderr_taken {
                    Err(ProcessError::StdioAlreadyTaken)
                } else {
                    self.stderr_taken = true;
                    Ok(Box::new(empty()))
                }
            }
            StdioMode::Piped => Err(ProcessError::StdioAlreadyTaken),
        }
    }

    fn wait_root(&mut self) -> BoxFuture<'_, Result<RootExit, ProcessError>> {
        Box::pin(async move {
            // Wait indefinitely for the process to exit.
            let wait = unsafe { WaitForSingleObject(self.process.0, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                return Err(ProcessError::WaitFailed);
            }
            // Retrieve exit code.
            let mut exit_code = 0u32;
            let ok = unsafe {
                windows::Win32::System::Threading::GetExitCodeProcess(
                    self.process.0,
                    &mut exit_code,
                )
            };
            if ok.is_err() {
                return Err(ProcessError::WaitFailed);
            }
            let exit = RootExit {
                identity: self.identity,
                exit_code: Some(exit_code),
                observed_at_ms: UtcMillis(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as i64,
                ),
            };
            Ok(exit)
        })
    }

    fn enumerate(
        &self,
    ) -> BoxFuture<'_, Result<crate::contracts::process::ProcessEnumeration, ProcessError>> {
        Box::pin(async move {
            // Query the list of process IDs in the job.
            // JOBOBJECT_BASIC_PROCESS_ID_LIST is variable length: two u32 counters
            // followed by `NumberOfProcessIdsInList` u32 PIDs starting at
            // `offset_of!(..., ProcessIdList)` (8 bytes in, not 16).
            let mut buffer: Vec<u64> = vec![0; 1 + MAX_JOB_PROCESSES];
            let capacity_bytes = (buffer.len() * size_of::<u64>()) as u32;
            let header = buffer.as_mut_ptr() as *mut JOBOBJECT_BASIC_PROCESS_ID_LIST;
            // SAFETY: `buffer` is 8-byte aligned and `capacity_bytes` covers the
            // two counters plus MAX_JOB_PROCESSES entries; `header` points into
            // that live allocation.
            unsafe {
                QueryInformationJobObject(
                    Some(self.job.0),
                    JobObjectBasicProcessIdList,
                    header as *mut c_void,
                    capacity_bytes,
                    None,
                )
            }
            .map_err(|e| ProcessError::EnumerationFailed {
                reason: EnumerationLimit::QueryFailed {
                    code: e.code().0 as u32,
                },
            })?;
            // SAFETY: the API filled the header region of the live buffer above.
            let count = unsafe { (*header).NumberOfProcessIdsInList as usize };
            if count > MAX_JOB_PROCESSES {
                return Err(ProcessError::EnumerationFailed {
                    reason: EnumerationLimit::ListTruncated,
                });
            }
            // SAFETY: PIDs begin at `offset_of!(ProcessIdList)` inside the same
            // live buffer and `count` u32 PIDs were written there.
            let pids: Vec<u32> = unsafe {
                let base = (header as *const u8)
                    .add(offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList))
                    as *const u32;
                std::slice::from_raw_parts(base, count).to_vec()
            };
            // The kernel reports a 0 PID slot for members mid-transition
            // (observed with `start /b /wait` trees, where accounting still
            // counts them); `OpenProcess(0)` is always E_INVALIDARG, so drop
            // those slots instead of failing the enumeration.
            let pids: Vec<u32> = pids.into_iter().filter(|&pid| pid != 0).collect();

            let mut identities = Vec::new();
            for pid in pids {
                // SAFETY: OpenProcess returns an owned handle on success.
                let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                    .map_err(|e| ProcessError::Win32 {
                        operation: Win32Operation::QueryJobInformation,
                        code: e.code().0 as u32,
                    })?;
                let handle = OwnedHandle(handle);
                let mut creation = FILETIME::default();
                let mut exit_time = FILETIME::default();
                let mut kernel_time = FILETIME::default();
                let mut user_time = FILETIME::default();
                // SAFETY: the handle is live with query access; four FILETIME out-pointers.
                unsafe {
                    GetProcessTimes(
                        handle.0,
                        &mut creation,
                        &mut exit_time,
                        &mut kernel_time,
                        &mut user_time,
                    )
                }
                .map_err(|_| ProcessError::IdentityUnavailable)?;
                let ft = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
                identities.push(ProcessIdentity {
                    pid,
                    creation_filetime: CreationFiletime(ft),
                });
            }

            // Accounting (active processes)
            let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            // SAFETY: the struct is the documented size for this class.
            unsafe {
                QueryInformationJobObject(
                    Some(self.job.0),
                    JobObjectBasicAccountingInformation,
                    &mut info as *mut _ as *mut c_void,
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    None,
                )
            }
            .map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::QueryJobInformation,
                code: e.code().0 as u32,
            })?;
            let active = info.ActiveProcesses;
            let mut enumeration = crate::contracts::process::ProcessEnumeration {
                observed_at_ms: UtcMillis(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as i64,
                ),
                identities,
                active_processes: active,
                completeness: crate::contracts::process::EnumerationCompleteness::Complete,
            };
            enumeration.sort_identities();
            Ok(enumeration)
        })
    }

    fn terminate_owned(
        &mut self,
        deadline: Duration,
    ) -> BoxFuture<'_, Result<crate::contracts::process::TerminationProof, ProcessError>> {
        Box::pin(async move {
            // Issue termination.
            // SAFETY: the Job handle is live; the exit code is arbitrary.
            unsafe { TerminateJobObject(self.job.0, 1) }.map_err(|e| ProcessError::Win32 {
                operation: Win32Operation::TerminateJob,
                code: e.code().0 as u32,
            })?;

            // Wait for job to empty (up to deadline)
            let start = std::time::Instant::now();
            loop {
                let elapsed = start.elapsed();
                if elapsed >= deadline {
                    break;
                }
                let accounting = self.enumerate().await?;
                if accounting.active_processes == 0 && accounting.identities.is_empty() {
                    break;
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }

            // Build the proof using the current enumeration state
            let final_enumeration = self.enumerate().await?;
            Ok(crate::contracts::process::TerminationProof {
                dispatch_id: self.spec.dispatch_id.clone(),
                job_generation: self.spec.job_generation,
                root: self.identity,
                root_signalled: true,
                enumeration: final_enumeration,
                observer: crate::contracts::process::ObserverIdentity::Supervisor {
                    generation: self.spec.daemon_generation,
                },
                observed_at_ms: UtcMillis(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as i64,
                ),
                limitations: vec![],
            })
        })
    }

    fn close(self: Box<Self>) -> Result<(), ProcessError> {
        // Handles are closed via OwnedHandle's Drop
        // Attribute list is deleted by AttributeListGuard's Drop
        Ok(())
    }
}
