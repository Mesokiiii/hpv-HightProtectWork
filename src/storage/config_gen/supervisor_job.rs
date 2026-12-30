//! Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) guard for supervised child cores.

#[cfg(not(windows))]
use std::process::Child;

#[cfg(windows)]
mod imp {
    use core::mem;
    use core::ptr;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use crate::os::win32::ffi::kernel32::OwnedHandle;
    use crate::os::win32::ffi::types::{BOOL, DWORD, HANDLE, LPCWSTR, LPVOID};

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobBasicLimitInfo {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: DWORD,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: DWORD,
        affinity: usize,
        priority_class: DWORD,
        scheduling_class: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobExtendedLimitInfo {
        basic_limit_information: JobBasicLimitInfo,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(mem::size_of::<JobExtendedLimitInfo>() == 144);
    #[cfg(target_pointer_width = "32")]
    const _: () = assert!(mem::size_of::<JobExtendedLimitInfo>() == 112);

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lpJobAttributes: LPVOID, lpName: LPCWSTR) -> HANDLE;
        fn SetInformationJobObject(
            hJob: HANDLE,
            JobObjectInformationClass: i32,
            lpJobObjectInformation: LPVOID,
            cbJobObjectInformationLength: DWORD,
        ) -> BOOL;
        fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) -> BOOL;
    }

    pub(in crate::storage::config_gen) struct KillOnCloseJob(OwnedHandle);

    impl KillOnCloseJob {
        pub(in crate::storage::config_gen) fn attach(child: &Child) -> Option<Self> {
            // SAFETY: Creates an anonymous job object with default security attributes.
            let job = unsafe { OwnedHandle::from_raw(CreateJobObjectW(ptr::null_mut(), ptr::null()))? };
            let mut info: JobExtendedLimitInfo = unsafe { mem::zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `job` is a valid job handle; `info` matches `JobObjectExtendedLimitInformation`.
            let configured = unsafe {
                SetInformationJobObject(
                    job.as_raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut JobExtendedLimitInfo).cast(),
                    mem::size_of::<JobExtendedLimitInfo>() as DWORD,
                )
            };
            if configured == 0 {
                return None;
            }
            // SAFETY: `child.as_raw_handle()` is a valid process handle owned by `child`.
            let assigned = unsafe { AssignProcessToJobObject(job.as_raw(), child.as_raw_handle().cast()) };
            (assigned != 0).then_some(Self(job))
        }
    }
}

#[cfg(windows)]
pub(super) use imp::KillOnCloseJob;

#[cfg(not(windows))]
pub(super) struct KillOnCloseJob;

#[cfg(not(windows))]
impl KillOnCloseJob {
    #[inline]
    pub(super) fn attach(_child: &Child) -> Option<Self> { None }
}
