//! Unit tests for `os::linux` errno, fd invariants, page alignment, `/proc` parsing, and entropy.

use std::path::PathBuf;

use super::errno::{
    LinuxError, EACCES, EADDRINUSE, EAGAIN, EBUSY, EEXIST, EINTR, EINVAL, ENOENT, ENOMEM, ENOSYS,
    EOPNOTSUPP, EPERM,
};
use super::fd::OwnedFd;
use super::memory::{page_align_range, page_size, DEFAULT_PAGE_SIZE};
use super::proc::{parse_proc_status, read_pid_exe_path, validate_exe_link_target, ProcMemoryStats};

#[test]
fn test_linux_error_constants_and_conversions() {
    assert_eq!((EPERM, ENOENT, EINTR, EAGAIN), (1, 2, 4, 11));
    assert_eq!((ENOMEM, EACCES, EBUSY, EEXIST), (12, 13, 16, 17));
    assert_eq!((EINVAL, ENOSYS, EOPNOTSUPP, EADDRINUSE), (22, 38, 95, 98));

    let err = LinuxError(EINTR);
    assert!(err.is_eintr() && !err.is_eagain() && !err.is_ok());
    assert!(LinuxError::SUCCESS.is_ok());
    assert!(format!("{}", err).contains("EINTR"));

    let io_err: std::io::Error = err.into();
    assert_eq!(io_err.raw_os_error(), Some(EINTR));
    assert_eq!(LinuxError::from(io_err), err);
}

#[test]
fn test_page_align_range_cases() {
    assert_eq!(page_align_range(0x1000, 64, 4096), (0x1000, 4096));
    assert_eq!(page_align_range(0x1000, 4096, 4096), (0x1000, 4096));
    assert_eq!(page_align_range(0x1ff0, 32, 4096), (0x1000, 8192));
    assert_eq!(page_align_range(0x1234, 0, 4096), (0x1234, 0));
    assert_eq!(page_align_range(0x1001, 1, 0), (0x1000, DEFAULT_PAGE_SIZE));
    assert_eq!(page_align_range(0x4005, 10, 16384), (0x4000, 16384));

    let (start, len) = page_align_range(usize::MAX - 8, 64, 4096);
    assert!(start <= usize::MAX - 8 && len >= 8);
    assert!(page_size() >= DEFAULT_PAGE_SIZE);
}

#[test]
fn test_parse_proc_status_realistic_fixture() {
    let fixture = concat!(
        "Name:\thpwd\nUmask:\t0027\nState:\tS (sleeping)\nPid:\t4242\n",
        "VmPeak:\t   24576 kB\nVmSize:\t   18432 kB\nVmLck:\t      64 kB\n",
        "VmPin:\t       0 kB\nVmHWM:\t    4096 kB\nVmRSS:\t    3120 kB\n",
        "Threads:\t6\nSigQ:\t0/62891\n",
    );
    let stats = parse_proc_status(fixture);
    assert_eq!(
        stats,
        ProcMemoryStats { vm_rss_kib: 3120, vm_size_kib: 18432, vm_lock_kib: 64, threads: 6 }
    );
    assert_eq!(stats.vm_rss_bytes(), 3120 * 1024);
    assert_eq!(stats.vm_size_bytes(), 18432 * 1024);
    assert_eq!(stats.vm_lock_bytes(), 64 * 1024);
    assert_eq!(parse_proc_status("Name:\tkworker\nBadLine\n"), ProcMemoryStats::default());
}

#[test]
fn test_validate_exe_link_target_and_pid_zero() {
    let ok = validate_exe_link_target(PathBuf::from("/usr/local/bin/hpwd")).unwrap();
    assert_eq!(ok, PathBuf::from("/usr/local/bin/hpwd"));
    assert_eq!(
        validate_exe_link_target(PathBuf::from("/usr/local/bin/hpwd (deleted)")),
        Err(LinuxError(ENOENT))
    );
    assert_eq!(
        validate_exe_link_target(PathBuf::from("/memfd:payload (deleted)")),
        Err(LinuxError(ENOENT))
    );
    assert_eq!(validate_exe_link_target(PathBuf::new()), Err(LinuxError(ENOENT)));
    assert_eq!(read_pid_exe_path(0), Err(LinuxError(EINVAL)));
}

#[test]
fn test_owned_fd_invariants() {
    assert_eq!(unsafe { OwnedFd::from_raw(-1) }.unwrap_err(), LinuxError(EINVAL));
    assert!(!unsafe { OwnedFd::from_raw_or_last_err(-1) }.unwrap_err().is_ok());

    #[cfg(not(target_os = "linux"))]
    {
        let fd = unsafe { OwnedFd::from_raw(42) }.expect("valid fd number");
        assert_eq!(fd.raw(), 42);
        assert_eq!(fd.try_clone().unwrap_err(), LinuxError(ENOSYS));
        assert_eq!(fd.set_nonblocking(true), Err(LinuxError(ENOSYS)));
        let mut buf = [0u8; 8];
        assert_eq!(fd.read(&mut buf), Err(LinuxError(ENOSYS)));
        assert_eq!(fd.write(&buf), Err(LinuxError(ENOSYS)));
        assert_eq!(fd.into_raw(), 42);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_live_entropy_fd_memory_and_proc() {
    use std::fs::OpenOptions;
    use std::os::fd::IntoRawFd;

    use super::entropy::{fill_random, random_array};
    use super::memory::{lock_secret_pages, trim_linux_memory, unlock_secret_pages};
    use super::proc::{current_pid, read_self_memory_stats};

    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    fill_random(&mut a).expect("getrandom fill a");
    fill_random(&mut b).expect("getrandom fill b");
    assert_ne!(a, [0u8; 64]);
    assert_ne!(a, b);
    assert_ne!(random_array::<32>().expect("random_array"), [0u8; 32]);

    let devnull = OpenOptions::new().write(true).open("/dev/null").expect("open /dev/null");
    let fd = unsafe { OwnedFd::from_raw(devnull.into_raw_fd()) }.expect("OwnedFd");
    let dup = fd.try_clone().expect("F_DUPFD_CLOEXEC");
    dup.set_nonblocking(true).expect("set_nonblocking");
    assert_eq!(dup.write(b"ping").expect("write /dev/null"), 4);

    let mut page_buf = vec![0xA5u8; 64];
    if lock_secret_pages(page_buf.as_mut_ptr(), page_buf.len()).is_ok() {
        unlock_secret_pages(page_buf.as_mut_ptr(), page_buf.len()).expect("munlock");
    }
    trim_linux_memory().expect("trim_linux_memory");

    let stats = read_self_memory_stats().expect("read /proc/self/status");
    assert!(stats.vm_rss_kib > 0 && stats.threads >= 1);
    let exe = read_pid_exe_path(current_pid()).expect("read /proc/self/exe");
    assert!(!exe.as_os_str().is_empty());
}
