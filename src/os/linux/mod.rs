//! Zero-dependency Linux kernel syscalls, CSPRNG (`getrandom`), RAM locking, and `/proc` parsing.

pub mod entropy;
pub mod errno;
pub mod fd;
pub mod memory;
pub mod memory_mmap;
pub mod proc;

#[cfg(test)]
mod tests;

pub use entropy::{fill_random, random_array};
pub use errno::{last_errno, LinuxError};
pub use fd::OwnedFd;
pub use memory::{
    disable_core_dumps, lock_secret_pages, page_align_range, page_size,
    set_linux_below_normal_priority, set_linux_normal_priority, trim_linux_memory,
    unlock_secret_pages,
};
pub use memory_mmap::{alloc_secret_region, free_secret_region};
pub use proc::{
    current_gid, current_pid, current_uid, is_root, parse_proc_status, read_pid_exe_path,
    read_self_memory_stats, validate_exe_link_target, ProcMemoryStats,
};
