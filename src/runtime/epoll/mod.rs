//! O(1) edge-triggered Linux `epoll` + `eventfd` + `timerfd` native async reactor.

pub mod abi;
pub mod loop_run;
pub mod reactor;
pub(crate) mod sys;
pub mod wakeup;

#[cfg(test)]
mod tests;

pub use abi::{
    timespec_from_ms, EpollEvent, EpollInterest, ITimerSpec, RawEpollEvent, TimeSpec,
    CLOCK_MONOTONIC, EFD_CLOEXEC, EFD_NONBLOCK, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN,
    EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD, TFD_CLOEXEC, TFD_NONBLOCK,
};
pub use loop_run::LinuxEventLoop;
pub use reactor::EpollReactor;
pub use wakeup::{EventFdWakeup, TimerFd, WakeupHandle, TIMER_TOKEN, WAKEUP_TOKEN};
