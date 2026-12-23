//! Shared listener `accept()` error classification and capped exponential backoff.
//!
//! Used by every network and Unix domain socket accept loop across the workspace
//! so transient resource or peer errors (`EMFILE`, `ENFILE`, `ECONNABORTED`, etc.)
//! never terminate a listener or spin at 100% CPU, while fatal listener errors
//! (`EBADF`, `EINVAL`, `ENOTSOCK`, `EOPNOTSUPP`, etc.) propagate immediately to
//! trigger a full server shutdown.

use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Initial backoff delay after a transient `accept()` error.
pub const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(10);

/// Backoff multiplier applied on consecutive transient `accept()` errors.
pub const ACCEPT_BACKOFF_MULTIPLIER: u32 = 5;

/// Maximum backoff delay cap after repeated transient `accept()` errors.
pub const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(200);

const INTERRUPTIBLE_SLEEP_SLICE: Duration = Duration::from_millis(10);

/// Classification of an `io::Error` returned by a listener `accept()` (or `poll()`) call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorClass {
    /// Transient / recoverable error (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`,
    /// `ECONNABORTED`, `ECONNRESET`, `EAGAIN`/`WouldBlock`, `EINTR`, `ETIMEDOUT`).
    /// Log a warning, apply capped exponential backoff, and continue accepting.
    Transient,
    /// Fatal listener error (`EBADF`, `EINVAL`, `ENOTSOCK`, `EOPNOTSUPP`, etc.).
    /// Log an error and trigger a full server/process shutdown.
    Fatal,
}

/// Classifies an `io::Error` returned by `accept()` as transient or fatal.
#[must_use]
pub fn classify_accept_error(err: &io::Error) -> AcceptErrorClass {
    if matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
            | ErrorKind::OutOfMemory
    ) {
        return AcceptErrorClass::Transient;
    }

    if let Some(code) = err.raw_os_error() {
        if is_transient_os_errno(code) {
            return AcceptErrorClass::Transient;
        }
    }

    AcceptErrorClass::Fatal
}

/// Returns `true` when `err` is a transient `accept()` error that should be retried
/// with backoff rather than terminating the listener.
#[must_use]
pub fn is_transient_accept_error(err: &io::Error) -> bool {
    classify_accept_error(err) == AcceptErrorClass::Transient
}

#[cfg(target_os = "linux")]
const fn is_transient_os_errno(code: i32) -> bool {
    // Linux errno values from <asm-generic/errno-base.h> and <asm-generic/errno.h>.
    const EINTR: i32 = 4;
    const EAGAIN: i32 = 11; // == EWOULDBLOCK on Linux
    const ENOMEM: i32 = 12;
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    const ECONNABORTED: i32 = 103;
    const ECONNRESET: i32 = 104;
    const ENOBUFS: i32 = 105;
    const ETIMEDOUT: i32 = 110;

    matches!(
        code,
        EINTR | EAGAIN | ENOMEM | ENFILE | EMFILE | ECONNABORTED | ECONNRESET | ENOBUFS | ETIMEDOUT
    )
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn is_transient_os_errno(code: i32) -> bool {
    // BSD / macOS errno values from <sys/errno.h>.
    const EINTR: i32 = 4;
    const ENOMEM: i32 = 12;
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    const EAGAIN: i32 = 35; // == EWOULDBLOCK on BSD/macOS
    const ECONNABORTED: i32 = 53;
    const ECONNRESET: i32 = 54;
    const ENOBUFS: i32 = 55;
    const ETIMEDOUT: i32 = 60;

    matches!(
        code,
        EINTR | EAGAIN | ENOMEM | ENFILE | EMFILE | ECONNABORTED | ECONNRESET | ENOBUFS | ETIMEDOUT
    )
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
const fn is_transient_os_errno(_code: i32) -> bool {
    false
}

/// Capped exponential backoff state for transient `accept()` errors.
///
/// With default settings, consecutive transient errors sleep for
/// `10ms -> 50ms -> 200ms` (capped at `200ms`), and [`AcceptBackoff::reset`]
/// restores the delay to `10ms` after any successful `accept()`.
#[derive(Debug, Clone)]
pub struct AcceptBackoff {
    next: Duration,
    initial: Duration,
    max: Duration,
    multiplier: u32,
}

impl AcceptBackoff {
    /// Creates a new backoff with the default `10ms -> 50ms -> 200ms` schedule.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next: ACCEPT_BACKOFF_INITIAL,
            initial: ACCEPT_BACKOFF_INITIAL,
            max: ACCEPT_BACKOFF_MAX,
            multiplier: ACCEPT_BACKOFF_MULTIPLIER,
        }
    }

    /// Creates a backoff with custom bounds (useful for fast deterministic tests).
    #[must_use]
    pub fn with_bounds(initial: Duration, max: Duration, multiplier: u32) -> Self {
        let clamped_max = max.max(initial);
        let mult = multiplier.max(1);
        Self {
            next: initial,
            initial,
            max: clamped_max,
            multiplier: mult,
        }
    }

    /// Returns the delay to sleep for the current transient error and advances
    /// the backoff schedule up to `max`.
    pub fn next_delay(&mut self) -> Duration {
        let current = self.next;
        self.next = current
            .checked_mul(self.multiplier)
            .map_or(self.max, |d| d.min(self.max));
        current
    }

    /// Resets the backoff delay back to the initial value after a successful `accept()`.
    pub fn reset(&mut self) {
        self.next = self.initial;
    }

    /// Returns the delay that will be returned by the next [`Self::next_delay`] call.
    #[must_use]
    pub const fn peek(&self) -> Duration {
        self.next
    }
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Sleeps for `delay` on a blocking thread while polling `shutdown` every 10ms so
/// graceful shutdown is never stalled by a backoff wait.
pub fn sleep_interruptible(shutdown: &AtomicBool, delay: Duration) {
    let deadline = Instant::now() + delay;
    while !shutdown.load(Ordering::Acquire) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(INTERRUPTIBLE_SLEEP_SLICE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_error_kinds() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::TimedOut,
            ErrorKind::OutOfMemory,
        ] {
            let err = io::Error::new(kind, "transient");
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorClass::Transient,
                "expected {kind:?} to be transient"
            );
            assert!(is_transient_accept_error(&err));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn classifies_linux_transient_and_fatal_errnos() {
        // Transient errnos on Linux.
        for (name, code) in [
            ("EINTR", 4),
            ("EAGAIN", 11),
            ("ENOMEM", 12),
            ("ENFILE", 23),
            ("EMFILE", 24),
            ("ECONNABORTED", 103),
            ("ECONNRESET", 104),
            ("ENOBUFS", 105),
            ("ETIMEDOUT", 110),
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorClass::Transient,
                "expected {name} ({code}) to be transient"
            );
        }

        // Fatal listener errnos on Linux.
        for (name, code) in [
            ("EBADF", 9),
            ("EFAULT", 14),
            ("EINVAL", 22),
            ("ENOTSOCK", 88),
            ("EOPNOTSUPP", 95),
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert_eq!(
                classify_accept_error(&err),
                AcceptErrorClass::Fatal,
                "expected {name} ({code}) to be fatal"
            );
            assert!(!is_transient_accept_error(&err));
        }
    }

    #[test]
    fn classifies_unrecognized_other_error_as_fatal() {
        let err = io::Error::other("unexpected fatal listener failure");
        assert_eq!(classify_accept_error(&err), AcceptErrorClass::Fatal);
        assert!(!is_transient_accept_error(&err));
    }

    #[test]
    fn backoff_progresses_caps_and_resets_on_success() {
        let mut backoff = AcceptBackoff::new();
        assert_eq!(backoff.peek(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(50));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));

        backoff.reset();
        assert_eq!(backoff.peek(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(50));
    }

    #[test]
    fn sleep_interruptible_exits_immediately_when_shutdown_set() {
        let shutdown = AtomicBool::new(true);
        let start = Instant::now();
        sleep_interruptible(&shutdown, Duration::from_secs(5));
        assert!(start.elapsed() < Duration::from_millis(50));
    }
}
