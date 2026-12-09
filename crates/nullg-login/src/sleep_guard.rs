//! Fail-closed `systemd-logind` sleep/lid-close lock guard (`nullg-login sleep-guard`).
//!
//! Driven directly by Lean-4-verified `auth_policy_core::evaluate_sleep_guard`
//! and `auth_policy_core::is_sleep_lock_timeout_valid`:
//! - Acquires a `systemd-logind` `delay` sleep inhibitor FD on startup.
//! - On `PrepareForSleep(true)` (lid close, `systemctl suspend`, or idle sleep):
//!   NEVER releases the inhibitor FD until `nullg-lock.service` (`Type=notify`,
//!   `ext_session_lock_v1::locked`) is confirmed active.
//! - On lock failure/timeout: holds the inhibitor FD fail-closed (never releases early).
//! - On `PrepareForSleep(false)` (resume): immediately re-acquires a fresh `delay`
//!   inhibitor FD so the next sleep/lid-close is guaranteed protected.
//! - On `Session::Lock` (`loginctl lock-session`): starts `nullg-lock.service`
//!   without dropping the sleep inhibitor FD.

use auth_policy_core::{
    evaluate_sleep_guard, is_sleep_lock_timeout_valid, SleepGuardEvent, SleepGuardPhase,
    SLEEP_LOCK_TIMEOUT_MAX_SECS,
};
use core::fmt;

/// Default wait ceiling (seconds) for `nullg-lock.service` `READY=1` confirmation.
pub const DEFAULT_SLEEP_LOCK_TIMEOUT_SECS: u32 = 10;

/// High-level `systemd-logind` signal consumed by `SleepGuardController`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogindSignal {
    /// `org.freedesktop.login1.Manager::PrepareForSleep(active)` (`true`=sleeping, `false`=resumed).
    PrepareForSleep(bool),
    /// `org.freedesktop.login1.Session::Lock()`.
    SessionLock,
}

/// Errors returned by `SleepGuardController`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SleepGuardError {
    InvalidTimeout(u32),
    Backend(String),
}

impl fmt::Display for SleepGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTimeout(secs) => write!(
                f,
                "invalid sleep-guard lock timeout {secs}s (must be in 1..={SLEEP_LOCK_TIMEOUT_MAX_SECS})"
            ),
            Self::Backend(msg) => write!(f, "sleep-guard backend error: {msg}"),
        }
    }
}

impl std::error::Error for SleepGuardError {}

/// Abstract OS/D-Bus backend for `SleepGuardController` (enables exhaustive host tests).
pub trait SleepGuardBackend {
    /// Opaque handle representing an active `systemd-logind` delay inhibitor FD.
    type Inhibitor;

    /// Acquire a `systemd-logind` `"sleep"` `"delay"` inhibitor lock.
    fn acquire_sleep_inhibitor(&mut self) -> Result<Self::Inhibitor, String>;

    /// Release (close) the active inhibitor lock FD so `systemd-logind` may proceed.
    fn release_sleep_inhibitor(&mut self, handle: Self::Inhibitor);

    /// Return `true` iff `nullg-lock.service` (`ext_session_lock_v1`) is currently active.
    fn is_lock_active(&self) -> bool;

    /// Start `nullg-lock.service` and block until `Type=notify` `READY=1` or timeout.
    fn start_lock_and_wait_ready(&mut self, timeout_secs: u32) -> Result<bool, String>;

    /// Block for the next `systemd-logind` D-Bus signal.
    fn next_signal(&mut self) -> Result<LogindSignal, String>;

    /// Notify `systemd` (`READY=1`) once the initial delay inhibitor is armed.
    fn on_ready(&mut self) {}
}

/// Lean-4-policy-governed sleep-inhibitor controller.
pub struct SleepGuardController<B: SleepGuardBackend> {
    phase: SleepGuardPhase,
    timeout_secs: u32,
    inhibitor: Option<B::Inhibitor>,
    backend: B,
}

impl<B: SleepGuardBackend> SleepGuardController<B> {
    /// Construct a new controller after validating `timeout_secs` against
    /// Lean-4-verified `is_sleep_lock_timeout_valid`.
    pub fn new(backend: B, timeout_secs: u32) -> Result<Self, SleepGuardError> {
        if !is_sleep_lock_timeout_valid(timeout_secs) {
            return Err(SleepGuardError::InvalidTimeout(timeout_secs));
        }
        Ok(Self {
            phase: SleepGuardPhase::Unarmed,
            timeout_secs,
            inhibitor: None,
            backend,
        })
    }

    #[must_use]
    pub fn phase(&self) -> SleepGuardPhase {
        self.phase
    }

    #[must_use]
    pub fn holds_inhibitor(&self) -> bool {
        self.inhibitor.is_some()
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Arm the initial `systemd-logind` delay sleep inhibitor and signal `READY=1`.
    pub fn arm_initial(&mut self) -> Result<(), SleepGuardError> {
        let locked = self.backend.is_lock_active();
        match self.backend.acquire_sleep_inhibitor() {
            Ok(fd) => {
                self.inhibitor = Some(fd);
                let act = evaluate_sleep_guard(
                    self.phase,
                    SleepGuardEvent::InhibitorAcquired,
                    locked,
                );
                self.phase = act.next_phase;
                self.backend.on_ready();
                Ok(())
            }
            Err(err) => {
                let act = evaluate_sleep_guard(
                    self.phase,
                    SleepGuardEvent::InhibitorAcquireFailed,
                    locked,
                );
                self.phase = act.next_phase;
                Err(SleepGuardError::Backend(format!(
                    "failed to acquire initial sleep inhibitor: {err}"
                )))
            }
        }
    }

    /// Process a single `systemd-logind` signal strictly through `evaluate_sleep_guard`.
    pub fn handle_signal(&mut self, signal: LogindSignal) -> Result<(), SleepGuardError> {
        let event = match signal {
            LogindSignal::PrepareForSleep(true) => SleepGuardEvent::PrepareForSleepStart,
            LogindSignal::PrepareForSleep(false) => SleepGuardEvent::PrepareForSleepResume,
            LogindSignal::SessionLock => SleepGuardEvent::SessionLockRequest,
        };
        let lock_active = self.backend.is_lock_active();
        let act = evaluate_sleep_guard(self.phase, event, lock_active);
        self.phase = act.next_phase;

        if act.start_lock_service {
            let start_ok = match self.backend.start_lock_and_wait_ready(self.timeout_secs) {
                Ok(true) => self.backend.is_lock_active(),
                Ok(false) | Err(_) => false,
            };
            if matches!(event, SleepGuardEvent::PrepareForSleepStart) {
                let follow_ev = if start_ok {
                    SleepGuardEvent::LockConfirmedReady
                } else {
                    SleepGuardEvent::LockFailedOrTimeout
                };
                let follow = evaluate_sleep_guard(self.phase, follow_ev, start_ok);
                self.phase = follow.next_phase;
                if follow.release_inhibitor_fd {
                    if let Some(fd) = self.inhibitor.take() {
                        self.backend.release_sleep_inhibitor(fd);
                    }
                }
                if follow.fail_closed_hold {
                    eprintln!(
                        "nullg-login sleep-guard: FAIL-CLOSED holding sleep inhibitor (nullg-lock.service not confirmed active)"
                    );
                }
            }
        } else if act.release_inhibitor_fd {
            if let Some(fd) = self.inhibitor.take() {
                self.backend.release_sleep_inhibitor(fd);
            }
        }

        if act.acquire_inhibitor_fd {
            // Release any stale FD before acquiring a fresh inhibitor after wake.
            if let Some(stale) = self.inhibitor.take() {
                self.backend.release_sleep_inhibitor(stale);
            }
            let locked_now = self.backend.is_lock_active();
            match self.backend.acquire_sleep_inhibitor() {
                Ok(fd) => {
                    self.inhibitor = Some(fd);
                    let rearmed = evaluate_sleep_guard(
                        self.phase,
                        SleepGuardEvent::InhibitorAcquired,
                        locked_now,
                    );
                    self.phase = rearmed.next_phase;
                }
                Err(err) => {
                    let failed = evaluate_sleep_guard(
                        self.phase,
                        SleepGuardEvent::InhibitorAcquireFailed,
                        locked_now,
                    );
                    self.phase = failed.next_phase;
                    return Err(SleepGuardError::Backend(format!(
                        "failed to re-acquire sleep inhibitor on resume: {err}"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Run the daemon loop until the D-Bus backend terminates or errors.
    pub fn run_forever(&mut self) -> Result<(), SleepGuardError> {
        self.arm_initial()?;
        loop {
            let sig = self
                .backend
                .next_signal()
                .map_err(SleepGuardError::Backend)?;
            if let Err(err) = self.handle_signal(sig) {
                eprintln!("nullg-login sleep-guard: {err}");
            }
        }
    }
}
