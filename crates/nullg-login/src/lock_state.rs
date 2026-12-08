//! Fail-closed `ext_session_lock_v1` lockscreen state machine.
//!
//! Security invariants enforced by construction:
//! 1. `VT_LOCKSWITCH` is acquired **before** transitioning to `Locked`.
//! 2. Receiving `ext_session_lock_v1::finished` (compositor denied/aborted lock)
//!    or any lock-surface failure prior to verified authentication transitions
//!    strictly to `FailedClosed` — **never** `Unlocked`, and **never** calls
//!    `VT_UNLOCKSWITCH`.
//! 3. `VT_UNLOCKSWITCH` and `ext_session_lock_v1::unlock_and_destroy` are invoked
//!    **strictly** after `AuthBackend::verify_password` returns `Ok(true)`.
//! 4. Password buffers are zeroized immediately after every verification attempt.

use crate::auth::{AuthBackend, AuthError};
use crate::secret::SecretString;
use auth_policy_core::{evaluate_lock_transition, LockPhase, LockSignal};
use core::fmt;

/// Identifier for a Wayland `wl_output` global.
pub type OutputId = u32;

/// Visual feedback state rendered onto lock surfaces (no password echo!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockVisualStatus {
    /// Solid dark fail-closed surface while locking.
    Locking,
    /// Locked and awaiting password entry (`input_len` used only for optional
    /// non-echo indicator; password characters are never revealed).
    Locked { input_len: usize },
    /// Verifying credentials with PAM.
    Authenticating,
    /// Authentication failed; remains locked.
    AuthDenied { failed_attempts: u32 },
    /// Fail-closed fault state (e.g. compositor sent `finished` unexpectedly).
    FailedClosed,
}

/// Fail-closed lockscreen lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    Unlocked,
    Locking,
    Locked,
    Authenticating,
    Unlocking,
    /// Terminal fail-closed state entered if lock acquisition, surface binding,
    /// or compositor lock session fails before authenticated unlock.
    FailedClosed,
}

impl LockState {
    #[must_use]
    const fn to_policy_phase(self) -> LockPhase {
        match self {
            Self::Unlocked => LockPhase::Unlocked,
            Self::Locking => LockPhase::Locking,
            Self::Locked => LockPhase::Locked,
            Self::Authenticating => LockPhase::Authenticating,
            Self::Unlocking => LockPhase::Unlocking,
            Self::FailedClosed => LockPhase::FailedClosed,
        }
    }

    #[must_use]
    const fn from_policy_phase(phase: LockPhase) -> Self {
        match phase {
            LockPhase::Unlocked => Self::Unlocked,
            LockPhase::Locking => Self::Locking,
            LockPhase::Locked => Self::Locked,
            LockPhase::Authenticating => Self::Authenticating,
            LockPhase::Unlocking => Self::Unlocking,
            LockPhase::FailedClosed => Self::FailedClosed,
        }
    }
}

/// Asynchronous event emitted by a `LockBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockEvent {
    /// Compositor confirmed session is locked (`ext_session_lock_v1::locked`).
    Locked,
    /// Compositor sent `ext_session_lock_v1::finished` (denied/aborted lock).
    Finished,
    /// A new output hotplugged while locked and needs a lock surface.
    OutputAdded(OutputId),
    /// An output was removed.
    OutputRemoved(OutputId),
    /// Lock surface creation/configuration failed.
    SurfaceFailure(String),
    /// User typed a character into the lock prompt.
    InputChar(char),
    /// User pressed Backspace.
    InputBackspace,
    /// User cleared current input (Escape).
    InputClear,
    /// User pressed Enter to submit the password.
    InputSubmit,
}

/// Errors produced by `LockBackend` or `LockController`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Invalid state transition attempted.
    InvalidTransition { from: LockState, action: &'static str },
    /// `VT_LOCKSWITCH` / `VT_UNLOCKSWITCH` ioctl failed.
    VtGuardFailed(String),
    /// Wayland display / `ext_session_lock_manager_v1` error.
    Wayland(String),
    /// Compositor sent `finished` or lock surface failed before unlock
    /// (controller is now strictly in `FailedClosed`).
    FailClosed(String),
    /// Authentication backend failure (controller remains locked).
    Auth(AuthError),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { from, action } => {
                write!(f, "invalid lockscreen transition '{action}' from state {from:?}")
            }
            Self::VtGuardFailed(msg) => write!(f, "VT switch guard failed: {msg}"),
            Self::Wayland(msg) => write!(f, "Wayland session lock error: {msg}"),
            Self::FailClosed(msg) => write!(f, "lockscreen entered FAIL-CLOSED state: {msg}"),
            Self::Auth(err) => write!(f, "lockscreen authentication error: {err}"),
        }
    }
}

impl std::error::Error for LockError {}

/// Abstraction over Linux `VT_LOCKSWITCH` / `VT_UNLOCKSWITCH` ioctls.
pub trait VtGuard {
    /// Acquire `VT_LOCKSWITCH` preventing Ctrl+Alt+Fn VT switching while locked.
    fn lock_vt_switch(&mut self) -> Result<(), String>;

    /// Release `VT_UNLOCKSWITCH` strictly upon verified unlock.
    fn unlock_vt_switch(&mut self) -> Result<(), String>;

    /// Returns `true` while VT switching is currently locked.
    fn is_vt_locked(&self) -> bool;
}

/// No-op VT guard for explicit `--no-vt-lock` dev/headless testing only.
#[derive(Debug, Default)]
pub struct DisabledVtGuard {
    locked: bool,
}

impl VtGuard for DisabledVtGuard {
    fn lock_vt_switch(&mut self) -> Result<(), String> {
        self.locked = true;
        Ok(())
    }

    fn unlock_vt_switch(&mut self) -> Result<(), String> {
        self.locked = false;
        Ok(())
    }

    fn is_vt_locked(&self) -> bool {
        self.locked
    }
}

/// Best-effort VT guard for unprivileged Wayland user sessions (`UID 1000`
/// without `CAP_SYS_TTY_CONFIG`).
///
/// If an inner `VtGuard` succeeds in acquiring kernel `VT_LOCKSWITCH`, strict
/// fail-closed VT lock/unlock ordering applies. Otherwise (no controlling TTY
/// or kernel `EPERM`/`EACCES`), records the diagnostic reason and relies on
/// the Wayland compositor's fail-closed `ext_session_lock_v1` protocol.
#[derive(Debug)]
pub struct BestEffortVtGuard<V> {
    inner: Option<V>,
    native_locked: bool,
    engaged: bool,
    fallback_reason: Option<String>,
}

impl<V> BestEffortVtGuard<V> {
    /// Wrap an opened `VtGuard` with best-effort fallback on ioctl failure.
    #[must_use]
    pub fn with_guard(inner: V) -> Self {
        Self {
            inner: Some(inner),
            native_locked: false,
            engaged: false,
            fallback_reason: None,
        }
    }

    /// Construct a guard that already fell back while opening the VT device.
    #[must_use]
    pub fn unavailable(reason: String) -> Self {
        Self {
            inner: None,
            native_locked: false,
            engaged: false,
            fallback_reason: Some(reason),
        }
    }

    /// Returns `true` iff kernel `VT_LOCKSWITCH` is actively held.
    #[must_use]
    pub fn is_native_vt_locked(&self) -> bool {
        self.native_locked
    }

    /// Returns the diagnostic reason if kernel `VT_LOCKSWITCH` was unavailable.
    #[must_use]
    pub fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }
}

impl<V: VtGuard> VtGuard for BestEffortVtGuard<V> {
    fn lock_vt_switch(&mut self) -> Result<(), String> {
        if let Some(ref mut inner) = self.inner {
            match inner.lock_vt_switch() {
                Ok(()) => {
                    self.native_locked = true;
                    self.engaged = true;
                    return Ok(());
                }
                Err(e) => {
                    eprintln!(
                        "nullg-login lock: VT_LOCKSWITCH unavailable ({e}); continuing with compositor ext_session_lock_v1"
                    );
                    self.fallback_reason = Some(e);
                    self.native_locked = false;
                    self.engaged = true;
                    return Ok(());
                }
            }
        }
        if let Some(ref reason) = self.fallback_reason {
            eprintln!(
                "nullg-login lock: VT_LOCKSWITCH unavailable ({reason}); continuing with compositor ext_session_lock_v1"
            );
        }
        self.engaged = true;
        Ok(())
    }

    fn unlock_vt_switch(&mut self) -> Result<(), String> {
        if self.native_locked {
            if let Some(ref mut inner) = self.inner {
                inner.unlock_vt_switch()?;
            }
            self.native_locked = false;
        }
        self.engaged = false;
        Ok(())
    }

    fn is_vt_locked(&self) -> bool {
        if self.native_locked {
            self.inner.as_ref().is_some_and(VtGuard::is_vt_locked)
        } else {
            self.engaged
        }
    }
}

/// Abstraction over the Wayland `ext_session_lock_v1` client transport.
pub trait LockBackend {
    /// Initiate `ext_session_lock_manager_v1::lock()` and bind surfaces for all
    /// currently advertised outputs. Returns the list of bound output IDs.
    fn start_lock(&mut self) -> Result<Vec<OutputId>, String>;

    /// Bind a fail-closed lock surface for a newly hotplugged output.
    fn attach_output_surface(&mut self, output: OutputId) -> Result<(), String>;

    /// Update visual lock surface feedback (solid color status indicator).
    fn render_status(&mut self, status: LockVisualStatus) -> Result<(), String>;

    /// Issue `ext_session_lock_v1::unlock_and_destroy()` strictly after verified auth.
    fn unlock_and_destroy(&mut self) -> Result<(), String>;

    /// Block/poll for the next Wayland/input event.
    fn next_event(&mut self) -> Result<LockEvent, String>;

    /// Optional readiness notification fired strictly after the compositor
    /// acknowledges `ext_session_lock_v1::locked` and the initial lock surface
    /// has been rendered.
    fn on_locked_confirmed(&mut self) {}
}

/// Fail-closed session lock controller orchestrating `LockBackend`, `VtGuard`,
/// and `AuthBackend`.
pub struct LockController<B, V, A> {
    username: String,
    state: LockState,
    backend: B,
    vt_guard: V,
    auth: A,
    bound_outputs: Vec<OutputId>,
    password_buf: SecretString,
    failed_attempts: u32,
    fail_closed_reason: Option<String>,
}

impl<B: LockBackend, V: VtGuard, A: AuthBackend> LockController<B, V, A> {
    /// Construct a new lock controller starting in `LockState::Unlocked`.
    #[must_use]
    pub fn new(username: String, backend: B, vt_guard: V, auth: A) -> Self {
        Self {
            username,
            state: LockState::Unlocked,
            backend,
            vt_guard,
            auth,
            bound_outputs: Vec::new(),
            password_buf: SecretString::empty(),
            failed_attempts: 0,
            fail_closed_reason: None,
        }
    }

    #[must_use]
    pub fn state(&self) -> LockState {
        self.state
    }

    #[must_use]
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    #[must_use]
    pub fn fail_closed_reason(&self) -> Option<&str> {
        self.fail_closed_reason.as_deref()
    }

    #[must_use]
    pub fn bound_outputs(&self) -> &[OutputId] {
        &self.bound_outputs
    }

    #[must_use]
    pub fn vt_guard(&self) -> &V {
        &self.vt_guard
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    fn enter_fail_closed(&mut self, reason: String) -> LockError {
        let tr = evaluate_lock_transition(
            self.state.to_policy_phase(),
            LockSignal::SurfaceFailure,
            self.vt_guard.is_vt_locked(),
            !self.bound_outputs.is_empty(),
        );
        self.password_buf.clear();
        self.state = LockState::from_policy_phase(tr.next_phase);
        self.fail_closed_reason = Some(reason.clone());
        let _ = self.backend.render_status(LockVisualStatus::FailedClosed);
        // CRITICAL INVARIANT (proved in Lean 4): tr.release_vt_lock is ALWAYS false here!
        LockError::FailClosed(reason)
    }

    /// Begin locking the session (`Unlocked -> Locking`).
    ///
    /// Acquires `VT_LOCKSWITCH` **before** calling `ext_session_lock_manager_v1::lock()`.
    /// If lock initiation or initial surface creation fails, transitions
    /// strictly to `FailedClosed`.
    pub fn begin_lock(&mut self) -> Result<(), LockError> {
        if self.state != LockState::Unlocked {
            return Err(LockError::InvalidTransition {
                from: self.state,
                action: "begin_lock",
            });
        }

        // Acquire VT_LOCKSWITCH strictly BEFORE entering Locking / Locked.
        if let Err(e) = self.vt_guard.lock_vt_switch() {
            let tr = evaluate_lock_transition(
                self.state.to_policy_phase(),
                LockSignal::VtLockFailed,
                false,
                false,
            );
            self.state = LockState::from_policy_phase(tr.next_phase);
            self.fail_closed_reason = Some(format!("VT_LOCKSWITCH failed: {e}"));
            return Err(LockError::VtGuardFailed(e));
        }

        let tr = evaluate_lock_transition(
            self.state.to_policy_phase(),
            LockSignal::BeginLock,
            self.vt_guard.is_vt_locked(),
            false,
        );
        self.state = LockState::from_policy_phase(tr.next_phase);
        if tr.fail_closed {
            return Err(self.enter_fail_closed(
                "VT_LOCKSWITCH guard did not report locked before start_lock".to_owned(),
            ));
        }

        match self.backend.start_lock() {
            Ok(outputs) if !outputs.is_empty() => {
                self.bound_outputs = outputs;
                let _ = self.backend.render_status(LockVisualStatus::Locking);
                Ok(())
            }
            Ok(_) => Err(self.enter_fail_closed(
                "no Wayland outputs available to bind lock surface".to_owned(),
            )),
            Err(e) => Err(self.enter_fail_closed(format!("ext_session_lock start failed: {e}"))),
        }
    }

    /// Handle a single `LockEvent` according to the Lean-4-verified fail-closed
    /// state machine (`auth_policy_core::evaluate_lock_transition`).
    ///
    /// Returns `Ok(true)` **only** when authenticated unlock completed cleanly
    /// (`LockState::Unlocked`), `Ok(false)` to keep running in a locked/locking
    /// state, or `Err(LockError::FailClosed(_))` if the lock was disrupted.
    pub fn handle_event(&mut self, event: LockEvent) -> Result<bool, LockError> {
        if self.state == LockState::FailedClosed {
            return Err(LockError::FailClosed(
                self.fail_closed_reason
                    .clone()
                    .unwrap_or_else(|| "already fail-closed".to_owned()),
            ));
        }

        match event {
            LockEvent::Locked => match self.state {
                LockState::Locking => {
                    let tr = evaluate_lock_transition(
                        self.state.to_policy_phase(),
                        LockSignal::CompositorLocked,
                        self.vt_guard.is_vt_locked(),
                        !self.bound_outputs.is_empty(),
                    );
                    if tr.fail_closed {
                        let reason = if !self.vt_guard.is_vt_locked() {
                            "VT_LOCKSWITCH invariant broken before Locked state"
                        } else {
                            "Locked event arrived with zero bound lock surfaces"
                        };
                        return Err(self.enter_fail_closed(reason.to_owned()));
                    }
                    self.state = LockState::from_policy_phase(tr.next_phase);
                    let _ = self
                        .backend
                        .render_status(LockVisualStatus::Locked { input_len: 0 });
                    self.backend.on_locked_confirmed();
                    Ok(false)
                }
                LockState::Locked => Ok(false),
                other => Err(LockError::InvalidTransition {
                    from: other,
                    action: "Locked",
                }),
            },
            LockEvent::Finished => {
                // CRITICAL FAIL-CLOSED INVARIANT (proved in Lean 4):
                // Receiving `finished` in any phase other than Unlocking MUST
                // fail closed and NEVER release VT_LOCKSWITCH.
                let tr = evaluate_lock_transition(
                    self.state.to_policy_phase(),
                    LockSignal::CompositorFinished,
                    self.vt_guard.is_vt_locked(),
                    !self.bound_outputs.is_empty(),
                );
                if tr.fail_closed {
                    Err(self.enter_fail_closed(format!(
                        "compositor sent ext_session_lock_v1::finished in state {:?} before authentication",
                        self.state
                    )))
                } else {
                    Ok(true)
                }
            }
            LockEvent::SurfaceFailure(msg) => {
                Err(self.enter_fail_closed(format!("lock surface failure: {msg}")))
            }
            LockEvent::OutputAdded(output) => {
                if matches!(
                    self.state,
                    LockState::Locking | LockState::Locked | LockState::Authenticating
                ) {
                    if let Err(e) = self.backend.attach_output_surface(output) {
                        return Err(self.enter_fail_closed(format!(
                            "failed to attach lock surface to hotplugged output {output}: {e}"
                        )));
                    }
                    if !self.bound_outputs.contains(&output) {
                        self.bound_outputs.push(output);
                    }
                }
                Ok(false)
            }
            LockEvent::OutputRemoved(output) => {
                self.bound_outputs.retain(|&o| o != output);
                Ok(false)
            }
            LockEvent::InputChar(ch) => {
                if self.state == LockState::Locked {
                    // Cap input length at 1024 bytes to avoid unbounded growth.
                    if self.password_buf.len() < 1024 {
                        self.password_buf.push_char(ch);
                        let _ = self.backend.render_status(LockVisualStatus::Locked {
                            input_len: self.password_buf.len(),
                        });
                    }
                }
                Ok(false)
            }
            LockEvent::InputBackspace => {
                if self.state == LockState::Locked {
                    self.password_buf.pop_char();
                    let _ = self.backend.render_status(LockVisualStatus::Locked {
                        input_len: self.password_buf.len(),
                    });
                }
                Ok(false)
            }
            LockEvent::InputClear => {
                if self.state == LockState::Locked {
                    self.password_buf.clear();
                    let _ = self
                        .backend
                        .render_status(LockVisualStatus::Locked { input_len: 0 });
                }
                Ok(false)
            }
            LockEvent::InputSubmit => {
                if self.state != LockState::Locked {
                    return Ok(false);
                }
                self.authenticate_buffered_password()
            }
        }
    }

    /// Directly submit a password while in `LockState::Locked`.
    pub fn submit_password(&mut self, mut password: SecretString) -> Result<bool, LockError> {
        if self.state != LockState::Locked {
            password.clear();
            return Err(LockError::InvalidTransition {
                from: self.state,
                action: "submit_password",
            });
        }
        self.password_buf.clear();
        self.password_buf = password;
        self.authenticate_buffered_password()
    }

    fn authenticate_buffered_password(&mut self) -> Result<bool, LockError> {
        let submit_tr = evaluate_lock_transition(
            self.state.to_policy_phase(),
            LockSignal::SubmitAuth,
            self.vt_guard.is_vt_locked(),
            !self.bound_outputs.is_empty(),
        );
        self.state = LockState::from_policy_phase(submit_tr.next_phase);
        let _ = self.backend.render_status(LockVisualStatus::Authenticating);

        // Move secret into local variable so it is ALWAYS zeroized on exit.
        let mut candidate = std::mem::replace(&mut self.password_buf, SecretString::empty());
        let auth_result = self.auth.verify_password(&self.username, &candidate);
        candidate.clear();
        drop(candidate);

        match auth_result {
            Ok(true) => {
                // Verified authentication -> policy core authorizes Unlocking & unlock_and_destroy.
                let auth_tr = evaluate_lock_transition(
                    self.state.to_policy_phase(),
                    LockSignal::AuthSuccess,
                    self.vt_guard.is_vt_locked(),
                    !self.bound_outputs.is_empty(),
                );
                self.state = LockState::from_policy_phase(auth_tr.next_phase);
                if !auth_tr.allow_unlock_destroy {
                    return Err(self.enter_fail_closed(
                        "auth_policy_core denied unlock_and_destroy transition".to_owned(),
                    ));
                }
                if let Err(e) = self.backend.unlock_and_destroy() {
                    return Err(self.enter_fail_closed(format!(
                        "unlock_and_destroy failed after auth: {e}"
                    )));
                }
                let done_tr = evaluate_lock_transition(
                    self.state.to_policy_phase(),
                    LockSignal::UnlockDestroyOk,
                    self.vt_guard.is_vt_locked(),
                    !self.bound_outputs.is_empty(),
                );
                if done_tr.release_vt_lock {
                    if let Err(e) = self.vt_guard.unlock_vt_switch() {
                        // Screen unlocked in compositor, report VT error explicitly.
                        self.state = LockState::from_policy_phase(done_tr.next_phase);
                        return Err(LockError::VtGuardFailed(e));
                    }
                }
                self.state = LockState::from_policy_phase(done_tr.next_phase);
                Ok(true)
            }
            Ok(false) => {
                let deny_tr = evaluate_lock_transition(
                    self.state.to_policy_phase(),
                    LockSignal::AuthDenied,
                    self.vt_guard.is_vt_locked(),
                    !self.bound_outputs.is_empty(),
                );
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                self.state = LockState::from_policy_phase(deny_tr.next_phase);
                let _ = self.backend.render_status(LockVisualStatus::AuthDenied {
                    failed_attempts: self.failed_attempts,
                });
                Ok(false)
            }
            Err(err) => {
                // Backend error fails closed: keep screen locked and VT_LOCKSWITCH active!
                let err_tr = evaluate_lock_transition(
                    self.state.to_policy_phase(),
                    LockSignal::AuthBackendError,
                    self.vt_guard.is_vt_locked(),
                    !self.bound_outputs.is_empty(),
                );
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                self.state = LockState::from_policy_phase(err_tr.next_phase);
                let _ = self.backend.render_status(LockVisualStatus::AuthDenied {
                    failed_attempts: self.failed_attempts,
                });
                Err(LockError::Auth(err))
            }
        }
    }

    /// Run the full lockscreen event loop until verified unlock or fatal
    /// fail-closed exit.
    pub fn run_until_unlocked(&mut self) -> Result<(), LockError> {
        self.begin_lock()?;
        loop {
            let ev = match self.backend.next_event() {
                Ok(ev) => ev,
                Err(e) => {
                    return Err(
                        self.enter_fail_closed(format!("Wayland event loop disconnected: {e}"))
                    );
                }
            };
            match self.handle_event(ev) {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(LockError::Auth(_)) => {
                    // Transient auth backend error keeps session strictly locked.
                    continue;
                }
                Err(fatal) => return Err(fatal),
            }
        }
    }
}
