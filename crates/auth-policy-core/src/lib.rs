#![no_std]
#![forbid(unsafe_code)]
// Keep primitive comparisons explicit so Charon + Aeneas extract direct scalar
// inequalities rather than `core::ops::Range::contains` trait machinery.
#![allow(clippy::manual_range_contains)]

//! NullG v3.2 `auth-policy-core` — Zero-dependency `#![no_std]` formally verified
//! authentication, single-password LUKS2 keyring revocation, single-human-user
//! greeter discovery, fail-closed `ext_session_lock_v1` state-machine, OOM
//! protection, and restricted initrd unlock command policy core.
//!
//! Extracted directly to Lean 4 via pinned Charon + Aeneas
//! (`lean/Generated/AuthPolicyCore.lean`) and proved in
//! `lean/Proofs/AuthPolicyProofs.lean` with 0 `sorryAx`, 0 `Lean.ofReduceBool`,
//! and standard axioms only.

/// Minimum regular human login UID (Arch/Linux `UID_MIN`).
pub const HUMAN_UID_MIN: u32 = 1000;

/// Exclusive upper bound on regular human login UIDs (excludes `nobody` 65534
/// and systemd dynamic/container UID ranges >= 60000).
pub const HUMAN_UID_MAX_EXCLUSIVE: u32 = 60_000;

/// Minimum legal Linux `/proc/self/oom_score_adj` value.
pub const OOM_SCORE_MIN: i32 = -1000;

/// Maximum permitted `oom_score_adj` for protected NullG login/lock processes.
pub const OOM_SCORE_REQUIRED_MAX: i32 = -900;

/// Maximum legal Linux `/proc/self/oom_score_adj` value.
pub const OOM_SCORE_MAX: i32 = 1000;

/// Maximum permitted kernel keyring TTL (seconds) for the ephemeral LUKS2 SSO
/// `user:cryptsetup` token cached during initrd unlock.
pub const CRYPTKEY_TTL_MAX_SECS: u32 = 120;

/// Maximum permitted `nullg-login sleep-guard` wait timeout (seconds) for
/// `nullg-lock.service` (`ext_session_lock_v1` `READY=1`) before holding fail-closed.
pub const SLEEP_LOCK_TIMEOUT_MAX_SECS: u32 = 15;

/// PAM lifecycle hook type (`PAM_TYPE` passed to `pam_exec.so`).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum PamSessionHook {
    OpenSession = 0,
    CloseSession = 1,
    Auth = 2,
    Other = 3,
}

/// Decision for the ephemeral root `@u` `user:cryptsetup` kernel key.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum CryptkeyAction {
    Keep = 0,
    Revoke = 1,
}

/// Abstract candidate entry scanned from `/etc/passwd` during `--auto-single-user`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct PasswdCandidate {
    pub uid: u32,
    pub has_interactive_shell: bool,
    pub valid_username: bool,
    pub is_greeter: bool,
}

/// Cardinality classification of eligible human accounts discovered so far.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum SingleUserKind {
    NoneFound = 0,
    Unique = 1,
    Ambiguous = 2,
}

/// Deterministic fold accumulator for single-human-user greeter auto-discovery.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct SingleUserFold {
    pub kind: SingleUserKind,
    pub selected_index: u32,
    pub eligible_count: u32,
}

/// Fail-closed lifecycle phase of the `ext_session_lock_v1` lockscreen.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum LockPhase {
    Unlocked = 0,
    Locking = 1,
    Locked = 2,
    Authenticating = 3,
    Unlocking = 4,
    FailedClosed = 5,
}

/// Discrete event/signal evaluated by the fail-closed lockscreen policy core.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum LockSignal {
    BeginLock = 0,
    VtLockFailed = 1,
    LockStartFailed = 2,
    CompositorLocked = 3,
    CompositorFinished = 4,
    SurfaceFailure = 5,
    SubmitAuth = 6,
    AuthSuccess = 7,
    AuthDenied = 8,
    AuthBackendError = 9,
    UnlockDestroyOk = 10,
    UnlockDestroyFailed = 11,
}

/// Authorized transition output emitted by `evaluate_lock_transition`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct LockTransition {
    pub next_phase: LockPhase,
    pub allow_unlock_destroy: bool,
    pub release_vt_lock: bool,
    pub keep_locked: bool,
    pub fail_closed: bool,
}

/// Parsed command classification for the dev-only initramfs LUKS2 unlock shell.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum InitrdCmdToken {
    Empty = 0,
    Status = 1,
    Unlock = 2,
    Other = 3,
}

/// Authorized dispatch action for the dev-only initramfs LUKS2 unlock shell.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum InitrdAction {
    RunStatus = 0,
    RunUnlockPipe = 1,
    RunUnlockTty = 2,
    Reject = 3,
}

/// Returns `true` iff `uid` is in the regular human login range `[1000, 60000)`.
pub fn is_human_uid(uid: u32) -> bool {
    uid >= HUMAN_UID_MIN && uid < HUMAN_UID_MAX_EXCLUSIVE
}

/// Decide whether `nullg-login clear-cryptkey` must revoke the root `@u`
/// `user:cryptsetup` kernel key on a PAM hook invocation.
///
/// Security invariants:
/// - `greeter` (`is_greeter == true`) NEVER revokes `cryptsetup` (prevents
///   premature wipe while greetd opens the temporary greeter TTY session).
/// - `root` (`uid == 0`) and system/reserved UIDs NEVER revoke `cryptsetup`.
/// - Non-`OpenSession` PAM phases NEVER revoke `cryptsetup`.
/// - Opening a real human user session (`1000 <= uid < 60000`, `!is_greeter`)
///   when `key_present == true` ALWAYS revokes immediately so subsequent
///   logouts and lockscreens require password authentication.
pub fn decide_cryptkey_action(
    hook: PamSessionHook,
    uid: u32,
    is_greeter: bool,
    key_present: bool,
) -> CryptkeyAction {
    match hook {
        PamSessionHook::OpenSession => {
            if !is_greeter && is_human_uid(uid) && key_present {
                CryptkeyAction::Revoke
            } else {
                CryptkeyAction::Keep
            }
        }
        PamSessionHook::CloseSession | PamSessionHook::Auth | PamSessionHook::Other => {
            CryptkeyAction::Keep
        }
    }
}

/// Initialize an empty `SingleUserFold`.
pub fn single_user_fold_init() -> SingleUserFold {
    SingleUserFold {
        kind: SingleUserKind::NoneFound,
        selected_index: 0,
        eligible_count: 0,
    }
}

/// Returns `true` iff a `/etc/passwd` candidate is an eligible regular human
/// login account (regular UID, interactive shell, valid username, not greeter).
pub fn is_eligible_human_candidate(cand: &PasswdCandidate) -> bool {
    is_human_uid(cand.uid) && cand.has_interactive_shell && cand.valid_username && !cand.is_greeter
}

/// Advance the single-human-user discovery fold by one `/etc/passwd` record.
///
/// - Ineligible records (root, system daemons, nologin/false, invalid username,
///   or greeter) leave the fold unchanged.
/// - Exactly one eligible record enters `SingleUserKind::Unique` storing its index.
/// - A second (or subsequent) eligible record transitions permanently to
///   `SingleUserKind::Ambiguous`, failing closed to an interactive username prompt.
pub fn step_single_user_fold(
    state: SingleUserFold,
    candidate_index: u32,
    cand: &PasswdCandidate,
) -> SingleUserFold {
    if !is_eligible_human_candidate(cand) {
        return state;
    }
    let next_count = if state.eligible_count < 4_294_967_295u32 {
        state.eligible_count + 1
    } else {
        4_294_967_295u32
    };
    match state.kind {
        SingleUserKind::NoneFound => SingleUserFold {
            kind: SingleUserKind::Unique,
            selected_index: candidate_index,
            eligible_count: next_count,
        },
        SingleUserKind::Unique | SingleUserKind::Ambiguous => SingleUserFold {
            kind: SingleUserKind::Ambiguous,
            selected_index: 0,
            eligible_count: next_count,
        },
    }
}

/// Extract the auto-selected candidate index iff strictly one eligible human
/// account was discovered (`SingleUserKind::Unique`).
pub fn selected_unique_index(state: &SingleUserFold) -> Option<u32> {
    match state.kind {
        SingleUserKind::Unique => Some(state.selected_index),
        SingleUserKind::NoneFound | SingleUserKind::Ambiguous => None,
    }
}

/// Construct a terminal fail-closed `LockTransition` (never unlocks compositor
/// or releases `VT_LOCKSWITCH`).
pub fn fail_closed_transition() -> LockTransition {
    LockTransition {
        next_phase: LockPhase::FailedClosed,
        allow_unlock_destroy: false,
        release_vt_lock: false,
        keep_locked: true,
        fail_closed: true,
    }
}

/// Evaluate one discrete state-machine transition for the fail-closed
/// `ext_session_lock_v1` session lock controller.
///
/// Security invariants enforced by construction:
/// 1. `FailedClosed` is strictly absorbing: no signal can ever exit it,
///    authorize `unlock_and_destroy`, or release `VT_LOCKSWITCH`.
/// 2. `CompositorLocked` transitions `Locking -> Locked` iff BOTH `vt_locked`
///    and `has_bound_surface` hold; otherwise transitions to `FailedClosed`.
/// 3. `CompositorFinished` before `Unlocking` ALWAYS enters `FailedClosed`
///    with `release_vt_lock = false` and `allow_unlock_destroy = false`.
/// 4. `allow_unlock_destroy` is `true` iff `phase == Authenticating` and
///    `signal == AuthSuccess`.
/// 5. `release_vt_lock` is `true` (and `next_phase == Unlocked` from any locked
///    state) iff `phase == Unlocking` and `signal == UnlockDestroyOk`.
/// 6. `AuthDenied` and `AuthBackendError` strictly remain `Locked`.
pub fn evaluate_lock_transition(
    phase: LockPhase,
    signal: LockSignal,
    vt_locked: bool,
    has_bound_surface: bool,
) -> LockTransition {
    match phase {
        LockPhase::FailedClosed => fail_closed_transition(),
        LockPhase::Unlocked => match signal {
            LockSignal::BeginLock => {
                if vt_locked {
                    LockTransition {
                        next_phase: LockPhase::Locking,
                        allow_unlock_destroy: false,
                        release_vt_lock: false,
                        keep_locked: true,
                        fail_closed: false,
                    }
                } else {
                    fail_closed_transition()
                }
            }
            LockSignal::VtLockFailed
            | LockSignal::LockStartFailed
            | LockSignal::CompositorFinished
            | LockSignal::SurfaceFailure
            | LockSignal::UnlockDestroyFailed => fail_closed_transition(),
            LockSignal::CompositorLocked
            | LockSignal::SubmitAuth
            | LockSignal::AuthSuccess
            | LockSignal::AuthDenied
            | LockSignal::AuthBackendError
            | LockSignal::UnlockDestroyOk => LockTransition {
                next_phase: LockPhase::Unlocked,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: false,
                fail_closed: false,
            },
        },
        LockPhase::Locking => match signal {
            LockSignal::CompositorLocked => {
                if vt_locked && has_bound_surface {
                    LockTransition {
                        next_phase: LockPhase::Locked,
                        allow_unlock_destroy: false,
                        release_vt_lock: false,
                        keep_locked: true,
                        fail_closed: false,
                    }
                } else {
                    fail_closed_transition()
                }
            }
            LockSignal::VtLockFailed
            | LockSignal::LockStartFailed
            | LockSignal::CompositorFinished
            | LockSignal::SurfaceFailure
            | LockSignal::UnlockDestroyFailed => fail_closed_transition(),
            LockSignal::BeginLock
            | LockSignal::SubmitAuth
            | LockSignal::AuthSuccess
            | LockSignal::AuthDenied
            | LockSignal::AuthBackendError
            | LockSignal::UnlockDestroyOk => LockTransition {
                next_phase: LockPhase::Locking,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
        },
        LockPhase::Locked => match signal {
            LockSignal::SubmitAuth => LockTransition {
                next_phase: LockPhase::Authenticating,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
            LockSignal::CompositorLocked => LockTransition {
                next_phase: LockPhase::Locked,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
            LockSignal::VtLockFailed
            | LockSignal::LockStartFailed
            | LockSignal::CompositorFinished
            | LockSignal::SurfaceFailure
            | LockSignal::UnlockDestroyFailed => fail_closed_transition(),
            LockSignal::BeginLock
            | LockSignal::AuthSuccess
            | LockSignal::AuthDenied
            | LockSignal::AuthBackendError
            | LockSignal::UnlockDestroyOk => LockTransition {
                next_phase: LockPhase::Locked,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
        },
        LockPhase::Authenticating => match signal {
            LockSignal::AuthSuccess => LockTransition {
                next_phase: LockPhase::Unlocking,
                allow_unlock_destroy: true,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
            LockSignal::AuthDenied | LockSignal::AuthBackendError => LockTransition {
                next_phase: LockPhase::Locked,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
            LockSignal::VtLockFailed
            | LockSignal::LockStartFailed
            | LockSignal::CompositorFinished
            | LockSignal::SurfaceFailure
            | LockSignal::UnlockDestroyFailed => fail_closed_transition(),
            LockSignal::BeginLock
            | LockSignal::CompositorLocked
            | LockSignal::SubmitAuth
            | LockSignal::UnlockDestroyOk => LockTransition {
                next_phase: LockPhase::Authenticating,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
        },
        LockPhase::Unlocking => match signal {
            LockSignal::UnlockDestroyOk => LockTransition {
                next_phase: LockPhase::Unlocked,
                allow_unlock_destroy: false,
                release_vt_lock: true,
                keep_locked: false,
                fail_closed: false,
            },
            LockSignal::CompositorFinished => LockTransition {
                next_phase: LockPhase::Unlocking,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: false,
                fail_closed: false,
            },
            LockSignal::VtLockFailed
            | LockSignal::LockStartFailed
            | LockSignal::SurfaceFailure
            | LockSignal::UnlockDestroyFailed => fail_closed_transition(),
            LockSignal::BeginLock
            | LockSignal::CompositorLocked
            | LockSignal::SubmitAuth
            | LockSignal::AuthSuccess
            | LockSignal::AuthDenied
            | LockSignal::AuthBackendError => LockTransition {
                next_phase: LockPhase::Unlocking,
                allow_unlock_destroy: false,
                release_vt_lock: false,
                keep_locked: true,
                fail_closed: false,
            },
        },
    }
}

/// Returns `true` iff `score` lies in the legal Linux `/proc/self/oom_score_adj`
/// range `[-1000, 1000]`.
pub fn is_oom_score_valid(score: i32) -> bool {
    score >= OOM_SCORE_MIN && score <= OOM_SCORE_MAX
}

/// Returns `true` iff `score` satisfies NullG's OOM-protection contract
/// `[-1000, -900]` (`OOMScoreAdjust=-900`).
pub fn is_oom_protected(score: i32) -> bool {
    score >= OOM_SCORE_MIN && score <= OOM_SCORE_REQUIRED_MAX
}

/// Returns `true` iff an ephemeral LUKS2 SSO kernel key TTL is strictly bounded
/// within `(0, 120]` seconds (never infinite / `0` / excessive).
pub fn is_cryptkey_ttl_valid(ttl_secs: u32) -> bool {
    ttl_secs > 0 && ttl_secs <= CRYPTKEY_TTL_MAX_SECS
}

/// Returns `true` iff a sleep-guard lock wait timeout is strictly bounded within
/// `(0, 15]` seconds.
pub fn is_sleep_lock_timeout_valid(timeout_secs: u32) -> bool {
    timeout_secs > 0 && timeout_secs <= SLEEP_LOCK_TIMEOUT_MAX_SECS
}

/// Lifecycle phase of the `systemd-logind` sleep delay-inhibitor guard
/// (`nullg-login sleep-guard`).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum SleepGuardPhase {
    Unarmed = 0,
    Armed = 1,
    AwaitingLock = 2,
    Sleeping = 3,
    FailClosedHold = 4,
}

/// Discrete event evaluated by `evaluate_sleep_guard`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum SleepGuardEvent {
    InhibitorAcquired = 0,
    InhibitorAcquireFailed = 1,
    PrepareForSleepStart = 2,
    LockConfirmedReady = 3,
    LockFailedOrTimeout = 4,
    PrepareForSleepResume = 5,
    SessionLockRequest = 6,
}

/// Deterministic action emitted by `evaluate_sleep_guard`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct SleepGuardAction {
    pub next_phase: SleepGuardPhase,
    pub start_lock_service: bool,
    pub release_inhibitor_fd: bool,
    pub acquire_inhibitor_fd: bool,
    pub fail_closed_hold: bool,
}

fn sleep_guard_noop(phase: SleepGuardPhase, fail_closed_hold: bool) -> SleepGuardAction {
    SleepGuardAction {
        next_phase: phase,
        start_lock_service: false,
        release_inhibitor_fd: false,
        acquire_inhibitor_fd: false,
        fail_closed_hold,
    }
}

/// Evaluate the formally verified `systemd-logind` delay-inhibitor state machine.
///
/// Key invariants proved in `lean/Proofs/AuthPolicyProofs.lean`:
/// - `release_inhibitor_fd` is NEVER `true` when `lock_already_active == false`.
/// - `PrepareForSleepStart` while unlocked ALWAYS starts `nullg-lock.service` and
///   keeps the delay inhibitor held until `LockConfirmedReady` with `lock_already_active == true`.
/// - `LockFailedOrTimeout` holds the inhibitor fail-closed (`fail_closed_hold == true`).
/// - `PrepareForSleepResume` ALWAYS re-acquires a fresh delay inhibitor (`acquire_inhibitor_fd == true`).
/// - `SessionLockRequest` NEVER releases the sleep inhibitor.
pub fn evaluate_sleep_guard(
    phase: SleepGuardPhase,
    event: SleepGuardEvent,
    lock_already_active: bool,
) -> SleepGuardAction {
    match event {
        SleepGuardEvent::PrepareForSleepResume => SleepGuardAction {
            next_phase: SleepGuardPhase::Unarmed,
            start_lock_service: false,
            release_inhibitor_fd: false,
            acquire_inhibitor_fd: true,
            fail_closed_hold: false,
        },
        SleepGuardEvent::SessionLockRequest => SleepGuardAction {
            next_phase: phase,
            start_lock_service: !lock_already_active,
            release_inhibitor_fd: false,
            acquire_inhibitor_fd: false,
            fail_closed_hold: false,
        },
        SleepGuardEvent::InhibitorAcquired => match phase {
            SleepGuardPhase::Unarmed => sleep_guard_noop(SleepGuardPhase::Armed, false),
            SleepGuardPhase::Armed => sleep_guard_noop(SleepGuardPhase::Armed, false),
            SleepGuardPhase::AwaitingLock => sleep_guard_noop(SleepGuardPhase::AwaitingLock, false),
            SleepGuardPhase::Sleeping => sleep_guard_noop(SleepGuardPhase::Sleeping, false),
            SleepGuardPhase::FailClosedHold => {
                sleep_guard_noop(SleepGuardPhase::FailClosedHold, true)
            }
        },
        SleepGuardEvent::InhibitorAcquireFailed => match phase {
            SleepGuardPhase::Unarmed => SleepGuardAction {
                next_phase: SleepGuardPhase::Unarmed,
                start_lock_service: false,
                release_inhibitor_fd: false,
                acquire_inhibitor_fd: true,
                fail_closed_hold: false,
            },
            SleepGuardPhase::Armed => sleep_guard_noop(SleepGuardPhase::Armed, false),
            SleepGuardPhase::AwaitingLock => sleep_guard_noop(SleepGuardPhase::AwaitingLock, false),
            SleepGuardPhase::Sleeping => sleep_guard_noop(SleepGuardPhase::Sleeping, false),
            SleepGuardPhase::FailClosedHold => {
                sleep_guard_noop(SleepGuardPhase::FailClosedHold, true)
            }
        },
        SleepGuardEvent::PrepareForSleepStart => match phase {
            SleepGuardPhase::Unarmed => {
                if lock_already_active {
                    sleep_guard_noop(SleepGuardPhase::Sleeping, false)
                } else {
                    SleepGuardAction {
                        next_phase: SleepGuardPhase::AwaitingLock,
                        start_lock_service: true,
                        release_inhibitor_fd: false,
                        acquire_inhibitor_fd: false,
                        fail_closed_hold: false,
                    }
                }
            }
            SleepGuardPhase::Armed => {
                if lock_already_active {
                    SleepGuardAction {
                        next_phase: SleepGuardPhase::Sleeping,
                        start_lock_service: false,
                        release_inhibitor_fd: true,
                        acquire_inhibitor_fd: false,
                        fail_closed_hold: false,
                    }
                } else {
                    SleepGuardAction {
                        next_phase: SleepGuardPhase::AwaitingLock,
                        start_lock_service: true,
                        release_inhibitor_fd: false,
                        acquire_inhibitor_fd: false,
                        fail_closed_hold: false,
                    }
                }
            }
            SleepGuardPhase::AwaitingLock => sleep_guard_noop(SleepGuardPhase::AwaitingLock, false),
            SleepGuardPhase::Sleeping => sleep_guard_noop(SleepGuardPhase::Sleeping, false),
            SleepGuardPhase::FailClosedHold => {
                sleep_guard_noop(SleepGuardPhase::FailClosedHold, true)
            }
        },
        SleepGuardEvent::LockConfirmedReady => match phase {
            SleepGuardPhase::AwaitingLock | SleepGuardPhase::FailClosedHold => {
                if lock_already_active {
                    SleepGuardAction {
                        next_phase: SleepGuardPhase::Sleeping,
                        start_lock_service: false,
                        release_inhibitor_fd: true,
                        acquire_inhibitor_fd: false,
                        fail_closed_hold: false,
                    }
                } else {
                    sleep_guard_noop(SleepGuardPhase::FailClosedHold, true)
                }
            }
            SleepGuardPhase::Unarmed => SleepGuardAction {
                next_phase: SleepGuardPhase::Unarmed,
                start_lock_service: false,
                release_inhibitor_fd: false,
                acquire_inhibitor_fd: true,
                fail_closed_hold: false,
            },
            SleepGuardPhase::Armed => sleep_guard_noop(SleepGuardPhase::Armed, false),
            SleepGuardPhase::Sleeping => sleep_guard_noop(SleepGuardPhase::Sleeping, false),
        },
        SleepGuardEvent::LockFailedOrTimeout => match phase {
            SleepGuardPhase::AwaitingLock | SleepGuardPhase::FailClosedHold => {
                sleep_guard_noop(SleepGuardPhase::FailClosedHold, true)
            }
            SleepGuardPhase::Unarmed => SleepGuardAction {
                next_phase: SleepGuardPhase::Unarmed,
                start_lock_service: false,
                release_inhibitor_fd: false,
                acquire_inhibitor_fd: true,
                fail_closed_hold: false,
            },
            SleepGuardPhase::Armed => sleep_guard_noop(SleepGuardPhase::Armed, false),
            SleepGuardPhase::Sleeping => sleep_guard_noop(SleepGuardPhase::Sleeping, false),
        },
    }
}

/// Decide the authorized action for the dev-only initramfs TinySSH LUKS2 unlock
/// binary (`nullg-initrd-unlock`).
///
/// Accepts strictly `status` or `unlock` (or bare login `Empty`) with valid
/// invocation argc; rejects every other command fail-closed.
pub fn decide_initrd_command(
    argc_valid: bool,
    cmd: InitrdCmdToken,
    stdin_is_tty: bool,
) -> InitrdAction {
    if !argc_valid {
        return InitrdAction::Reject;
    }
    match cmd {
        InitrdCmdToken::Status => InitrdAction::RunStatus,
        InitrdCmdToken::Empty | InitrdCmdToken::Unlock => {
            if stdin_is_tty {
                InitrdAction::RunUnlockTty
            } else {
                InitrdAction::RunUnlockPipe
            }
        }
        InitrdCmdToken::Other => InitrdAction::Reject,
    }
}

#[cfg(all(test, not(feature = "aeneas")))]
mod tests {
    use super::*;

    #[test]
    fn cryptkey_revocation_protects_greeter_and_root_and_revokes_human_login() {
        // Greeter session MUST NEVER revoke cryptsetup (the exact race hit on j516s!)
        for hook in [
            PamSessionHook::OpenSession,
            PamSessionHook::CloseSession,
            PamSessionHook::Auth,
            PamSessionHook::Other,
        ] {
            assert_eq!(
                decide_cryptkey_action(hook, 960, true, true),
                CryptkeyAction::Keep
            );
            assert_eq!(
                decide_cryptkey_action(hook, 1000, true, true),
                CryptkeyAction::Keep
            );
            assert_eq!(
                decide_cryptkey_action(hook, 0, false, true),
                CryptkeyAction::Keep
            );
            assert_eq!(
                decide_cryptkey_action(hook, 65_534, false, true),
                CryptkeyAction::Keep
            );
        }

        // Non-open_session hooks NEVER revoke even for human UID 1000
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::CloseSession, 1000, false, true),
            CryptkeyAction::Keep
        );
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::Auth, 1000, false, true),
            CryptkeyAction::Keep
        );
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::Other, 1000, false, true),
            CryptkeyAction::Keep
        );

        // Missing key is a safe Keep no-op
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::OpenSession, 1000, false, false),
            CryptkeyAction::Keep
        );

        // Real human open_session with key present ALWAYS revokes
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::OpenSession, 1000, false, true),
            CryptkeyAction::Revoke
        );
        assert_eq!(
            decide_cryptkey_action(PamSessionHook::OpenSession, 59_999, false, true),
            CryptkeyAction::Revoke
        );
    }

    #[test]
    fn single_user_fold_selects_unique_human_and_fails_closed_on_multiple() {
        let root = PasswdCandidate {
            uid: 0,
            has_interactive_shell: true,
            valid_username: true,
            is_greeter: false,
        };
        let greeter = PasswdCandidate {
            uid: 960,
            has_interactive_shell: false,
            valid_username: true,
            is_greeter: true,
        };
        let human_nologin = PasswdCandidate {
            uid: 1001,
            has_interactive_shell: false,
            valid_username: true,
            is_greeter: false,
        };
        let human1 = PasswdCandidate {
            uid: 1000,
            has_interactive_shell: true,
            valid_username: true,
            is_greeter: false,
        };
        let human2 = PasswdCandidate {
            uid: 1002,
            has_interactive_shell: true,
            valid_username: true,
            is_greeter: false,
        };

        let mut st = single_user_fold_init();
        st = step_single_user_fold(st, 0, &root);
        st = step_single_user_fold(st, 1, &greeter);
        st = step_single_user_fold(st, 2, &human_nologin);
        assert_eq!(st.kind, SingleUserKind::NoneFound);
        assert_eq!(selected_unique_index(&st), None);

        st = step_single_user_fold(st, 3, &human1);
        assert_eq!(st.kind, SingleUserKind::Unique);
        assert_eq!(selected_unique_index(&st), Some(3));
        assert_eq!(st.eligible_count, 1);

        // Second eligible human transitions irreversibly to Ambiguous
        st = step_single_user_fold(st, 4, &human2);
        assert_eq!(st.kind, SingleUserKind::Ambiguous);
        assert_eq!(selected_unique_index(&st), None);
        assert_eq!(st.eligible_count, 2);
    }

    #[test]
    fn lock_state_machine_enforces_fail_closed_and_verified_unlock() {
        // Begin lock requires vt_locked
        let bad_begin = evaluate_lock_transition(LockPhase::Unlocked, LockSignal::BeginLock, false, false);
        assert_eq!(bad_begin.next_phase, LockPhase::FailedClosed);
        assert!(!bad_begin.release_vt_lock);

        let begin = evaluate_lock_transition(LockPhase::Unlocked, LockSignal::BeginLock, true, false);
        assert_eq!(begin.next_phase, LockPhase::Locking);

        // CompositorLocked requires vt_locked && has_bound_surface
        let bad_lock = evaluate_lock_transition(LockPhase::Locking, LockSignal::CompositorLocked, true, false);
        assert_eq!(bad_lock.next_phase, LockPhase::FailedClosed);

        let locked = evaluate_lock_transition(LockPhase::Locking, LockSignal::CompositorLocked, true, true);
        assert_eq!(locked.next_phase, LockPhase::Locked);

        // Finished while Locked fails closed without releasing VT lock
        let early_fin = evaluate_lock_transition(LockPhase::Locked, LockSignal::CompositorFinished, true, true);
        assert_eq!(early_fin.next_phase, LockPhase::FailedClosed);
        assert!(!early_fin.release_vt_lock);
        assert!(!early_fin.allow_unlock_destroy);

        // FailedClosed is strictly absorbing
        for sig in [
            LockSignal::BeginLock,
            LockSignal::CompositorLocked,
            LockSignal::AuthSuccess,
            LockSignal::UnlockDestroyOk,
            LockSignal::CompositorFinished,
        ] {
            let t = evaluate_lock_transition(LockPhase::FailedClosed, sig, true, true);
            assert_eq!(t.next_phase, LockPhase::FailedClosed);
            assert!(!t.release_vt_lock);
            assert!(!t.allow_unlock_destroy);
        }

        // AuthSuccess -> Unlocking -> UnlockDestroyOk -> Unlocked + release_vt_lock
        let auth_ok = evaluate_lock_transition(LockPhase::Authenticating, LockSignal::AuthSuccess, true, true);
        assert_eq!(auth_ok.next_phase, LockPhase::Unlocking);
        assert!(auth_ok.allow_unlock_destroy);
        assert!(!auth_ok.release_vt_lock);

        let done = evaluate_lock_transition(LockPhase::Unlocking, LockSignal::UnlockDestroyOk, true, true);
        assert_eq!(done.next_phase, LockPhase::Unlocked);
        assert!(done.release_vt_lock);
    }

    #[test]
    fn oom_and_ttl_and_initrd_command_bounds() {
        assert!(is_oom_protected(-900));
        assert!(is_oom_protected(-1000));
        assert!(!is_oom_protected(-899));
        assert!(!is_oom_protected(0));
        assert!(!is_oom_protected(-1001));
        assert!(is_oom_score_valid(0));
        assert!(!is_oom_score_valid(1001));

        assert!(is_cryptkey_ttl_valid(1));
        assert!(is_cryptkey_ttl_valid(120));
        assert!(!is_cryptkey_ttl_valid(0));
        assert!(!is_cryptkey_ttl_valid(121));

        assert_eq!(
            decide_initrd_command(true, InitrdCmdToken::Status, false),
            InitrdAction::RunStatus
        );
        assert_eq!(
            decide_initrd_command(true, InitrdCmdToken::Unlock, false),
            InitrdAction::RunUnlockPipe
        );
        assert_eq!(
            decide_initrd_command(true, InitrdCmdToken::Unlock, true),
            InitrdAction::RunUnlockTty
        );
        assert_eq!(
            decide_initrd_command(true, InitrdCmdToken::Other, false),
            InitrdAction::Reject
        );
        assert_eq!(
            decide_initrd_command(false, InitrdCmdToken::Unlock, false),
            InitrdAction::Reject
        );
    }

    #[test]
    fn sleep_guard_never_releases_inhibitor_unlocked_and_rearms_on_resume() {
        assert!(is_sleep_lock_timeout_valid(1));
        assert!(is_sleep_lock_timeout_valid(10));
        assert!(is_sleep_lock_timeout_valid(15));
        assert!(!is_sleep_lock_timeout_valid(0));
        assert!(!is_sleep_lock_timeout_valid(16));

        // Exhaustive check: release_inhibitor_fd is NEVER true when lock_already_active == false.
        let phases = [
            SleepGuardPhase::Unarmed,
            SleepGuardPhase::Armed,
            SleepGuardPhase::AwaitingLock,
            SleepGuardPhase::Sleeping,
            SleepGuardPhase::FailClosedHold,
        ];
        let events = [
            SleepGuardEvent::InhibitorAcquired,
            SleepGuardEvent::InhibitorAcquireFailed,
            SleepGuardEvent::PrepareForSleepStart,
            SleepGuardEvent::LockConfirmedReady,
            SleepGuardEvent::LockFailedOrTimeout,
            SleepGuardEvent::PrepareForSleepResume,
            SleepGuardEvent::SessionLockRequest,
        ];
        for p in phases {
            for e in events {
                let act = evaluate_sleep_guard(p, e, false);
                assert!(
                    !act.release_inhibitor_fd,
                    "MUST NEVER release sleep inhibitor while unlocked: phase={p:?} event={e:?}"
                );
            }
        }

        // Full suspend/resume lifecycle trace
        let a1 = evaluate_sleep_guard(SleepGuardPhase::Unarmed, SleepGuardEvent::InhibitorAcquired, false);
        assert_eq!(a1.next_phase, SleepGuardPhase::Armed);

        let a2 = evaluate_sleep_guard(a1.next_phase, SleepGuardEvent::PrepareForSleepStart, false);
        assert_eq!(a2.next_phase, SleepGuardPhase::AwaitingLock);
        assert!(a2.start_lock_service);
        assert!(!a2.release_inhibitor_fd);

        let a_fail = evaluate_sleep_guard(a2.next_phase, SleepGuardEvent::LockFailedOrTimeout, false);
        assert_eq!(a_fail.next_phase, SleepGuardPhase::FailClosedHold);
        assert!(!a_fail.release_inhibitor_fd);
        assert!(a_fail.fail_closed_hold);

        let a3 = evaluate_sleep_guard(a2.next_phase, SleepGuardEvent::LockConfirmedReady, true);
        assert_eq!(a3.next_phase, SleepGuardPhase::Sleeping);
        assert!(a3.release_inhibitor_fd);

        let a4 = evaluate_sleep_guard(a3.next_phase, SleepGuardEvent::PrepareForSleepResume, true);
        assert_eq!(a4.next_phase, SleepGuardPhase::Unarmed);
        assert!(a4.acquire_inhibitor_fd);
        assert!(!a4.release_inhibitor_fd);

        let a_man = evaluate_sleep_guard(SleepGuardPhase::Armed, SleepGuardEvent::SessionLockRequest, false);
        assert!(a_man.start_lock_service);
        assert!(!a_man.release_inhibitor_fd);
    }
}
