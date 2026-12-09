//! `nullg-login`: Stable-Rust minimal `greetd` IPC greeter, zero-shell PAM
//! kernel-keyring revoker, and fail-closed `ext_session_lock_v1` lockscreen
//! for NullG v3.2.
//!
//! Safety architecture:
//! - Crate root enforces `#![deny(unsafe_code)]`.
//! - Every policy, framing, state-machine, OOM, PAM, cryptkey, initrd-unlock,
//!   and Wayland wire module enforces `#[forbid(unsafe_code)]` and delegates
//!   core security decisions to Lean-4-verified `auth-policy-core`.
//! - Only the isolated `#[cfg(target_os = "linux")] mod linux_sys` module
//!   performs audited Linux ioctls (`VT_LOCKSWITCH` / `VT_UNLOCKSWITCH`),
//!   `SYS_keyctl` kernel keyring syscalls, `termios` no-echo control, and
//!   `AF_UNIX` `SCM_RIGHTS` FD passing.

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod auth;
#[forbid(unsafe_code)]
pub mod cryptkey;
#[forbid(unsafe_code)]
pub mod dbus_wire;
#[forbid(unsafe_code)]
pub mod greetd;
#[forbid(unsafe_code)]
pub mod initrd_unlock;
#[forbid(unsafe_code)]
pub mod lock_state;
#[forbid(unsafe_code)]
pub mod oom;
#[forbid(unsafe_code)]
pub mod render;
#[forbid(unsafe_code)]
pub mod secret;
#[forbid(unsafe_code)]
pub mod sleep_guard;
#[forbid(unsafe_code)]
pub mod wayland_wire;

#[cfg(target_os = "linux")]
pub mod linux_sys;
