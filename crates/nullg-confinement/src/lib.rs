//! Stable-Rust kernel Landlock + `bubblewrap` (`bwrap`) agent-subshell confinement wrapper
//! for NullG v3.2.
//!
//! Two-stage self-reexec design:
//! - Stage 1 validates non-root UID, workspace/extra-bind path guards, constructs the hardened
//!   `bwrap` mount/user/pid/ipc/uts/net namespace matching `gates/gate-0b/nullg-agent-shell.sh`,
//!   and chains into Stage 2 inside the namespace.
//! - Stage 2 (`--internal-apply-landlock`) enforces Linux kernel Landlock (`landlock_restrict_self`)
//!   with ABI v1..v6+ negotiation (optional TCP denial on ABI >= v4 when `--offline`, abstract
//!   Unix socket & signal scoping on ABI >= v6), sets `NoNewPrivs=1`, installs the Stage 2
//!   classic-BPF seccomp filter, and immediately `execvp`s the target command.

#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]
#![cfg_attr(target_os = "linux", deny(unsafe_code))]

pub mod bwrap;
pub mod cli;
pub mod landlock_policy;
#[cfg(target_os = "linux")]
pub mod linux_landlock;
#[cfg(target_os = "linux")]
pub mod linux_seccomp;
pub mod policy;
pub mod prereqs;
pub mod runtime;
