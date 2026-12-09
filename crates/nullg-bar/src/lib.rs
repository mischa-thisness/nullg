//! `nullg-bar`: Pure-Rust, notch-aware, adaptable Wayland `zwlr_layer_shell_v1`
//! top Action Bar for NullG v3.2.
//!
//! Safety architecture:
//! - Crate root enforces `#![deny(unsafe_code)]`.
//! - Every config, Wayland wire codec, telemetry parser, layout/hit-test,
//!   renderer, and OOM module enforces `#[forbid(unsafe_code)]` and delegates
//!   core security and notch-safe geometry invariants to Lean-4-verified
//!   `shell-policy-core`.
//! - Only the isolated `#[cfg(target_os = "linux")] pub mod linux_sys` module
//!   handles `memfd_create`, `SCM_RIGHTS` FD passing, `poll(2)`, and
//!   `localtime_r`.

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod config;
#[forbid(unsafe_code)]
pub mod layout;
#[forbid(unsafe_code)]
pub mod macos_boot;
#[forbid(unsafe_code)]
pub mod oom;
#[forbid(unsafe_code)]
pub mod render;
#[forbid(unsafe_code)]
pub mod telemetry;
#[forbid(unsafe_code)]
pub mod wayland_wire;

#[cfg(target_os = "linux")]
pub mod linux_sys;
