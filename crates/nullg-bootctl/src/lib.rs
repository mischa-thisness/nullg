//! `nullg-bootctl`: Stable-Rust boot, rollback, and update manager consuming
//! Lean-4-verified `boot-policy-core` for NullG v3.2.
//!
//! Enforces `#![forbid(unsafe_code)]` across the entire crate.

#![forbid(unsafe_code)]

pub mod error;
pub mod esp_ops;
pub mod fs_atomic;
pub mod limine;
pub mod manager;
pub mod schema;
pub mod sysops;
