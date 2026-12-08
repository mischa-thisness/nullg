//! Stable-Rust `_opbroker` Unix socket 1Password secret broker daemon for NullG v3.2.
//!
//! Enforces multi-layer peer verification (`SO_PEERCRED`, `/proc/<pid>/exe`,
//! `/proc/<pid>/cgroup`, `/proc/<pid>/status` `NoNewPrivs`, PID/user namespaces, and
//! `/proc/<pid>/environ`), strict `allowlist.toml` policy matching, per-UID token-bucket
//! rate limiting, headless `op read` execution with scrubbed child environment, and
//! non-secret structured JSON audit logging.

#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]
#![cfg_attr(target_os = "linux", deny(unsafe_code))]

pub mod audit;
pub mod broker;
pub mod cli;
pub mod client;
#[cfg(target_os = "linux")]
pub mod linux_sys;
pub mod op_runner;
pub mod peer;
pub mod policy;
pub mod ratelimit;
pub mod secret;
pub mod server;
pub mod toml_parser;
