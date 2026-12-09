//! OOM protection verification (`#[forbid(unsafe_code)]`) backed by
//! Lean-4-verified `shell_policy_core::bar_oom_score_valid`.

use shell_policy_core::{bar_oom_score_valid, BAR_OOM_SCORE_MAX, BAR_OOM_SCORE_MIN};
use std::path::Path;

/// Parse a `/proc/self/oom_score_adj` integer string and verify it sits within
/// the Lean-verified `nullg-bar` protection band (`-900..=-500`).
pub fn verify_oom_score_str(raw: &str) -> Result<i32, String> {
    let score = raw
        .trim()
        .parse::<i32>()
        .map_err(|e| format!("invalid oom_score_adj '{raw}': {e}"))?;
    if bar_oom_score_valid(score) {
        Ok(score)
    } else {
        Err(format!(
            "nullg-bar oom_score_adj={score} outside required protected band [{BAR_OOM_SCORE_MIN}..={BAR_OOM_SCORE_MAX}]"
        ))
    }
}

/// Read `/proc/self/oom_score_adj` and enforce `bar_oom_score_valid`.
pub fn check_self_oom_protection() -> Result<i32, String> {
    let path = Path::new("/proc/self/oom_score_adj");
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    verify_oom_score_str(&raw)
}
